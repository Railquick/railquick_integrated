import 'dotenv/config';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import express from 'express';
import cors from 'cors';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createClient } from '@supabase/supabase-js';
import {
  configure,
  checkPNRStatus,
  getTrainInfo,
  trackTrain,
  trackTrainV2,
  trainsByName,
  trainByNumber,
  liveAtStation,
} from 'railkit';
import { FALLBACK_CATEGORIES, FALLBACK_PRODUCTS } from './catalogFallback.js';
import {
  isValidUuid,
  fetchUserProfileRow,
  upsertUserProfileRow,
  recordUserActivityEvent,
  syncCustomerCartSession,
  markCartSessionCheckedOut,
} from './trackingService.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const SERVER_START_MS = Date.now();
app.disable('x-powered-by');
app.use(cors());
app.use(express.json({ limit: '4mb' }));

// 1) Security headers & structured API latency / p95 telemetry
const latencyRing: number[] = [];
const MAX_LATENCY_SAMPLES = 200;
let totalApiRequests = 0;

function recordLatency(ms: number) {
  totalApiRequests += 1;
  latencyRing.push(ms);
  if (latencyRing.length > MAX_LATENCY_SAMPLES) latencyRing.shift();
}

function getTelemetryMetrics() {
  if (latencyRing.length === 0) return { p95Ms: 0, avgMs: 0, samples: 0, totalRequests: totalApiRequests };
  const sorted = [...latencyRing].sort((a, b) => a - b);
  const p95Idx = Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95));
  const avg = Math.round((sorted.reduce((s, n) => s + n, 0) / sorted.length) * 10) / 10;
  return {
    p95Ms: Math.round(sorted[p95Idx] * 10) / 10,
    avgMs: avg,
    samples: sorted.length,
    totalRequests: totalApiRequests,
  };
}

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(self), microphone=(self)');

  if (!req.path.startsWith('/api')) {
    return next();
  }

  const startNs = process.hrtime.bigint();
  res.on('finish', () => {
    const ms = Number(process.hrtime.bigint() - startNs) / 1e6;
    recordLatency(ms);
    if (res.statusCode >= 500 || ms > 800) {
      console.log(
        JSON.stringify({
          ts: new Date().toISOString(),
          method: req.method,
          path: req.path,
          status: res.statusCode,
          ms: Math.round(ms),
        })
      );
    }
  });
  next();
});

// 2) Built-in Brotli (br) + Gzip compression middleware for JSON responses >= 1KB
app.use((req, res, next) => {
  const acceptEnc = String(req.headers['accept-encoding'] || '');
  const useBr = /\bbr\b/i.test(acceptEnc);
  const useGzip = !useBr && /\bgzip\b/i.test(acceptEnc);
  if (!useBr && !useGzip) return next();

  const origJson = res.json.bind(res);
  res.json = ((body: any) => {
    if (res.headersSent) return origJson(body);
    try {
      const jsonStr = JSON.stringify(body);
      const buf = Buffer.from(jsonStr, 'utf8');
      res.setHeader('Vary', 'Accept-Encoding');
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      if (buf.length < 1024) {
        return res.send(buf);
      }
      const compressed = useBr
        ? zlib.brotliCompressSync(buf, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } })
        : zlib.gzipSync(buf, { level: 6 });
      res.setHeader('Content-Encoding', useBr ? 'br' : 'gzip');
      res.setHeader('Content-Length', compressed.length);
      return res.send(compressed);
    } catch {
      return origJson(body);
    }
  }) as any;
  next();
});

// 3) Sliding-window Rate Limiter middleware
const rateBuckets = new Map<string, number[]>();
function createRateLimiter(bucketName: string, maxRequests: number, windowMs: number) {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const ip = String(req.headers['x-forwarded-for'] || req.ip || 'local').split(',')[0].trim();
    const key = `${bucketName}:${ip}`;
    const now = Date.now();
    const list = (rateBuckets.get(key) || []).filter((ts) => now - ts < windowMs);
    if (list.length >= maxRequests) {
      const retrySec = Math.max(1, Math.ceil((windowMs - (now - list[0])) / 1000));
      res.setHeader('Retry-After', String(retrySec));
      return res.status(429).json({
        success: false,
        error: 'Too many requests right now. Please wait a moment and try again.',
      });
    }
    list.push(now);
    rateBuckets.set(key, list);
    if (rateBuckets.size > 5000) rateBuckets.clear();
    next();
  };
}

const railkitLimiter = createRateLimiter('railkit', 45, 60_000);
const writeLimiter = createRateLimiter('write', 25, 60_000);

// 4) RailKit Upstream Timeout & Circuit Breaker + TTL Response Caches
const railkitCircuit = {
  consecutiveFailures: 0,
  openUntil: 0,
};

function isCircuitOpen(): boolean {
  if (railkitCircuit.openUntil === 0) return false;
  if (Date.now() < railkitCircuit.openUntil) return true;
  railkitCircuit.openUntil = 0;
  return false;
}

function recordRailkitOutcome(isTransientFailure: boolean) {
  if (!isTransientFailure) {
    railkitCircuit.consecutiveFailures = 0;
    railkitCircuit.openUntil = 0;
    return;
  }
  railkitCircuit.consecutiveFailures += 1;
  if (railkitCircuit.consecutiveFailures >= 5) {
    railkitCircuit.openUntil = Date.now() + 15_000;
  }
}

async function callRailkitGuarded<T>(fn: () => Promise<T>, timeoutMs = 8000): Promise<T> {
  if (isCircuitOpen()) {
    throw new Error('fetch failed: upstream circuit open');
  }
  const result = await withTimeout(fn(), timeoutMs);
  const resErr = (result as any)?.error;
  recordRailkitOutcome(Boolean((result as any)?.success === false && isTransientNetworkError(resErr)));
  return result;
}

const catalogCache: { ts: number; data: any } = { ts: 0, data: null };
let catalogInFlight: Promise<any> | null = null;
const CATALOG_CACHE_TTL_MS = 30_000;
const storeStatusCache: { ts: number; data: any } = { ts: 0, data: null };
let storeStatusInFlight: Promise<any> | null = null;
const STORE_STATUS_CACHE_TTL_MS = 2_000;
const orderIdempotencyCache = new Map<string, { ts: number; order: any }>();
const ORDER_IDEM_TTL_MS = 10 * 60_000;

function validateIndianMobileServer(raw?: string | null): {
  ok: boolean;
  digits: string;
  normalized: string;
  error?: string;
} {
  const digitsRaw = String(raw || '').replace(/\D/g, '');
  const digits =
    digitsRaw.length === 12 && digitsRaw.startsWith('91')
      ? digitsRaw.slice(2)
      : digitsRaw.slice(0, 10);
  if (!/^[6-9]\d{9}$/.test(digits)) {
    return {
      ok: false,
      digits,
      normalized: '',
      error: 'Please enter a valid 10-digit Indian mobile number starting with 6, 7, 8, or 9.',
    };
  }
  return { ok: true, digits, normalized: `+91 ${digits}` };
}

const PORT = Number(process.env.PORT || 5173);
const SUPABASE_URL = process.env.SUPABASE_URL || '';
const SUPABASE_SECRET_KEY = process.env.SUPABASE_SECRET_KEY || '';
const ENV_RAILKIT_KEY = process.env.RAILKIT_API_KEY || '';
const VENDOR_ACCESS_PIN = process.env.VENDOR_ACCESS_PIN || 'ANVT2026';

const supabaseAdmin =
  SUPABASE_URL && SUPABASE_SECRET_KEY
    ? createClient(SUPABASE_URL, SUPABASE_SECRET_KEY, {
        auth: { autoRefreshToken: false, persistSession: false },
      })
    : null;

// In-memory order mirror for instant local/vendor sync even if DB schema migration is pending
const memoryOrders = new Map<string, any>();

// Live RailKit key cache (server-only, never exposed to client JS)
let cachedRailkitKey = ENV_RAILKIT_KEY;
let lastKeyCheck = 0;
let railkitKeyInFlight: Promise<string> | null = null;

function isValidRailkitKey(val?: string | null): boolean {
  const s = String(val || '').trim();
  return /^irctc_[a-zA-Z0-9_-]{12,}$/.test(s);
}

function withTimeout<T>(promise: PromiseLike<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const id = setTimeout(() => reject(new Error('timeout')), ms);
    Promise.resolve(promise).then(
      (val) => {
        clearTimeout(id);
        resolve(val);
      },
      (err) => {
        clearTimeout(id);
        reject(err);
      }
    );
  });
}

async function ensureRailkitKey(force = false): Promise<string> {
  const now = Date.now();
  if (!force && now - lastKeyCheck < 60_000 && isValidRailkitKey(cachedRailkitKey)) {
    configure(cachedRailkitKey);
    return cachedRailkitKey;
  }
  if (!force && railkitKeyInFlight) {
    return railkitKeyInFlight;
  }
  railkitKeyInFlight = (async () => {
    lastKeyCheck = Date.now();
    if (supabaseAdmin) {
      try {
        const { data, error } = await withTimeout(
          supabaseAdmin
            .from('app_config')
            .select('value')
            .eq('key', 'railkit_api_key')
            .maybeSingle(),
          2200
        );
        if (!error && isValidRailkitKey(data?.value)) {
          cachedRailkitKey = String(data?.value).trim();
        }
      } catch {
        // Fallback immediately to env key if Supabase times out or offline
      }
    }
    if (!isValidRailkitKey(cachedRailkitKey)) {
      cachedRailkitKey = ENV_RAILKIT_KEY;
    }
    if (isValidRailkitKey(cachedRailkitKey)) {
      configure(cachedRailkitKey);
    }
    return cachedRailkitKey;
  })().finally(() => {
    railkitKeyInFlight = null;
  });
  return railkitKeyInFlight;
}

if (ENV_RAILKIT_KEY) {
  configure(ENV_RAILKIT_KEY);
}

// ---------------------------------------------------------------------------
// Security: Supabase JWT Verification + Vendor PIN Auth
// ---------------------------------------------------------------------------
function safePinMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided.trim());
  const b = Buffer.from(expected.trim());
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

async function resolveAuthenticatedUser(req: express.Request): Promise<{
  id: string;
  email: string;
  fullName?: string;
  isPreview?: boolean;
} | null> {
  const authHeader = String(req.header('authorization') || '');
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

  if (token && supabaseAdmin) {
    try {
      const { data, error } = await supabaseAdmin.auth.getUser(token);
      if (!error && data?.user) {
        return {
          id: data.user.id,
          email: data.user.email || '',
          fullName:
            data.user.user_metadata?.display_name ||
            data.user.user_metadata?.full_name ||
            data.user.user_metadata?.name ||
            undefined,
        };
      }
    } catch {}
  }

  // Strictly only allow preview access in non-production local dev when explicitly requested
  if (process.env.NODE_ENV !== 'production' && req.header('x-dev-preview') === '1') {
    return {
      id: 'preview-user',
      email: 'preview@railquick.in',
      fullName: 'Kartik (ANVT Preview)',
      isPreview: true,
    };
  }

  return null;
}

async function requireAuth(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
) {
  const user = await resolveAuthenticatedUser(req);
  if (!user) {
    return res.status(401).json({
      success: false,
      error: 'Authentication required. Please sign in with Google to use RailQuick.',
    });
  }
  (req as any).authUser = user;
  next();
}

function requireVendorAuth(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
) {
  const pin = String(req.header('x-vendor-pin') || '');
  if (!pin || !safePinMatch(pin, VENDOR_ACCESS_PIN)) {
    return res.status(401).json({
      success: false,
      error: 'Unauthorized vendor access. Valid ANVT Vendor PIN required.',
    });
  }
  next();
}

// ---------------------------------------------------------------------------
// Inferred Category Grouping & ANVT Vendor Splitting Engine
// ---------------------------------------------------------------------------
const ANVT_VENDORS = {
  mart: {
    vendor_id: 'vendor-anvt-mart',
    vendor_name: 'ANVT Platform Mart (Snacks & Water)',
    vendor_zone: 'Platform 1 Concourse',
  },
  pharma: {
    vendor_id: 'vendor-anvt-pharma',
    vendor_name: 'ANVT Care Pharmacy (OTC & ORS)',
    vendor_zone: 'Main Concierge Counter',
  },
  tech: {
    vendor_id: 'vendor-anvt-tech',
    vendor_name: 'ANVT Travel Tech Desk',
    vendor_zone: 'Platform 2 Kiosk',
  },
};

function inferCategoryAndVendor(name: string, categoryId?: string) {
  const n = name.toLowerCase();
  const c = (categoryId || '').toLowerCase();

  if (
    c.includes('med') ||
    /dolo|paracetamol|calpol|crocin|ors|electral|saridon|disprin|strepsil|eno|digene|vicks|band-aid|nasoclear|tablet|syrup/.test(n)
  ) {
    return {
      inferredCategory: 'OTC Medicines & ORS',
      vendor: ANVT_VENDORS.pharma,
    };
  }

  if (
    c.includes('elec') ||
    /cable|usb|type-c|power bank|powerbank|earphone|earbuds|tws|charger|adapter|lightning|iphone|lock/.test(n)
  ) {
    return {
      inferredCategory: 'Travel Tech',
      vendor: ANVT_VENDORS.tech,
    };
  }

  if (
    c.includes('water') ||
    c.includes('drink') ||
    /bisleri|water|red bull|coke|sprite|thums|aamras|juice|tropicana|amul|lassi|jaljeera|milk|soda/.test(n)
  ) {
    return {
      inferredCategory: 'Water & Hydration',
      vendor: ANVT_VENDORS.mart,
    };
  }

  if (
    c.includes('sleep') ||
    c.includes('comfort') ||
    /pillow|eye mask|earplug|odomos|repellent|lock|padlock/.test(n)
  ) {
    return {
      inferredCategory: 'Sleep & Berth Comfort',
      vendor: ANVT_VENDORS.mart,
    };
  }

  if (
    c.includes('hygiene') ||
    c.includes('baby') ||
    /napkin|tissue|wipe|sanitizer|dettol|savlon|colgate|dental|whisper|pad|pampers|diaper|toilet/.test(n)
  ) {
    return {
      inferredCategory: 'Hygiene & Napkins',
      vendor: ANVT_VENDORS.mart,
    };
  }

  if (
    c.includes('sweet') ||
    c.includes('treat') ||
    /dairy milk|perk|chocolate|soan papdi|biscuit|bourbon|cookie/.test(n)
  ) {
    return {
      inferredCategory: 'Chocolates & Treats',
      vendor: ANVT_VENDORS.mart,
    };
  }

  return {
    inferredCategory: 'Snacks & Biscuits',
    vendor: ANVT_VENDORS.mart,
  };
}

function buildOrderGroupingAndSplits(
  rawItems: any[],
  catalogProducts: any[],
  pricingOverrides?: {
    minFreeDelivery?: number | null;
    deliveryFee?: number | null;
    discountedDeliveryFee?: number | null;
    handlingFee?: number | null;
    customDeliveryFee?: number | null;
  }
) {
  const catalogById = new Map(catalogProducts.map((p) => [p.id, p]));
  const enrichedItems: any[] = [];
  const catMap = new Map<string, { category: string; item_count: number; subtotal: number; items: any[] }>();
  const vendorMap = new Map<
    string,
    {
      vendor_id: string;
      vendor_name: string;
      vendor_zone: string;
      inferred_categories: Set<string>;
      items: any[];
      subtotal: number;
      status: string;
      confirmed_at: string | null;
    }
  >();

  let itemTotal = 0;

  for (const raw of rawItems) {
    const qty = Math.max(1, Math.min(25, Number(raw.quantity || 1)));
    const catalogMatch = catalogById.get(String(raw.id || ''));
    const unitPrice = catalogMatch ? Number(catalogMatch.price) : Number(raw.price || 0);
    const name = String(catalogMatch?.name || raw.name || 'Item');
    const categoryId = String(catalogMatch?.category_id || raw.category_id || '');
    const { inferredCategory, vendor } = inferCategoryAndVendor(name, categoryId);

    const lineSubtotal = unitPrice * qty;
    itemTotal += lineSubtotal;

    const line = {
      id: String(raw.id || ''),
      name,
      unit: String(catalogMatch?.unit || raw.unit || '1 unit'),
      price: unitPrice,
      quantity: qty,
      image_url: String(catalogMatch?.image_url || raw.image_url || '/products/bisleri-1l.png'),
      category_id: categoryId,
      inferred_category: inferredCategory,
      vendor_id: vendor.vendor_id,
      vendor_name: vendor.vendor_name,
      note: raw.note ? String(raw.note) : undefined,
    };
    enrichedItems.push(line);

    const cGroup = catMap.get(inferredCategory) || {
      category: inferredCategory,
      item_count: 0,
      subtotal: 0,
      items: [],
    };
    cGroup.item_count += qty;
    cGroup.subtotal += lineSubtotal;
    cGroup.items.push(line);
    catMap.set(inferredCategory, cGroup);

    const vGroup = vendorMap.get(vendor.vendor_id) || {
      vendor_id: vendor.vendor_id,
      vendor_name: vendor.vendor_name,
      vendor_zone: vendor.vendor_zone,
      inferred_categories: new Set<string>(),
      items: [],
      subtotal: 0,
      status: 'pending_vendor',
      confirmed_at: null,
    };
    vGroup.inferred_categories.add(inferredCategory);
    vGroup.items.push(line);
    vGroup.subtotal += lineSubtotal;
    vendorMap.set(vendor.vendor_id, vGroup);
  }

  const movThreshold =
    typeof pricingOverrides?.minFreeDelivery === 'number' && pricingOverrides.minFreeDelivery >= 0
      ? pricingOverrides.minFreeDelivery
      : 149;
  const stdDelivery =
    typeof pricingOverrides?.deliveryFee === 'number' && pricingOverrides.deliveryFee >= 0
      ? pricingOverrides.deliveryFee
      : 20;
  const discDelivery =
    typeof pricingOverrides?.discountedDeliveryFee === 'number' && pricingOverrides.discountedDeliveryFee >= 0
      ? pricingOverrides.discountedDeliveryFee
      : 5;
  const handlingFee =
    typeof pricingOverrides?.handlingFee === 'number' && pricingOverrides.handlingFee >= 0
      ? pricingOverrides.handlingFee
      : 5;

  const gstAmount = Math.round(itemTotal * 0.05);
  let deliveryFee = itemTotal >= movThreshold ? discDelivery : stdDelivery;
  if (
    typeof pricingOverrides?.customDeliveryFee === 'number' &&
    pricingOverrides.customDeliveryFee >= 0
  ) {
    deliveryFee = pricingOverrides.customDeliveryFee;
  }
  const grandTotal = itemTotal + gstAmount + handlingFee + deliveryFee;

  const categorizedItems = Array.from(catMap.values());
  const vendorAssignments = Array.from(vendorMap.values()).map((v) => ({
    ...v,
    inferred_categories: Array.from(v.inferred_categories),
  }));

  return {
    enrichedItems,
    categorizedItems,
    vendorAssignments,
    itemTotal,
    gstAmount,
    handlingFee,
    deliveryFee,
    grandTotal,
  };
}

// ---------------------------------------------------------------------------
// Railway Date & Serviceability Helpers
// ---------------------------------------------------------------------------
function toDDMMYYYY(dateInput?: string): string {
  if (!dateInput) {
    const now = new Date();
    const ist = new Date(now.getTime() + 5.5 * 3600 * 1000);
    const dd = String(ist.getUTCDate()).padStart(2, '0');
    const mm = String(ist.getUTCMonth() + 1).padStart(2, '0');
    const yyyy = ist.getUTCFullYear();
    return `${dd}-${mm}-${yyyy}`;
  }
  if (/^\d{2}-\d{2}-\d{4}$/.test(dateInput.trim())) return dateInput.trim();
  const parsed = new Date(dateInput);
  if (!Number.isNaN(parsed.getTime())) {
    const dd = String(parsed.getDate()).padStart(2, '0');
    const mm = String(parsed.getMonth() + 1).padStart(2, '0');
    const yyyy = parsed.getFullYear();
    return `${dd}-${mm}-${yyyy}`;
  }
  return toDDMMYYYY();
}

function offsetDDMMYYYY(baseDDMMYYYY: string, deltaDays: number): string {
  const [dd, mm, yyyy] = baseDDMMYYYY.split('-').map(Number);
  const dt = new Date(Date.UTC(yyyy, mm - 1, dd));
  dt.setUTCDate(dt.getUTCDate() + deltaDays);
  return `${String(dt.getUTCDate()).padStart(2, '0')}-${String(dt.getUTCMonth() + 1).padStart(2, '0')}-${dt.getUTCFullYear()}`;
}

const liveTrainServerCache = new Map<string, { ts: number; payload: any }>();
const LIVE_SERVER_CACHE_MS = 45 * 1000;

async function trackTrainSmart(trainNo: string, requestedDate: string, allowAutoPrevDays = true) {
  if (!allowAutoPrevDays) {
    try {
      const v1 = await trackTrain(trainNo, requestedDate);
      if (v1?.success && v1?.data) return { data: v1.data, usedDate: requestedDate };
    } catch {}
    try {
      const v2 = await trackTrainV2(trainNo, requestedDate);
      if (v2?.success && v2?.data) return { data: v2.data, usedDate: requestedDate };
    } catch {}
    return { data: null, usedDate: requestedDate };
  }

  const prevDate = offsetDDMMYYYY(requestedDate, -1);
  const [todayRes, yestRes] = await Promise.allSettled([
    trackTrain(trainNo, requestedDate),
    trackTrain(trainNo, prevDate),
  ]);
  const todayData = todayRes.status === 'fulfilled' && todayRes.value?.success ? todayRes.value.data : null;
  const yestData = yestRes.status === 'fulfilled' && yestRes.value?.success ? yestRes.value.data : null;

  const isRunning = (d: any) =>
    Boolean(d && (d.progress?.journeyStatus === 'running' || d.currentStationCode));
  const todayStarted = isRunning(todayData) && todayData?.progress?.journeyStatus !== 'not_started';
  const yestRunning = yestData?.progress?.journeyStatus === 'running';

  if (yestData && (yestRunning || (!todayStarted && isRunning(yestData)))) {
    return { data: yestData, usedDate: prevDate };
  }
  if (todayData) {
    if (
      (!Array.isArray(todayData.coachPosition) || todayData.coachPosition.length === 0) &&
      Array.isArray(yestData?.coachPosition) &&
      yestData.coachPosition.length > 0
    ) {
      todayData.coachPosition = yestData.coachPosition;
    }
    return { data: todayData, usedDate: requestedDate };
  }
  if (yestData) {
    return { data: yestData, usedDate: prevDate };
  }

  try {
    const v2 = await trackTrainV2(trainNo, requestedDate);
    if (v2?.success && v2?.data) {
      return { data: v2.data, usedDate: requestedDate };
    }
  } catch {}

  return { data: null, usedDate: requestedDate };
}

function extractRouteStations(trainInfoData: any) {
  const route = trainInfoData?.route || trainInfoData?.stations || [];
  if (!Array.isArray(route)) return [];
  return route.map((s: any) => ({
    stnCode: String(s.stnCode || s.stationCode || s.code || '').toUpperCase(),
    stnName: String(s.stnName || s.stationName || s.name || ''),
    arrival: String(s.arrival || '--'),
    departure: String(s.departure || '--'),
    halt: String(s.halt || `${s.haltMinutes ?? 0} min`),
    day: String(s.day || '1'),
    platform: s.platform,
  }));
}

function evaluateAnvtServiceability(params: {
  routeStations: Array<{ stnCode: string; stnName: string; arrival: string; departure: string; halt: string }>;
  liveTimeline?: any[];
  boardingCode?: string;
  destinationCode?: string;
}) {
  const { routeStations, liveTimeline, boardingCode, destinationCode } = params;

  const isAnvt = (code?: string, name?: string) => {
    const c = (code || '').trim().toUpperCase();
    const n = (name || '').trim().toUpperCase();
    return c === 'ANVT' || n.includes('ANAND VIHAR TERMINAL') || n.includes('ANAND VIHAR TRM');
  };

  let anvtInRoute = false;
  let anvtStopDetails: { stnCode: string; stnName: string; arrival: string; departure: string; halt: string } | null = null;
  let anvtStatus: 'upcoming' | 'current' | 'passed' | 'scheduled' = 'scheduled';

  if (Array.isArray(liveTimeline) && liveTimeline.length > 0) {
    const liveIdx = liveTimeline.findIndex(
      (pt) => pt.type !== 'intermediate' && isAnvt(pt.stationCode || pt.stnCode, pt.stationName || pt.stnName)
    );
    if (liveIdx !== -1) {
      anvtInRoute = true;
      const pt = liveTimeline[liveIdx];
      const st = String(pt.status || '').toLowerCase();
      if (st === 'passed') anvtStatus = 'passed';
      else if (st === 'current') anvtStatus = 'current';
      else anvtStatus = 'upcoming';

      anvtStopDetails = {
        stnCode: 'ANVT',
        stnName: pt.stationName || 'ANAND VIHAR TERMINAL',
        arrival: pt.arrival?.actual || pt.arrival?.scheduled || '--',
        departure: pt.departure?.actual || pt.departure?.scheduled || '--',
        halt: pt.halt || 'Halt',
      };
    }
  }

  const routeIdx = routeStations.findIndex((s) => isAnvt(s.stnCode, s.stnName));
  if (routeIdx !== -1) {
    anvtInRoute = true;
    if (!anvtStopDetails) {
      anvtStopDetails = routeStations[routeIdx];
    }
    if (boardingCode && destinationCode) {
      const bIdx = routeStations.findIndex((s) => s.stnCode === boardingCode.toUpperCase());
      const dIdx = routeStations.findIndex((s) => s.stnCode === destinationCode.toUpperCase());
      if (bIdx !== -1 && dIdx !== -1 && (routeIdx < bIdx || routeIdx > dIdx)) {
        return {
          isAnvtOnRoute: true,
          isArrivingAtAnvt: false,
          reason: `Your journey segment (${boardingCode} → ${destinationCode}) does not pass through Anand Vihar Terminal (ANVT).`,
          anvtStopDetails,
          anvtStatus,
        };
      }
    }
  }

  if (!anvtInRoute) {
    return {
      isAnvtOnRoute: false,
      isArrivingAtAnvt: false,
      reason: 'This train does not halt at Anand Vihar Terminal (ANVT).',
      anvtStopDetails: null,
      anvtStatus: 'scheduled' as const,
    };
  }

  if (anvtStatus === 'passed') {
    return {
      isAnvtOnRoute: true,
      isArrivingAtAnvt: false,
      reason: 'Train has already departed from Anand Vihar Terminal (ANVT).',
      anvtStopDetails,
      anvtStatus,
    };
  }

  return {
    isAnvtOnRoute: true,
    isArrivingAtAnvt: true,
    reason:
      anvtStatus === 'current'
        ? 'Train is currently at Anand Vihar Terminal (ANVT).'
        : 'Train is scheduled to arrive at Anand Vihar Terminal (ANVT).',
    anvtStopDetails,
    anvtStatus,
  };
}

// ---------------------------------------------------------------------------
// Public Config & Catalog (Zero Secrets Exposed)
// ---------------------------------------------------------------------------
app.get('/api/health', async (_req, res) => {
  const key = await ensureRailkitKey();
  res.json({
    ok: true,
    uptimeSec: Math.round((Date.now() - SERVER_START_MS) / 1000),
    supabaseConnected: Boolean(supabaseAdmin),
    railkitConfigured: Boolean(key),
    metrics: {
      ...getTelemetryMetrics(),
      circuitState: isCircuitOpen() ? 'open' : 'closed',
      catalogCacheAgeSec: catalogCache.ts ? Math.round((Date.now() - catalogCache.ts) / 1000) : null,
    },
  });
});

app.get('/api/store-status', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const forceFresh = String(req.query.fresh || '') === '1';
  if (!forceFresh && storeStatusCache.data && Date.now() - storeStatusCache.ts < STORE_STATUS_CACHE_TTL_MS) {
    res.setHeader('X-Cache', 'HIT');
    return res.json(storeStatusCache.data);
  }
  res.setHeader('X-Cache', 'MISS');

  const fallbackStore = {
    station_code: 'ANVT',
    station_name: 'Anand Vihar Terminal',
    is_open: true,
    closed_message: 'Store is currently closed',
    open_hours: '06:00 AM - 11:30 PM',
    min_free_delivery: 149,
    delivery_fee: 20,
    discounted_delivery_fee: 5,
    handling_fee: 5,
  };
  const fallbackPublicConfig = {
    instagram_url: 'https://www.instagram.com/railquick/',
    support_email: 'support@railquick.in',
    support_phone: '+91 8882779769',
  };

  if (!supabaseAdmin) {
    const fbPayload = { store: fallbackStore, config: fallbackPublicConfig, source: 'fallback' };
    storeStatusCache.ts = Date.now();
    storeStatusCache.data = fbPayload;
    return res.json(fbPayload);
  }

  try {
    if (!storeStatusInFlight || forceFresh) {
      storeStatusInFlight = withTimeout(
        Promise.all([
          supabaseAdmin.from('store_settings').select('*').eq('station_code', 'ANVT').maybeSingle(),
          supabaseAdmin.from('app_config').select('key,value').in('key', ['instagram_url', 'support_email', 'support_phone']),
        ]),
        2500
      );
    }
    const [storeRes, cfgRes] = await storeStatusInFlight;
    storeStatusInFlight = null;

    const configMap = { ...fallbackPublicConfig };
    if (Array.isArray(cfgRes.data)) {
      for (const row of cfgRes.data) {
        if (row.key in configMap && row.value) {
          (configMap as any)[row.key] = row.value;
        }
      }
    }

    const rawStore = storeRes.data as any;
    const rawClosedMsg = String(rawStore?.closed_message || '').trim();
    const compactClosedMsg =
      !rawClosedMsg || /temporarily paused|reopens shortly|store is currently closed/i.test(rawClosedMsg)
        ? 'Due to high demand'
        : rawClosedMsg;
    const dbStore = rawStore
      ? {
          ...fallbackStore,
          ...rawStore,
          closed_message: compactClosedMsg,
          min_free_delivery: rawStore.min_free_delivery ?? 149,
          delivery_fee: rawStore.delivery_fee ?? 20,
          discounted_delivery_fee: rawStore.discounted_delivery_fee ?? 5,
          handling_fee: rawStore.handling_fee ?? 5,
        }
      : fallbackStore;

    const payload = {
      store: dbStore,
      config: configMap,
      source: storeRes.data ? 'supabase' : 'fallback',
    };
    storeStatusCache.ts = Date.now();
    storeStatusCache.data = payload;
    return res.json(payload);
  } catch {
    storeStatusInFlight = null;
    const fbPayload = storeStatusCache.data || { store: fallbackStore, config: fallbackPublicConfig, source: 'fallback' };
    storeStatusCache.ts = Date.now();
    storeStatusCache.data = fbPayload;
    return res.json(fbPayload);
  }
});

app.get('/api/location/reverse', async (req, res) => {
  const lat = Number(req.query.lat);
  const lng = Number(req.query.lng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) {
    return res.status(400).json({ success: false, error: 'Valid lat & lng coordinates required.' });
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    const nomRes = await fetch(
      `https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=${encodeURIComponent(lat)}&lon=${encodeURIComponent(lng)}&zoom=18&addressdetails=1`,
      {
        signal: controller.signal,
        headers: {
          'User-Agent': 'RailQuickApp/1.0 (https://railquick.in)',
          'Accept-Language': 'en-IN,en;q=0.9',
        },
      }
    );
    clearTimeout(timer);
    if (nomRes.ok) {
      const json: any = await nomRes.json();
      const addr = json?.address || {};
      const area =
        addr.neighbourhood ||
        addr.suburb ||
        addr.quarter ||
        addr.residential ||
        addr.city_district ||
        addr.town ||
        addr.village ||
        addr.road;
      const city = addr.city || addr.town || addr.state_district || addr.state;
      if (area && city && String(area).toLowerCase() !== String(city).toLowerCase()) {
        return res.json({ success: true, label: `${area}, ${city}`, city: String(city), provider: 'nominatim' });
      }
      if (area || city) {
        return res.json({ success: true, label: String(area || city), city: String(city || area), provider: 'nominatim' });
      }
    }
  } catch {}

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    const bdcRes = await fetch(
      `https://api.bigdatacloud.net/data/reverse-geocode-client?latitude=${encodeURIComponent(lat)}&longitude=${encodeURIComponent(lng)}&localityLanguage=en`,
      { signal: controller.signal }
    );
    clearTimeout(timer);
    if (bdcRes.ok) {
      const d: any = await bdcRes.json();
      const area = d?.locality;
      const city = d?.city || d?.principalSubdivision;
      if (area && city && String(area).toLowerCase() !== String(city).toLowerCase()) {
        return res.json({ success: true, label: `${area}, ${city}`, city: String(city), provider: 'bigdatacloud' });
      }
      if (city || area) {
        return res.json({ success: true, label: String(city || area), city: String(city || area), provider: 'bigdatacloud' });
      }
    }
  } catch {}

  return res.json({
    success: true,
    label: `GPS ${lat.toFixed(3)}°N, ${lng.toFixed(3)}°E`,
    provider: 'coords',
  });
});

app.get('/api/location/ip', async (req, res) => {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const rawIp = fwd || String(req.ip || '').replace(/^::ffff:/, '');
  const isPrivate =
    !rawIp ||
    rawIp === '127.0.0.1' ||
    rawIp === '::1' ||
    rawIp.startsWith('10.') ||
    rawIp.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(rawIp);

  const providers = [
    isPrivate ? 'https://ipwho.is/' : `https://ipwho.is/${encodeURIComponent(rawIp)}`,
    isPrivate ? 'https://ipapi.co/json/' : `https://ipapi.co/${encodeURIComponent(rawIp)}/json/`,
  ];

  for (const endpoint of providers) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3000);
      const ipRes = await fetch(endpoint, {
        signal: controller.signal,
        headers: { 'User-Agent': 'RailQuickApp/1.0 (https://railquick.in)' },
      });
      clearTimeout(timer);
      if (ipRes.ok) {
        const d: any = await ipRes.json();
        if (d?.success !== false && !d?.error && (d?.city || d?.region)) {
          const city = String(d.city || d.region || '').trim();
          const region = String(d.region || '').trim();
          const label = city && region && city.toLowerCase() !== region.toLowerCase() ? `${city}, ${region}` : city || region;
          return res.json({
            success: true,
            label,
            city: city || region,
            lat: typeof d.latitude === 'number' ? d.latitude : undefined,
            lng: typeof d.longitude === 'number' ? d.longitude : undefined,
            provider: endpoint.includes('ipwho') ? 'ipwho' : 'ipapi',
          });
        }
      }
    } catch {}
  }

  return res.json({ success: false, label: 'Current Location', city: '' });
});

app.get('/api/catalog', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const rawLimit = Number(req.query.limit);
  const rawOffset = Number(req.query.offset);
  const hasPagination = Number.isFinite(rawLimit) && rawLimit > 0;
  const limit = hasPagination ? Math.min(200, Math.floor(rawLimit)) : null;
  const offset = Number.isFinite(rawOffset) && rawOffset >= 0 ? Math.floor(rawOffset) : 0;

  const respondWithPagination = (basePayload: any) => {
    const allProds = basePayload.products || [];
    const pagedProds = limit !== null ? allProds.slice(offset, offset + limit) : allProds;
    return res.json({
      ...basePayload,
      products: pagedProds,
      pagination: {
        total: allProds.length,
        limit: limit ?? allProds.length,
        offset,
        hasMore: limit !== null ? offset + limit < allProds.length : false,
      },
    });
  };

  if (catalogCache.data && Date.now() - catalogCache.ts < CATALOG_CACHE_TTL_MS && req.query.fresh !== '1') {
    res.setHeader('X-Cache', 'HIT');
    return respondWithPagination(catalogCache.data);
  }
  res.setHeader('X-Cache', 'MISS');

  if (!supabaseAdmin) {
    const fb = { categories: FALLBACK_CATEGORIES, products: FALLBACK_PRODUCTS, spotlights: null, source: 'fallback' };
    catalogCache.ts = Date.now();
    catalogCache.data = fb;
    return respondWithPagination(fb);
  }
  try {
    if (!catalogInFlight || req.query.fresh === '1') {
      catalogInFlight = withTimeout(
        Promise.all([
          supabaseAdmin.from('categories').select('*').order('sort_order', { ascending: true }),
          supabaseAdmin.from('products').select('*').order('sort_order', { ascending: true }),
          supabaseAdmin.from('featured_spotlights').select('*').order('sort_order', { ascending: true }),
        ]),
        2500
      );
    }
    const [catRes, prodRes, spotRes] = await catalogInFlight;
    catalogInFlight = null;

    const hasDbCats = !catRes.error && Array.isArray(catRes.data) && catRes.data.length > 0;
    const hasDbProds = !prodRes.error && Array.isArray(prodRes.data) && prodRes.data.length > 0;

    // Authoritative Supabase control: when Supabase has rows, honour is_active/in_stock & deletions directly!
    const categories = (hasDbCats ? catRes.data! : FALLBACK_CATEGORIES)
      .filter((c: any) => c.is_active !== false && c.mode !== 'cafe' && !String(c.id).startsWith('cafe-'))
      .sort((a: any, b: any) => Number(a.sort_order ?? 99) - Number(b.sort_order ?? 99));

    const fallbackProdById = new Map(FALLBACK_PRODUCTS.map((p) => [p.id, p]));
    const products = (hasDbProds ? prodRes.data! : FALLBACK_PRODUCTS)
      .filter((p: any) => p.in_stock !== false && p.mode !== 'cafe' && !String(p.id).startsWith('cafe-'))
      .map((p: any) => {
        const fb = fallbackProdById.get(p.id);
        return {
          ...p,
          category_id: p.category_id || fb?.category_id || 'snacks',
          image_url: p.image_url || fb?.image_url || '/products/bisleri-1l.png',
        };
      })
      .sort((a: any, b: any) => Number(a.sort_order ?? 999) - Number(b.sort_order ?? 999));

    const hasDbSpotlights = !spotRes.error && Array.isArray(spotRes.data) && spotRes.data.length > 0;
    const spotlights = hasDbSpotlights
      ? spotRes.data!.filter((s: any) => s.is_active !== false)
      : null;

    const payload = {
      categories,
      products,
      spotlights,
      source: hasDbProds ? 'supabase' : 'fallback',
    };
    catalogCache.ts = Date.now();
    catalogCache.data = payload;
    return respondWithPagination(payload);
  } catch {
    catalogInFlight = null;
    const fbPayload = catalogCache.data || { categories: FALLBACK_CATEGORIES, products: FALLBACK_PRODUCTS, spotlights: null, source: 'fallback' };
    catalogCache.ts = Date.now() - CATALOG_CACHE_TTL_MS + 10_000;
    catalogCache.data = fbPayload;
    return respondWithPagination(fbPayload);
  }
});

// ---------------------------------------------------------------------------
// Protected Railway Endpoints (Server-Side RailKit Key Only)
// ---------------------------------------------------------------------------
function isTransientNetworkError(msg?: string): boolean {
  const s = String(msg || '').toLowerCase();
  return (
    s.includes('fetch failed') ||
    s.includes('timeout') ||
    s.includes('circuit open') ||
    s.includes('econn') ||
    s.includes('enotfound') ||
    s.includes('etimedout') ||
    s.includes('socket') ||
    s.includes('network')
  );
}

app.get('/api/pnr/:pnr', railkitLimiter, async (req, res) => {
  const pnr = String(req.params.pnr || '').replace(/\D/g, '');
  if (pnr.length !== 10) {
    return res.status(400).json({ success: false, error: 'Please enter a valid 10-digit PNR number.' });
  }

  try {
    await ensureRailkitKey();
    let pnrRes = await callRailkitGuarded(() => checkPNRStatus(pnr), 12000);

    if ((!pnrRes || !pnrRes.success) && isTransientNetworkError(pnrRes?.error)) {
      await ensureRailkitKey(true);
      pnrRes = await callRailkitGuarded(() => checkPNRStatus(pnr), 12000);
    }

    if (!pnrRes || !pnrRes.success || !pnrRes.data) {
      const transient = isTransientNetworkError(pnrRes?.error);
      return res.status(transient ? 503 : 404).json({
        success: false,
        retryable: transient,
        error: transient
          ? 'Live railway server is temporarily unreachable. Please check internet access and retry.'
          : pnrRes?.error || 'Could not find valid PNR details. Please verify your 10-digit PNR.',
      });
    }

    const pnrData = pnrRes.data;
    const trainNumber = String(pnrData?.train?.number || '').trim();
    const trainName = String(pnrData?.train?.name || 'Express Train').trim();
    const dateOfJourney = pnrData?.journey?.dateOfJourney || '';
    const formattedDate = toDDMMYYYY(dateOfJourney);

    const firstPassenger = Array.isArray(pnrData.passengers) ? pnrData.passengers[0] : null;
    const coach =
      firstPassenger?.current?.coach ||
      firstPassenger?.booking?.coach ||
      pnrData?.journey?.class ||
      'Coach';
    const berthNo = firstPassenger?.current?.berthNo || firstPassenger?.booking?.berthNo || '';
    const berthCode = firstPassenger?.current?.berthCode || firstPassenger?.booking?.berthCode || '';
    const seatDisplay = berthNo ? `${berthNo}${berthCode ? ` (${berthCode})` : ''}` : 'Confirmed';

    let routeStations: ReturnType<typeof extractRouteStations> = [];
    let liveTimeline: any[] = [];
    let liveData: any = null;

    if (trainNumber) {
      const [infoRes, liveRes] = await Promise.allSettled([
        getTrainInfo(trainNumber),
        trackTrainSmart(trainNumber, formattedDate, true),
      ]);

      if (infoRes.status === 'fulfilled' && infoRes.value?.success && infoRes.value?.data) {
        routeStations = extractRouteStations(infoRes.value.data);
      }
      if (liveRes.status === 'fulfilled' && liveRes.value?.data) {
        liveData = liveRes.value.data;
        liveTimeline = Array.isArray(liveData.timeline) ? liveData.timeline : [];
      }
    }

    const serviceability = evaluateAnvtServiceability({
      routeStations,
      liveTimeline,
      boardingCode: pnrData?.journey?.boardingPoint?.code || pnrData?.journey?.source?.code,
      destinationCode: pnrData?.journey?.destination?.code,
    });

    const authUser = await resolveAuthenticatedUser(req);
    if (supabaseAdmin && authUser?.id && !authUser.isPreview && isValidUuid(authUser.id)) {
      supabaseAdmin
        .from('pnr_checks')
        .insert({
          user_id: authUser.id,
          lookup_type: 'pnr',
          pnr_number: pnr,
          train_number: trainNumber,
          train_name: trainName,
          journey_date: formattedDate,
          coach: String(coach),
          seat_number: String(seatDisplay),
          is_anvt_serviceable: serviceability.isArrivingAtAnvt,
          raw_summary: {
            source: pnrData?.journey?.source,
            destination: pnrData?.journey?.destination,
            boardingPoint: pnrData?.journey?.boardingPoint,
            chart: pnrData?.chart,
          },
        })
        .then(() => {}, () => {});
    }

    return res.json({
      success: true,
      data: {
        pnr,
        trainNumber,
        trainName,
        coach: String(coach),
        seatNumber: String(seatDisplay),
        travelClass: pnrData?.journey?.class || '',
        dateOfJourney,
        formattedDate,
        source: pnrData?.journey?.source || null,
        destination: pnrData?.journey?.destination || null,
        boardingPoint: pnrData?.journey?.boardingPoint || null,
        chartStatus: pnrData?.chart?.status || '',
        passengers: pnrData?.passengers || [],
        routeStations,
        liveStatus: liveData,
        serviceability,
      },
    });
  } catch (err: any) {
    const transient = isTransientNetworkError(err?.message);
    return res.status(transient ? 503 : 500).json({
      success: false,
      retryable: transient,
      error: transient
        ? 'Live PNR server took too long to respond. Please tap retry.'
        : err?.message || 'RailKit API error while verifying PNR.',
    });
  }
});

app.get('/api/train/:trainNo/live', railkitLimiter, async (req, res) => {
  const trainNo = String(req.params.trainNo || '').replace(/\D/g, '');
  const rawDate = String(req.query.date || '');
  const dateStr = toDDMMYYYY(rawDate);
  const autoFallback = req.query.exact !== '1';

  if (trainNo.length !== 5) {
    return res.status(400).json({ success: false, error: 'Please enter a valid 5-digit train number.' });
  }

  try {
    const cacheKey = `${trainNo}:${autoFallback ? 'auto' : dateStr}`;
    const cached = liveTrainServerCache.get(cacheKey);
    if (cached && Date.now() - cached.ts < LIVE_SERVER_CACHE_MS) {
      return res.json(cached.payload);
    }

    await ensureRailkitKey();
    const [smartLive, infoRes] = await Promise.allSettled([
      callRailkitGuarded(() => trackTrainSmart(trainNo, dateStr, autoFallback), 9000),
      callRailkitGuarded(() => getTrainInfo(trainNo), 8000),
    ]);

    const liveData = smartLive.status === 'fulfilled' ? smartLive.value.data : null;
    const usedDate = smartLive.status === 'fulfilled' ? smartLive.value.usedDate : dateStr;

    const infoData = infoRes.status === 'fulfilled' && infoRes.value?.success ? infoRes.value.data : null;
    const infoTransientErr =
      infoRes.status === 'fulfilled' && !infoRes.value?.success && isTransientNetworkError(infoRes.value?.error);
    const routeStations = infoData ? extractRouteStations(infoData) : [];

    if (!liveData && (!infoData || !autoFallback)) {
      return res.status(infoTransientErr ? 503 : 404).json({
        success: false,
        retryable: Boolean(infoTransientErr),
        error: infoTransientErr
          ? 'Live railway server is temporarily unreachable. Please check internet access and retry.'
          : !autoFallback
          ? `No active running train found for #${trainNo} on ${dateStr}. Select a running departure date.`
          : 'No live status or schedule found for this train number.',
      });
    }

    const timeline = Array.isArray(liveData?.timeline) ? liveData.timeline : [];
    const trainName = liveData?.trainName || infoData?.trainInfo?.train_name || `Train #${trainNo}`;
    const serviceability = evaluateAnvtServiceability({ routeStations, liveTimeline: timeline });

    const authUser = await resolveAuthenticatedUser(req);
    if (supabaseAdmin && authUser?.id && !authUser.isPreview && isValidUuid(authUser.id)) {
      supabaseAdmin
        .from('pnr_checks')
        .insert({
          user_id: authUser.id,
          lookup_type: 'live_status',
          train_number: trainNo,
          train_name: trainName,
          journey_date: usedDate,
          is_anvt_serviceable: serviceability.isArrivingAtAnvt,
          raw_summary: {
            statusNote: liveData?.statusNote || null,
            currentStationCode: liveData?.currentStationCode || null,
          },
        })
        .then(() => {}, () => {});
    }

    const payload = {
      success: true,
      data: {
        trainNumber: trainNo,
        trainName,
        date: usedDate,
        statusNote: liveData?.statusNote || 'Scheduled timetable loaded (Live run starts near departure)',
        lastUpdate: liveData?.lastUpdate || null,
        currentStationCode: liveData?.currentStationCode || null,
        progress: liveData?.progress || null,
        timeline,
        routeStations,
        coachPosition: Array.isArray(liveData?.coachPosition) ? liveData.coachPosition : null,
        trainInfo: infoData?.trainInfo || null,
        serviceability,
      },
    };
    liveTrainServerCache.set(cacheKey, { ts: Date.now(), payload });
    return res.json(payload);
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: err?.message || 'Error fetching live train status.',
    });
  }
});

app.get('/api/train/search', railkitLimiter, async (req, res) => {
  const q = String(req.query.q || '').trim();
  if (q.length < 2) {
    return res.json({ success: true, trains: [] });
  }
  try {
    await ensureRailkitKey();
    const result = /^\d+$/.test(q)
      ? await callRailkitGuarded(() => trainByNumber(q))
      : await callRailkitGuarded(() => trainsByName(q));
    const list = Array.isArray(result?.data) ? result.data : Array.isArray(result?.data?.trains) ? result.data.trains : [];
    return res.json({ success: true, trains: list });
  } catch (err: any) {
    return res.status(isTransientNetworkError(err?.message) ? 503 : 500).json({ success: false, error: err?.message || 'Train search failed', trains: [] });
  }
});

app.get('/api/station/:code/live', railkitLimiter, async (req, res) => {
  const code = String(req.params.code || 'ANVT').toUpperCase();
  const hours = Number(req.query.hours || 4);
  const validHours = hours === 2 || hours === 8 ? hours : 4;
  try {
    await ensureRailkitKey();
    const result = await callRailkitGuarded(() => liveAtStation(code, validHours));
    return res.json(result);
  } catch (err: any) {
    return res.status(isTransientNetworkError(err?.message) ? 503 : 500).json({ success: false, error: err?.message || 'Live station error' });
  }
});

// ---------------------------------------------------------------------------
// Customer Orders (Server-Computed Pricing, GST, Splitting & Vendor Assignment)
// ---------------------------------------------------------------------------
app.get('/api/orders', requireAuth, async (req, res) => {
  const authUser = (req as any).authUser;
  const memList = Array.from(memoryOrders.values())
    .filter((o) => (authUser.isPreview ? o.user_id === 'preview-user' : o.user_id === authUser.id))
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));

  if (!supabaseAdmin || authUser.isPreview || !isValidUuid(authUser.id)) {
    return res.json({ success: true, orders: memList });
  }

  try {
    const { data, error } = await supabaseAdmin
      .from('orders')
      .select('*')
      .eq('user_id', authUser.id)
      .order('created_at', { ascending: false })
      .limit(25);
    if (error) {
      return res.json({ success: true, orders: memList });
    }
    const mergedMap = new Map<string, any>();
    for (const o of memList) mergedMap.set(o.order_code, o);
    for (const o of data || []) mergedMap.set(o.order_code, o);
    const combined = Array.from(mergedMap.values()).sort(
      (a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)
    );
    return res.json({ success: true, orders: combined });
  } catch {
    return res.json({ success: true, orders: memList });
  }
});

app.post('/api/orders', requireAuth, writeLimiter, async (req, res) => {
  const authUser = (req as any).authUser;
  const payload = req.body || {};
  const idemRaw = String(req.header('x-idempotency-key') || payload.idempotency_key || '').trim();
  const idemCacheKey = idemRaw ? `${authUser.id}:${idemRaw}` : '';
  if (idemCacheKey) {
    const existing = orderIdempotencyCache.get(idemCacheKey);
    if (existing && Date.now() - existing.ts < ORDER_IDEM_TTL_MS) {
      return res.json({ success: true, order: existing.order, idempotentReplay: true });
    }
  }
  const trainNumber = String(payload.train_number || '').trim();
  const coach = String(payload.coach || '').trim().toUpperCase();
  const seatNumber = String(payload.seat_number || '').trim();
  const items = Array.isArray(payload.items) ? payload.items : [];

  if (!trainNumber || items.length === 0) {
    return res.status(400).json({
      success: false,
      error: 'Valid train run and at least one cart item are required.',
    });
  }
  if (!coach || coach === 'COACH' || !seatNumber || seatNumber.toLowerCase() === 'select seat') {
    return res.status(400).json({
      success: false,
      error: 'Please enter a valid Coach and Seat number before placing your order.',
    });
  }

  // Enforce 20-minute ANVT cutoff server-side when client sends minutesRemaining
  if (typeof payload.anvt_minutes_remaining === 'number' && payload.anvt_minutes_remaining <= 20) {
    return res.status(409).json({
      success: false,
      cutoffLocked: true,
      error: 'Ordering portal locked — Orders close 20 mins before ANVT arrival.',
    });
  }

  let validatedPhone: string | null = null;
  if (payload.user_phone) {
    const phoneCheck = validateIndianMobileServer(String(payload.user_phone));
    if (!phoneCheck.ok) {
      return res.status(400).json({
        success: false,
        error: phoneCheck.error,
      });
    }
    validatedPhone = phoneCheck.normalized;
  }

  const safeUserId = !authUser.isPreview && isValidUuid(authUser.id) ? authUser.id : null;
  let catalogProducts = FALLBACK_PRODUCTS;
  let storeFeeOverrides: any = {};
  let userProfileOverrides: any = {};
  if (supabaseAdmin) {
    try {
      const [storeRes, profRes, prodsRes] = await withTimeout(
        Promise.all([
          supabaseAdmin
            .from('store_settings')
            .select('is_open, closed_message, min_free_delivery, delivery_fee, discounted_delivery_fee, handling_fee')
            .eq('station_code', 'ANVT')
            .maybeSingle(),
          safeUserId
            ? supabaseAdmin
                .from('profiles')
                .select('is_blocked, allow_ordering, custom_delivery_fee, custom_min_order')
                .eq('id', safeUserId)
                .maybeSingle()
            : Promise.resolve({ data: null }),
          supabaseAdmin.from('products').select('*').eq('in_stock', true),
        ]),
        2500
      );

      const storeRow = (storeRes as any)?.data;
      if (storeRow && storeRow.is_open === false) {
        return res.status(409).json({
          success: false,
          storeClosed: true,
          error: storeRow.closed_message || 'Currently unavailable',
        });
      }
      if (storeRow) {
        storeFeeOverrides = {
          minFreeDelivery: storeRow.min_free_delivery,
          deliveryFee: storeRow.delivery_fee,
          discountedDeliveryFee: storeRow.discounted_delivery_fee,
          handlingFee: storeRow.handling_fee,
        };
      }
      const prof = (profRes as any)?.data;
      if (prof && ((prof as any).is_blocked || (prof as any).allow_ordering === false)) {
        return res.status(403).json({
          success: false,
          orderingPausedForUser: true,
          error: 'Checkout is currently paused for your account. Contact RailQuick support.',
        });
      }
      if (prof) {
        userProfileOverrides = prof;
      }
      const dbProds = (prodsRes as any)?.data;
      if (dbProds?.length) catalogProducts = dbProds;
    } catch {}
  }

  const {
    enrichedItems,
    categorizedItems,
    vendorAssignments,
    itemTotal,
    gstAmount,
    handlingFee,
    deliveryFee,
    grandTotal,
  } = buildOrderGroupingAndSplits(items, catalogProducts, {
    ...storeFeeOverrides,
    minFreeDelivery: userProfileOverrides.custom_min_order ?? storeFeeOverrides.minFreeDelivery,
    customDeliveryFee: userProfileOverrides.custom_delivery_fee,
  });

  const orderCode = `RQ-${Math.floor(100000 + Math.random() * 900000)}`;
  const nowIso = new Date().toISOString();
  const orderRecord: any = {
    order_code: orderCode,
    user_id: safeUserId,
    user_email: authUser.email || payload.user_email || null,
    user_name: payload.user_name || authUser.fullName || 'RailQuick Passenger',
    user_phone: validatedPhone,
    customer_phone: validatedPhone,
    delivery_location: payload.delivery_location || null,
    pnr_number: payload.pnr_number || null,
    journey_date: payload.journey_date ? String(payload.journey_date) : null,
    train_number: trainNumber,
    train_name: String(payload.train_name || ''),
    coach,
    seat_number: seatNumber,
    station_code: 'ANVT',
    station_name: 'Anand Vihar Terminal',
    items: enrichedItems,
    categorized_items: categorizedItems,
    vendor_assignments: vendorAssignments,
    category_ids: Array.from(new Set(enrichedItems.map((i) => i.category_id).filter(Boolean))),
    item_total: itemTotal,
    gst_amount: gstAmount,
    handling_fee: handlingFee,
    delivery_fee: deliveryFee,
    grand_total: grandTotal,
    payment_method:
      String(payload.payment_method || '').includes('UPI')
        ? String(payload.payment_method)
        : 'UPI Payment (Razorpay)',
    status: 'pending_vendor',
    created_at: nowIso,
  };

  if (supabaseAdmin && !authUser.isPreview && safeUserId) {
    try {
      let insertRes = await supabaseAdmin.from('orders').insert(orderRecord).select().single();
      if (insertRes.error && /column|user_phone|customer_phone|delivery_location|gst_amount|handling_fee|categorized_items|vendor_assignments/i.test(insertRes.error.message || '')) {
        const legacyOrder = { ...orderRecord };
        delete legacyOrder.user_phone;
        delete legacyOrder.delivery_location;
        delete legacyOrder.gst_amount;
        delete legacyOrder.handling_fee;
        delete legacyOrder.categorized_items;
        delete legacyOrder.vendor_assignments;
        insertRes = await supabaseAdmin.from('orders').insert(legacyOrder).select().single();
      }
      if (!insertRes.error && insertRes.data) {
        const data = insertRes.data;
        const splitRows = vendorAssignments.map((v) => ({
          order_id: data.id,
          order_code: data.order_code,
          vendor_id: v.vendor_id,
          vendor_name: v.vendor_name,
          inferred_categories: v.inferred_categories,
          items: v.items,
          subtotal: v.subtotal,
          status: 'pending_vendor',
        }));
        supabaseAdmin.from('vendor_order_splits').insert(splitRows).then(() => {}, () => {});
        markCartSessionCheckedOut(supabaseAdmin, authUser.id);
        recordUserActivityEvent(
          supabaseAdmin,
          authUser,
          {
            user_name: orderRecord.user_name,
            user_email: orderRecord.user_email,
            user_phone: orderRecord.user_phone,
            event_type: 'order_placed',
            event_label: `${data.order_code} • ₹${grandTotal}`,
            train_number: trainNumber,
            pnr_number: payload.pnr_number || null,
            location_label: payload.delivery_location?.label || null,
            metadata: { items: enrichedItems, grand_total: grandTotal },
          },
          req.get('x-skip-analytics') === '1'
        );
        memoryOrders.set(data.order_code, { ...data, user_phone: orderRecord.user_phone });
        const confirmedOrd = { ...data, user_phone: orderRecord.user_phone };
        if (idemCacheKey) orderIdempotencyCache.set(idemCacheKey, { ts: Date.now(), order: confirmedOrd });
        return res.json({ success: true, order: confirmedOrd });
      }
    } catch {}
    // Never report success for an order that was not saved: vendors would not see it.
    return res.status(503).json({ success: false, error: 'Could not place your order. Please try again.' });
  }

  const memOrder = {
    ...orderRecord,
    id: orderCode,
    user_id: authUser.id,
  };
  memoryOrders.set(orderCode, memOrder);
  if (idemCacheKey) orderIdempotencyCache.set(idemCacheKey, { ts: Date.now(), order: memOrder });
  return res.json({ success: true, order: memOrder });
});

app.patch('/api/orders/:id/status', requireAuth, async (req, res) => {
  const authUser = (req as any).authUser;
  const idOrCode = String(req.params.id || '').trim();
  const nextStatus = String(req.body?.status || '').trim().toLowerCase();

  // Customers may only cancel their own order via this endpoint
  if (nextStatus !== 'cancelled') {
    return res.status(403).json({
      success: false,
      error: 'Only the ANVT Vendor Portal can advance preparation and delivery stages.',
    });
  }

  const memMatch = memoryOrders.get(idOrCode);
  if (memMatch && (memMatch.user_id === authUser.id || authUser.isPreview)) {
    memMatch.status = 'cancelled';
    if (Array.isArray(memMatch.vendor_assignments)) {
      memMatch.vendor_assignments = memMatch.vendor_assignments.map((v: any) => ({
        ...v,
        status: 'cancelled',
      }));
    }
    memoryOrders.set(memMatch.order_code, memMatch);
  }

  if (supabaseAdmin && !authUser.isPreview) {
    try {
      const col = idOrCode.startsWith('RQ-') ? 'order_code' : 'id';
      const { data, error } = await supabaseAdmin
        .from('orders')
        .update({ status: 'cancelled' })
        .eq(col, idOrCode)
        .eq('user_id', authUser.id)
        .select()
        .maybeSingle();
      if (!error && data) {
        memoryOrders.set(data.order_code, data);
        return res.json({ success: true, order: data });
      }
    } catch {}
  }

  if (memMatch) {
    return res.json({ success: true, order: memMatch });
  }
  return res.status(404).json({ success: false, error: 'Order not found.' });
});

// ---------------------------------------------------------------------------
// ANVT Vendor Portal & Live Confirmation APIs (PIN Protected)
// ---------------------------------------------------------------------------
app.post('/api/vendor/auth', (req, res) => {
  const pin = String(req.body?.pin || '');
  if (!safePinMatch(pin, VENDOR_ACCESS_PIN)) {
    return res.status(401).json({ success: false, error: 'Invalid ANVT Vendor PIN.' });
  }
  return res.json({ success: true });
});


app.get('/api/vendor/orders', requireVendorAuth, async (_req, res) => {
  const memList = Array.from(memoryOrders.values());
  if (!supabaseAdmin) {
    return res.json({
      success: true,
      orders: memList.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)),
    });
  }
  try {
    const { data } = await supabaseAdmin
      .from('orders')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(40);
    const merged = new Map<string, any>();
    for (const o of memList) merged.set(o.order_code, o);
    for (const o of data || []) merged.set(o.order_code, o);
    const sorted = Array.from(merged.values()).sort(
      (a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)
    );
    return res.json({ success: true, orders: sorted });
  } catch {
    return res.json({ success: true, orders: memList });
  }
});

app.post('/api/vendor/orders/:id/status', requireVendorAuth, async (req, res) => {
  const idOrCode = String(req.params.id || '').trim();
  const nextStatus = String(req.body?.status || 'confirmed').trim().toLowerCase();
  const vendorId = req.body?.vendor_id ? String(req.body.vendor_id) : null;
  const allowed = new Set(['confirmed', 'preparing', 'out_for_delivery', 'at_coach', 'delivered', 'cancelled']);
  if (!allowed.has(nextStatus)) {
    return res.status(400).json({ success: false, error: 'Invalid vendor order status.' });
  }

  const nowIso = new Date().toISOString();
  let updatedOrder: any = null;

  const memMatch =
    memoryOrders.get(idOrCode) ||
    Array.from(memoryOrders.values()).find((o) => o.id === idOrCode || o.order_code === idOrCode);

  const applySplitUpdate = (ord: any) => {
    const splits = Array.isArray(ord.vendor_assignments) ? ord.vendor_assignments : [];
    const nextSplits = splits.map((s: any) =>
      !vendorId || s.vendor_id === vendorId
        ? { ...s, status: nextStatus, confirmed_at: s.confirmed_at || nowIso }
        : s
    );
    const allConfirmed =
      nextSplits.length === 0 || nextSplits.every((s: any) => s.status !== 'pending_vendor');
    return {
      status: allConfirmed ? nextStatus : ord.status,
      vendor_assignments: nextSplits,
      vendor_confirmed_at: ord.vendor_confirmed_at || nowIso,
    };
  };

  if (memMatch) {
    const patch = applySplitUpdate(memMatch);
    updatedOrder = { ...memMatch, ...patch };
    memoryOrders.set(updatedOrder.order_code, updatedOrder);
  }

  if (supabaseAdmin) {
    try {
      const col = idOrCode.startsWith('RQ-') ? 'order_code' : 'id';
      const { data: existing } = await supabaseAdmin
        .from('orders')
        .select('*')
        .eq(col, idOrCode)
        .maybeSingle();
      if (existing) {
        const patch = applySplitUpdate(existing);
        const { data: saved } = await supabaseAdmin
          .from('orders')
          .update(patch)
          .eq('id', existing.id)
          .select()
          .maybeSingle();
        if (saved) {
          updatedOrder = saved;
          memoryOrders.set(saved.order_code, saved);
        }
        const splitQuery = supabaseAdmin
          .from('vendor_order_splits')
          .update({ status: nextStatus, confirmed_at: nowIso })
          .eq('order_id', existing.id);
        if (vendorId) splitQuery.eq('vendor_id', vendorId);
        await splitQuery;
      }
    } catch {}
  }

  if (!updatedOrder) {
    return res.status(404).json({ success: false, error: 'Order not found.' });
  }
  return res.json({ success: true, order: updatedOrder });
});

// ANVT Test Case Seeder (Seeds a realistic multi-category order for testing vendor confirmation)
app.post('/api/test-case/anvt', requireAuth, async (req, res) => {
  const authUser = (req as any).authUser;
  const sampleItems = [
    { id: 'bisleri-1l', quantity: 2 },
    { id: 'kurkure-masala-munch', quantity: 2 },
    { id: 'good-day', quantity: 1 },
    { id: 'dolo-650', quantity: 1 },
    { id: 'electral-ors', quantity: 1 },
    { id: 'paper-napkins', quantity: 1 },
  ];

  const grouped = buildOrderGroupingAndSplits(sampleItems, FALLBACK_PRODUCTS);
  const orderCode = `RQ-ANVT${Math.floor(10 + Math.random() * 89)}`;
  const nowIso = new Date().toISOString();
  const orderRecord: any = {
    order_code: orderCode,
    user_id: authUser.isPreview ? null : authUser.id,
    user_email: authUser.email,
    user_name: authUser.fullName || 'Aarav Sharma (ANVT Test)',
    pnr_number: '2415896320',
    journey_date: toDDMMYYYY(),
    train_number: '12558',
    train_name: 'Sapt Kranti SF Express',
    coach: 'B3',
    seat_number: '24 (SL)',
    station_code: 'ANVT',
    station_name: 'Anand Vihar Terminal',
    items: grouped.enrichedItems,
    categorized_items: grouped.categorizedItems,
    vendor_assignments: grouped.vendorAssignments,
    category_ids: Array.from(new Set(grouped.enrichedItems.map((i) => i.category_id).filter(Boolean))),
    item_total: grouped.itemTotal,
    gst_amount: grouped.gstAmount,
    handling_fee: grouped.handlingFee,
    delivery_fee: grouped.deliveryFee,
    grand_total: grouped.grandTotal,
    payment_method: 'UPI on Seat Delivery',
    status: 'pending_vendor',
    created_at: nowIso,
  };

  if (supabaseAdmin && !authUser.isPreview) {
    try {
      const { data } = await supabaseAdmin.from('orders').insert(orderRecord).select().single();
      if (data) {
        memoryOrders.set(data.order_code, data);
        return res.json({ success: true, order: data });
      }
    } catch {}
  }

  const memOrder = { ...orderRecord, id: orderCode, user_id: authUser.id };
  memoryOrders.set(orderCode, memOrder);
  return res.json({ success: true, order: memOrder });
});

app.post('/api/suggest-product', requireAuth, writeLimiter, async (req, res) => {
  const authUser = (req as any).authUser;
  const payload = req.body || {};
  const queryText = String(payload.suggestion_text || '').trim();
  if (!queryText) {
    return res.status(400).json({ success: false, error: 'Please type a product suggestion.' });
  }
  const safeUserId = !authUser.isPreview && isValidUuid(authUser.id) ? authUser.id : null;
  const skipPersist = req.get('x-skip-analytics') === '1';
  if (supabaseAdmin && !skipPersist) {
    try {
      let prof: any = null;
      if (safeUserId) {
        const profRes = await supabaseAdmin
          .from('profiles')
          .select('preferred_name, full_name, phone')
          .eq('id', safeUserId)
          .maybeSingle();
        prof = profRes.data;
      }
      const row: Record<string, any> = {
        user_id: safeUserId,
        user_email: authUser.email || (payload.user_email ? String(payload.user_email) : null),
        user_name:
          prof?.preferred_name ||
          prof?.full_name ||
          (payload.user_name ? String(payload.user_name) : null) ||
          authUser.fullName ||
          null,
        user_phone: prof?.phone || (payload.user_phone ? String(payload.user_phone) : null),
        mode: 'essentials',
        suggestion_text: queryText,
        train_number: payload.train_number ? String(payload.train_number) : null,
      };
      const ins = await supabaseAdmin.from('product_suggestions').insert(row);
      if (ins.error && /column|user_name|user_phone/i.test(ins.error.message || '')) {
        await supabaseAdmin.from('product_suggestions').insert({
          user_id: safeUserId,
          user_email: authUser.email,
          mode: 'essentials',
          suggestion_text: queryText,
          train_number: payload.train_number ? String(payload.train_number) : null,
        });
      }
    } catch {}
  }
  recordUserActivityEvent(
    supabaseAdmin,
    authUser,
    {
      user_name: payload.user_name,
      user_phone: payload.user_phone,
      event_type: 'product_request',
      event_label: queryText,
      train_number: payload.train_number ? String(payload.train_number) : null,
    },
    skipPersist
  );
  return res.json({ success: true });
});


app.post('/api/train-request', requireAuth, writeLimiter, async (req, res) => {
  const authUser = (req as any).authUser;
  const payload = req.body || {};
  const safeUserId = !authUser.isPreview && isValidUuid(authUser.id) ? authUser.id : null;
  if (supabaseAdmin && req.get('x-skip-analytics') !== '1') {
    try {
      await supabaseAdmin.from('train_requests').insert({
        user_id: safeUserId,
        user_email: authUser.email || null,
        user_name: payload.user_name || authUser.fullName || null,
        user_phone: payload.user_phone || null,
        train_number: payload.train_number || null,
        train_name: payload.train_name || null,
        station_code: payload.station_code || null,
        station_name: payload.station_name || null,
        pnr_number: payload.pnr_number || null,
      });
    } catch {}
  }
  return res.json({ success: true });
});


app.post('/api/contact', requireAuth, writeLimiter, async (req, res) => {
  const authUser = (req as any).authUser;
  const payload = req.body || {};
  if (!payload.full_name || !payload.email || !payload.message) {
    return res.status(400).json({ success: false, error: 'Name, email, and message are required.' });
  }
  const safeUserId = !authUser.isPreview && isValidUuid(authUser.id) ? authUser.id : null;
  if (supabaseAdmin && req.get('x-skip-analytics') !== '1') {
    try {
      const { error } = await supabaseAdmin.from('contact_messages').insert({
        user_id: safeUserId,
        full_name: String(payload.full_name),
        email: String(payload.email),
        phone: payload.phone ? String(payload.phone) : null,
        topic: String(payload.topic || 'General Inquiry'),
        pnr_number: payload.pnr_number ? String(payload.pnr_number) : null,
        message: String(payload.message),
      });
      if (error) {
        return res.status(500).json({ success: false, error: error.message });
      }
    } catch (e: any) {
      return res.status(500).json({ success: false, error: e?.message || 'Failed to save message' });
    }
  }
  return res.json({ success: true });
});


// ---------------------------------------------------------------------------
// Customer Profile, Onboarding & Behavior Analytics APIs
// ---------------------------------------------------------------------------
app.get('/api/profile', requireAuth, async (req, res) => {
  const authUser = (req as any).authUser;
  if (authUser.isPreview) {
    return res.json({ success: true, profile: null });
  }
  const profile = await fetchUserProfileRow(supabaseAdmin, authUser.id);
  return res.json({ success: true, profile });
});

app.post('/api/profile', requireAuth, async (req, res) => {
  const authUser = (req as any).authUser;
  const payload = req.body || {};
  let normalizedPhone: string | undefined;
  if (payload.phone) {
    const check = validateIndianMobileServer(String(payload.phone));
    if (!check.ok) {
      return res.status(400).json({ success: false, error: check.error });
    }
    normalizedPhone = check.normalized;
  }
  const result = await upsertUserProfileRow(supabaseAdmin, authUser, {
    preferred_name: payload.preferred_name ? String(payload.preferred_name) : undefined,
    full_name: payload.full_name ? String(payload.full_name) : undefined,
    phone: normalizedPhone,
    onboarding_completed:
      typeof payload.onboarding_completed === 'boolean' ? payload.onboarding_completed : undefined,
    last_location:
      payload.last_location && typeof payload.last_location === 'object' ? payload.last_location : undefined,
    last_pnr: payload.last_pnr !== undefined ? (payload.last_pnr ? String(payload.last_pnr) : null) : undefined,
    last_train_no:
      payload.last_train_no !== undefined ? (payload.last_train_no ? String(payload.last_train_no) : null) : undefined,
    last_train_name:
      payload.last_train_name !== undefined ? (payload.last_train_name ? String(payload.last_train_name) : null) : undefined,
    last_coach: payload.last_coach !== undefined ? (payload.last_coach ? String(payload.last_coach) : null) : undefined,
    last_seat: payload.last_seat !== undefined ? (payload.last_seat ? String(payload.last_seat) : null) : undefined,
  });
  if (!result.ok) {
    return res.status(result.duplicatePhone ? 409 : 500).json({
      success: false,
      duplicatePhone: Boolean(result.duplicatePhone),
      error: result.error,
    });
  }
  return res.json({ success: true });
});


app.post('/api/analytics/event', requireAuth, (req, res) => {
  const authUser = (req as any).authUser;
  const p = req.body || {};
  if (!p?.event_type) {
    return res.status(400).json({ success: false, error: 'event_type required' });
  }
  recordUserActivityEvent(supabaseAdmin, authUser, p, req.get('x-skip-analytics') === '1');
  return res.json({ success: true });
});


app.post('/api/cart/sync', requireAuth, (req, res) => {
  const authUser = (req as any).authUser;
  const p = req.body || {};
  syncCustomerCartSession(
    supabaseAdmin,
    authUser,
    {
      user_name: p.user_name,
      user_email: p.user_email,
      user_phone: p.user_phone,
      train_number: p.train_number,
      pnr_number: p.pnr_number,
      items: Array.isArray(p.items) ? p.items : [],
      item_count: Number(p.item_count || 0),
      item_total: Number(p.item_total || 0),
      status: p.status,
      location_label: p.location_label,
    },
    req.get('x-skip-analytics') === '1'
  );
  return res.json({ success: true });
});

// ---------------------------------------------------------------------------
// Cloud Speech-to-Text Engine (Groq Whisper Turbo -> Gemini 2.5 Flash -> OpenAI)
// ---------------------------------------------------------------------------
let voiceKeysCache: {
  ts: number;
  groq: string;
  gemini: string;
  openai: string;
} = { ts: 0, groq: '', gemini: '', openai: '' };

function cleanApiKey(val?: string | null): string {
  const s = String(val || '').trim();
  if (!s || /REPLACE_WITH/i.test(s)) return '';
  return s;
}

async function resolveVoiceProviderKeys() {
  if (Date.now() - voiceKeysCache.ts < 60_000) return voiceKeysCache;
  let groq = cleanApiKey(process.env.GROQ_API_KEY);
  let gemini = cleanApiKey(process.env.GEMINI_API_KEY);
  let openai = cleanApiKey(process.env.OPENAI_API_KEY);

  if (supabaseAdmin && (!groq || !gemini || !openai)) {
    try {
      const { data } = await supabaseAdmin
        .from('app_config')
        .select('key, value')
        .in('key', ['groq_api_key', 'gemini_api_key', 'openai_api_key']);
      if (Array.isArray(data)) {
        for (const row of data) {
          const v = cleanApiKey(row.value);
          if (!v) continue;
          if (row.key === 'groq_api_key' && !groq) groq = v;
          if (row.key === 'gemini_api_key' && !gemini) gemini = v;
          if (row.key === 'openai_api_key' && !openai) openai = v;
        }
      }
    } catch {}
  }

  voiceKeysCache = { ts: Date.now(), groq, gemini, openai };
  return voiceKeysCache;
}

app.get('/api/voice/capabilities', async (_req, res) => {
  const keys = await resolveVoiceProviderKeys();
  const provider = keys.groq
    ? 'groq-whisper-large-v3-turbo'
    : keys.gemini
    ? 'gemini-2.5-flash'
    : keys.openai
    ? 'openai-gpt-4o-mini-transcribe'
    : null;
  return res.json({
    cloudSttAvailable: Boolean(provider),
    provider,
    recommendedModels: [
      { id: 'whisper-large-v3-turbo', provider: 'groq', envKey: 'GROQ_API_KEY / app_config.groq_api_key' },
      { id: 'gemini-2.5-flash', provider: 'google', envKey: 'GEMINI_API_KEY / app_config.gemini_api_key' },
      { id: 'gpt-4o-mini-transcribe', provider: 'openai', envKey: 'OPENAI_API_KEY / app_config.openai_api_key' },
    ],
  });
});

app.post('/api/voice/transcribe', requireAuth, writeLimiter, async (req, res) => {
  const { audioBase64, mimeType } = req.body || {};
  const b64 = String(audioBase64 || '').replace(/^data:audio\/[a-zA-Z0-9.+-]+;base64,/, '').trim();
  if (!b64) {
    return res.status(400).json({ success: false, error: 'Recorded audio payload is required.' });
  }
  const buf = Buffer.from(b64, 'base64');
  if (buf.length < 200 || buf.length > 3 * 1024 * 1024) {
    return res.status(400).json({ success: false, error: 'Audio recording length invalid.' });
  }

  const keys = await resolveVoiceProviderKeys();
  if (!keys.groq && !keys.gemini && !keys.openai) {
    return res.status(503).json({
      success: false,
      needsProviderKey: true,
      error: 'Cloud voice-to-text key not configured yet (add groq_api_key or gemini_api_key in app_config).',
    });
  }

  const safeMime = typeof mimeType === 'string' && mimeType.startsWith('audio/') ? mimeType : 'audio/webm';
  const ext = safeMime.includes('mp4') ? 'm4a' : safeMime.includes('ogg') ? 'ogg' : 'webm';
  const vocabHint =
    'Indian train store items: Bisleri, Kurkure, Lays Magic Masala, Good Day, Bourbon, Dolo 650, Electral ORS, Maggi Cuppa, Red Bull, Coca-Cola, Sprite, Dettol, Paper Napkins, Whisper, Vicks VapoRub, Saridon, iPhone 20W charger, Earbuds, Neck pillow, Paani, Dawai.';

  // 1) Groq Whisper Large V3 Turbo (~200-400ms, best Hindi + Hinglish + English accuracy)
  if (keys.groq) {
    try {
      const fd = new FormData();
      fd.append('file', new Blob([buf], { type: safeMime }), `voice.${ext}`);
      fd.append('model', 'whisper-large-v3-turbo');
      fd.append('response_format', 'json');
      fd.append('prompt', vocabHint);
      const r = await withTimeout(
        fetch('https://api.groq.com/openai/v1/audio/transcriptions', {
          method: 'POST',
          headers: { Authorization: `Bearer ${keys.groq}` },
          body: fd,
        }),
        8000
      );
      if (r.ok) {
        const j: any = await r.json();
        let text = String(j?.text || '').trim();
        // If spoken in Hindi (Devanagari script) or conversational sentence, normalize cleanly to English search keywords
        if (text && (/[\u0900-\u097F]/.test(text) || text.split(/\s+/).length > 4)) {
          try {
            const normRes = await withTimeout(
              fetch('https://api.groq.com/openai/v1/chat/completions', {
                method: 'POST',
                headers: {
                  'Content-Type': 'application/json',
                  Authorization: `Bearer ${keys.groq}`,
                },
                body: JSON.stringify({
                  model: 'llama-3.1-8b-instant',
                  temperature: 0,
                  max_tokens: 24,
                  messages: [
                    {
                      role: 'system',
                      content:
                        'Convert the spoken Indian train store voice request into a 1-3 word English product search query (e.g. "Bisleri water", "Kurkure", "Dolo 650", "iPhone charger", "Neck pillow", "Paper napkins", "Electral ORS"). Output ONLY the short search keywords, zero punctuation.',
                    },
                    { role: 'user', content: text },
                  ],
                }),
              }),
              2500
            );
            if (normRes.ok) {
              const nj: any = await normRes.json();
              const cleanKw = String(nj?.choices?.[0]?.message?.content || '')
                .replace(/["`.,!?]/g, '')
                .trim();
              if (cleanKw) text = cleanKw;
            }
          } catch {}
        }
        if (text) return res.json({ success: true, text, provider: 'groq-whisper-large-v3-turbo' });
      }
    } catch {}
  }

  // 2) Google Gemini 2.5 Flash native multimodal audio transcription
  if (keys.gemini) {
    try {
      const r = await withTimeout(
        fetch(
          `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${encodeURIComponent(keys.gemini)}`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              contents: [
                {
                  parts: [
                    {
                      text: `Transcribe the spoken product search query in Roman English / Hindi concisely with ZERO quotes or explanation. Context: ${vocabHint}`,
                    },
                    { inlineData: { mimeType: safeMime, data: buf.toString('base64') } },
                  ],
                },
              ],
            }),
          }
        ),
        9000
      );
      if (r.ok) {
        const j: any = await r.json();
        const text = String(j?.candidates?.[0]?.content?.parts?.[0]?.text || '')
          .replace(/["`]/g, '')
          .trim();
        if (text) return res.json({ success: true, text, provider: 'gemini-2.5-flash' });
      }
    } catch {}
  }

  // 3) OpenAI gpt-4o-mini-transcribe
  if (keys.openai) {
    try {
      const fd = new FormData();
      fd.append('file', new Blob([buf], { type: safeMime }), `voice.${ext}`);
      fd.append('model', 'gpt-4o-mini-transcribe');
      fd.append('prompt', vocabHint);
      const r = await withTimeout(
        fetch('https://api.openai.com/v1/audio/transcriptions', {
          method: 'POST',
          headers: { Authorization: `Bearer ${keys.openai}` },
          body: fd,
        }),
        8000
      );
      if (r.ok) {
        const j: any = await r.json();
        const text = String(j?.text || '').trim();
        if (text) return res.json({ success: true, text, provider: 'openai-gpt-4o-mini-transcribe' });
      }
    } catch {}
  }

  return res.status(502).json({
    success: false,
    error: 'Could not transcribe voice audio cleanly right now. Please try again or type your search.',
  });
});

// Serve frontend: Vite dev middleware in dev, static dist in production
async function startServer() {
  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(__dirname, '..', 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, () => {
    console.log(`RailQuick app & API running on http://localhost:${PORT}`);
  });
}

if (!process.env.VERCEL) {
  startServer();
}

export default app;
