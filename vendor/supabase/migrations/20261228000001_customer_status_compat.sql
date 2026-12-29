-- Run AFTER vendor migrations 001, 002 and 010. Safe to re-run.
-- The customer app creates orders as 'pending_vendor'; let vendor actions advance them.
create or replace function public.vendor_set_order_status(
  p_vendor_order_id uuid, p_vendor_id uuid, p_status text, p_reason text default null
) returns jsonb
language plpgsql security definer set search_path = public as $$
declare vo public.vendor_orders%rowtype; open_left integer; packed_left integer;
begin
  select * into vo from public.vendor_orders
   where id = p_vendor_order_id and vendor_id = p_vendor_id for update;
  if not found then
    if exists (select 1 from public.vendor_order_rejections r
                where r.vendor_order_id = p_vendor_order_id and r.vendor_id = p_vendor_id) then
      raise exception 'Offer reassigned' using errcode = '40001';
    end if;
    raise exception 'Order not found' using errcode = 'P0002';
  end if;

  if p_status = 'packing' and vo.status = 'new' then
    update public.vendor_orders
       set status = 'packing', packing_started_at = now(), offer_expires_at = null, updated_at = now()
     where id = vo.id;
  elsif p_status = 'packed' and vo.status in ('new','packing') then
    update public.vendor_orders
       set status = 'packed', packed_at = now(), offer_expires_at = null,
           packing_started_at = coalesce(packing_started_at, now()), updated_at = now()
     where id = vo.id;
  elsif p_status = 'rejected' and vo.status in ('new','packing') then
    perform public._reassign_order(vo.id, 'rejected', p_reason);
    return to_jsonb(vo) || jsonb_build_object('status', 'rejected', 'reject_reason', left(coalesce(p_reason, ''), 300));
  else
    raise exception 'Invalid transition: % -> %', vo.status, p_status using errcode = '22023';
  end if;

  if p_status = 'packing' then
    update public.orders set status = 'preparing'
     where id::text = vo.order_id and lower(status::text) in ('pending_vendor','confirmed','pending');
  elsif p_status = 'packed' then
    select count(*) into open_left from public.vendor_orders
     where order_id = vo.order_id and status in ('new','packing');
    select count(*) into packed_left from public.vendor_orders
     where order_id = vo.order_id and status in ('packed','handed_over','delivered');
    if open_left = 0 and packed_left > 0 then
      update public.orders set status = 'packed'
       where id::text = vo.order_id and lower(status::text) in ('pending_vendor','confirmed','pending','preparing');
    else
      update public.orders set status = 'preparing'
       where id::text = vo.order_id and lower(status::text) in ('pending_vendor','confirmed','pending');
    end if;
  end if;

  return (select to_jsonb(x) from public.vendor_orders x where x.id = vo.id);
end;
$$;

revoke all on function public.vendor_set_order_status(uuid, uuid, text, text) from public, anon, authenticated;
grant execute on function public.vendor_set_order_status(uuid, uuid, text, text) to service_role;
