# Connecting the customer and vendor apps (test project first)

Both apps must point to the same Supabase TEST project.

1. Do not use a project that already has the earlier M4 or V5 `vendor_*` tables. Their layout differs from the final vendor app. Use a fresh project.
2. SQL editor, in order: customer `supabase/schema.sql`; vendor migrations `...000001`, `...000002`, `...000010`, then `20261228000001_customer_status_compat.sql`.
3. Replace the customer app's `server/index.ts` with the one here (back yours up first).
4. Create a vendor login in Supabase Auth, then:

       insert into public.vendor_users (vendor_id, user_id) values ('00000000-0000-4000-8000-000000000101', '<AUTH_USER_UUID>');
       insert into public.vendor_categories (vendor_id, category_id)
         select '00000000-0000-4000-8000-000000000101', id from public.categories on conflict do nothing;

5. Fill each app's `.env` with the test project's keys. The service-role key stays on the servers only.
6. Turn the vendor store ON, place an order in the customer app (signed in, not preview), accept it, mark it packed, and check the customer tracker.
