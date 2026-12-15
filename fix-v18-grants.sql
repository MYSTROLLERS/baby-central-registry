-- Baby Central Registry v18 fix: "permission denied for table registries"
-- Paste into Supabase Dashboard > SQL Editor > Run. Safe to re-run.
--
-- Root cause: the original schema created RLS policies but never GRANTed
-- table privileges to the `authenticated` role. RLS policies only filter
-- rows AFTER Postgres table-privilege checks pass, so signed-in users got
-- 42501 permission denied on select/insert/update of registries/profiles.
--
-- Access model after this fix:
--   anon          -> NO direct table access; guest access only via the
--                    security-definer RPCs (get_registry_by_code,
--                    find_registries, mark_item_purchased).
--   authenticated -> select/insert/update/delete on profiles + registries,
--                    restricted by RLS to their own rows only.
--   email_outbox  -> no API-role access at all (trigger + service role only).
--   service_role  -> full access for the email Edge Function / admin.

grant usage on schema public to anon, authenticated;

-- No direct table access for anonymous visitors.
revoke all on table public.profiles, public.registries, public.email_outbox
  from anon;

-- Signed-in parents: table privileges (RLS policies still limit to own rows).
grant select, insert, update, delete
  on table public.profiles, public.registries
  to authenticated;

-- Outbox stays private: written by the security-definer trigger,
-- read/sent by the service-role Edge Function only.
revoke all on table public.email_outbox from authenticated;
grant all on table public.profiles, public.registries, public.email_outbox
  to service_role;

-- registries.short_code default calls gen_short_code() as the inserting
-- (authenticated) user, so that role needs EXECUTE on it.
revoke all on function public.gen_short_code() from public, anon;
grant execute on function public.gen_short_code() to authenticated, service_role;

-- Trigger functions are not meant to be called directly via the API.
-- (Triggers still fire normally; EXECUTE is not checked for trigger calls.)
revoke all on function public.touch_updated_at() from public, anon, authenticated;
revoke all on function public.queue_welcome_email() from public, anon, authenticated;

-- Re-assert guest RPC access (idempotent; harmless if already granted).
revoke all on function public.get_registry_by_code(text) from public;
revoke all on function public.find_registries(text,text,date) from public;
revoke all on function public.mark_item_purchased(text,text,text,boolean) from public;
grant execute on function public.get_registry_by_code(text) to anon, authenticated;
grant execute on function public.find_registries(text,text,date) to anon, authenticated;
grant execute on function public.mark_item_purchased(text,text,text,boolean) to anon, authenticated;

-- Admin/Excel views stay dashboard/service-role only.
revoke all on public.admin_registries, public.admin_items
  from public, anon, authenticated;

-- Make PostgREST pick up the new privileges immediately.
notify pgrst, 'reload schema';

-- Verification: expect authenticated=true for registries/profiles,
-- anon=false everywhere, authenticated=false for email_outbox.
select
  has_table_privilege('authenticated', 'public.registries', 'select')  as auth_registries_select,
  has_table_privilege('authenticated', 'public.registries', 'insert')  as auth_registries_insert,
  has_table_privilege('authenticated', 'public.registries', 'update')  as auth_registries_update,
  has_table_privilege('authenticated', 'public.profiles',   'select')  as auth_profiles_select,
  has_table_privilege('authenticated', 'public.email_outbox','select') as auth_outbox_select,
  has_table_privilege('anon',          'public.registries', 'select')  as anon_registries_select,
  has_table_privilege('anon',          'public.profiles',   'select')  as anon_profiles_select;
