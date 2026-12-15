-- Baby Central Registry backend (Supabase Postgres)
-- Paste into Supabase Dashboard > SQL Editor > Run. Safe to re-run.
create extension if not exists pgcrypto;

create or replace function public.gen_short_code()
returns text language plpgsql as $$
declare alphabet text := 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; code text := ''; i int;
begin
  for i in 1..6 loop code := code || substr(alphabet, 1 + floor(random()*length(alphabet))::int, 1); end loop;
  return code;
end $$;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  first_name text not null default '', partner_first_name text not null default '',
  last_name text not null default '', phone text not null default '',
  email_tips boolean not null default false,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);

create table if not exists public.registries (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  short_code text not null unique default public.gen_short_code(),
  parents text not null, first_name text not null default '',
  partner_first_name text not null default '', last_name text not null default '',
  due_date date, baby text not null default '',
  searchable boolean not null default true,
  items jsonb not null default '[]'::jsonb check (jsonb_typeof(items) = 'array'),
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create index if not exists registries_owner_idx on public.registries(owner_id);
create index if not exists registries_find_idx on public.registries(lower(last_name), lower(first_name)) where searchable;

create table if not exists public.email_outbox (
  id uuid primary key default gen_random_uuid(),
  registry_id uuid references public.registries(id) on delete cascade,
  kind text not null check (kind in ('welcome','item_purchased')),
  payload jsonb not null default '{}'::jsonb,
  sent_at timestamptz, error text,
  created_at timestamptz not null default now()
);

create or replace function public.touch_updated_at() returns trigger language plpgsql as $$
begin new.updated_at := now(); return new; end $$;
drop trigger if exists profiles_touch on public.profiles;
create trigger profiles_touch before update on public.profiles for each row execute function public.touch_updated_at();
drop trigger if exists registries_touch on public.registries;
create trigger registries_touch before update on public.registries for each row execute function public.touch_updated_at();

create or replace function public.queue_welcome_email() returns trigger language plpgsql security definer set search_path = public as $$
begin insert into public.email_outbox(registry_id, kind) values (new.id, 'welcome'); return new; end $$;
drop trigger if exists registries_welcome on public.registries;
create trigger registries_welcome after insert on public.registries for each row execute function public.queue_welcome_email();

alter table public.profiles enable row level security;
alter table public.registries enable row level security;
alter table public.email_outbox enable row level security; -- no policies: service role / dashboard only

drop policy if exists "own profile" on public.profiles;
create policy "own profile" on public.profiles for all to authenticated
  using (id = auth.uid()) with check (id = auth.uid());
drop policy if exists "own registries" on public.registries;
create policy "own registries" on public.registries for all to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid());

-- Public guest access ONLY through these functions (no direct table reads).
create or replace function public.get_registry_by_code(p_code text)
returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object('id', id, 'short_code', short_code, 'parents', parents,
    'due_date', due_date, 'baby', baby, 'items', items)
  from public.registries where short_code = upper(trim(p_code)) limit 1;
$$;

create or replace function public.find_registries(p_first text, p_last text, p_due date default null)
returns table(short_code text, parents text, due_date date, total_qty int, needed_qty int)
language sql stable security definer set search_path = public as $$
  select r.short_code, r.parents, r.due_date,
    coalesce((select sum(coalesce((it->>'qty')::int,1)) from jsonb_array_elements(r.items) it),0)::int,
    coalesce((select sum(coalesce((it->>'qty')::int,1)) from jsonb_array_elements(r.items) it
              where coalesce((it->>'purchased')::boolean,false) = false),0)::int
  from public.registries r
  where r.searchable
    and (lower(r.first_name) = lower(trim(p_first)) or lower(r.partner_first_name) = lower(trim(p_first)))
    and lower(r.last_name) = lower(trim(p_last))
    and (p_due is null or r.due_date = p_due)
  limit 20;
$$;

create or replace function public.mark_item_purchased(p_code text, p_item_id text, p_by text, p_purchased boolean)
returns jsonb language plpgsql security definer set search_path = public as $$
declare r public.registries; new_items jsonb; item_name text;
begin
  select * into r from public.registries where short_code = upper(trim(p_code)) for update;
  if not found then raise exception 'registry not found'; end if;
  select it->>'name' into item_name from jsonb_array_elements(r.items) it where it->>'id' = p_item_id;
  if item_name is null then raise exception 'item not found'; end if;
  select jsonb_agg(case when it->>'id' = p_item_id
      then it || jsonb_build_object('purchased', p_purchased, 'by', case when p_purchased then left(coalesce(p_by,''),120) else '' end)
      else it end)
    into new_items from jsonb_array_elements(r.items) it;
  update public.registries set items = coalesce(new_items,'[]'::jsonb) where id = r.id;
  if p_purchased then
    insert into public.email_outbox(registry_id, kind, payload)
    values (r.id, 'item_purchased', jsonb_build_object('item_name', item_name, 'by', left(coalesce(p_by,''),120)));
  end if;
  return public.get_registry_by_code(p_code);
end $$;

revoke all on function public.get_registry_by_code(text) from public;
revoke all on function public.find_registries(text,text,date) from public;
revoke all on function public.mark_item_purchased(text,text,text,boolean) from public;
grant execute on function public.get_registry_by_code(text) to anon, authenticated;
grant execute on function public.find_registries(text,text,date) to anon, authenticated;
grant execute on function public.mark_item_purchased(text,text,text,boolean) to anon, authenticated;

-- Store admin / Excel: Dashboard > Table Editor, or SQL editor export CSV.
-- Views are NOT exposed to anon/authenticated API roles.
create or replace view public.admin_registries as
  select r.short_code, r.parents, r.due_date, u.email, p.phone, r.searchable,
         jsonb_array_length(r.items) as item_count, r.created_at, r.updated_at
  from public.registries r join auth.users u on u.id = r.owner_id
  left join public.profiles p on p.id = r.owner_id;
create or replace view public.admin_items as
  select r.short_code, r.parents, r.due_date, it->>'name' as item,
         (it->>'price')::numeric as price, coalesce((it->>'qty')::int,1) as qty,
         coalesce((it->>'purchased')::boolean,false) as purchased, it->>'by' as purchased_by,
         it->>'link' as link
  from public.registries r cross join lateral jsonb_array_elements(r.items) it;
revoke all on public.admin_registries, public.admin_items from anon, authenticated;
