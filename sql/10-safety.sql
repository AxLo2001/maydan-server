-- Maydan Al Hayy: names on the map only for players who want it, and reports about bad names. Safe to run again.
-- (profiles.show_on_map is added in 04-social.sql, which already uses it)

-- the cells of one player draw a picture of where they live: without their permission nobody learns whose cells they are
create or replace function public.cells_in_view(s float8, w float8, n float8, e float8)
returns table (cell text, mine boolean, owner_name text)
language sql stable security definer set search_path = '' as $$
  select c.cell, c.owner = auth.uid(), case when p.show_on_map or p.id = auth.uid() then p.name else 'لاعب' end
  from public.cells c join public.profiles p on p.id = c.owner
  where c.lat between s and n and c.lng between w and e
  limit 3000
$$;

create or replace function public.set_show_on_map(p_on boolean) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  update public.profiles set show_on_map = coalesce(p_on, false) where id = auth.uid();
end $$;

-- ============ reports about names ============
create table if not exists public.name_reports (
  id bigint generated always as identity primary key,
  reporter uuid references auth.users on delete cascade,
  name text not null,
  reason text not null,
  handled boolean not null default false,
  created_at timestamptz not null default now(),
  unique (reporter, name)
);
alter table public.name_reports enable row level security;

create or replace function public.report_name(p_name text, p_reason text) returns void
language plpgsql security definer set search_path = '' as $$
declare uid uuid := auth.uid();
begin
  if uid is null then raise exception 'not signed in'; end if;
  if not exists (select 1 from public.profiles where name = p_name and id <> uid) then return; end if;
  if (select count(*) from public.name_reports where reporter = uid and created_at > now() - interval '1 day') >= 20 then return; end if;
  insert into public.name_reports (reporter, name, reason)
  values (uid, p_name, case when p_reason = 'impersonation' then 'impersonation' else 'offensive' end)
  on conflict (reporter, name) do nothing;
end $$;

-- names the owner has taken away cannot be used again
create table if not exists public.banned_names (name text primary key, created_at timestamptz not null default now());
alter table public.banned_names enable row level security;
create or replace function public.check_name() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if exists (select 1 from public.banned_names where name = lower(trim(new.name))) then
    if tg_op = 'INSERT' then new.name := 'لاعب'; else raise exception 'Name not allowed'; end if;
  end if;
  return new;
end $$;
drop trigger if exists profiles_check_name on public.profiles;
create trigger profiles_check_name before insert or update of name on public.profiles for each row execute function public.check_name();

-- for the owner (maydan-reports): what was reported, and take a reported name away from everyone who uses it
create or replace function public.open_reports() returns table (id bigint, name text, reports bigint, reason text, last_report timestamptz)
language sql stable set search_path = '' as $$
  select min(r.id), r.name, count(*), string_agg(distinct r.reason, ', '), max(r.created_at)
  from public.name_reports r where not r.handled group by r.name order by 3 desc, 5 desc
$$;
create or replace function public.reset_reported_name(p_id bigint) returns integer
language plpgsql set search_path = '' as $$
declare v_name text; n integer;
begin
  select name into v_name from public.name_reports where id = p_id;
  if v_name is null then return 0; end if;
  update public.profiles set name = 'لاعب' where name = v_name;
  get diagnostics n = row_count;
  if lower(trim(v_name)) <> 'لاعب' then insert into public.banned_names (name) values (lower(trim(v_name))) on conflict do nothing; end if;
  update public.name_reports set handled = true where name = v_name;
  return n;
end $$;

revoke all on function public.set_show_on_map(boolean), public.report_name(text, text), public.check_name(), public.open_reports(), public.reset_reported_name(bigint) from public, anon, authenticated;
grant execute on function public.set_show_on_map(boolean), public.report_name(text, text) to authenticated;
