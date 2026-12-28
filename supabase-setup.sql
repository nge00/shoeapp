-- Preserve the existing shoeapp table and its records.
alter table public.shoeapp
  add column if not exists brand text,
  add column if not exists payload jsonb,
  add column if not exists updated_at timestamptz not null default now();

create unique index if not exists shoeapp_brand_uidx on public.shoeapp (brand);

create table if not exists public.shoeapp_memberships (
  user_id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique check (username ~ '^[a-z0-9._-]{3,24}$'),
  brand text not null check (brand in ('K2','아이더','WIDEANGLE','다이나핏','노르디스크','NEPA','K2 Safety','EIDER SAFETY','NEPA SAFETY')),
  created_at timestamptz not null default now()
);

-- Server-only administrator sessions. The browser receives only an opaque,
-- short-lived token; the administrator password and service key stay server-side.
create table if not exists public.shoeapp_admin_sessions (
  token_hash text primary key,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
alter table public.shoeapp_admin_sessions enable row level security;
revoke all on table public.shoeapp_admin_sessions from anon, authenticated;
grant all on table public.shoeapp_admin_sessions to service_role;

-- Throttle repeated password guesses by a salted hash of the caller IP.
create table if not exists public.shoeapp_admin_login_limits (
  ip_hash text primary key,
  failures integer not null default 0,
  blocked_until timestamptz,
  updated_at timestamptz not null default now()
);
alter table public.shoeapp_admin_login_limits enable row level security;
revoke all on table public.shoeapp_admin_login_limits from anon, authenticated;
grant all on table public.shoeapp_admin_login_limits to service_role;

create or replace function public.shoeapp_admin_login_allowed(p_ip_hash text)
returns table(allowed boolean)
language sql
security definer
set search_path = ''
as $$
  select not exists (
    select 1 from public.shoeapp_admin_login_limits
    where ip_hash = p_ip_hash and blocked_until > now()
  );
$$;
revoke all on function public.shoeapp_admin_login_allowed(text) from public, anon, authenticated;
grant execute on function public.shoeapp_admin_login_allowed(text) to service_role;

create or replace function public.shoeapp_admin_login_attempt(p_ip_hash text, p_success boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare current_failures integer;
begin
  insert into public.shoeapp_admin_login_limits (ip_hash, failures, blocked_until)
  values (p_ip_hash, 0, null)
  on conflict (ip_hash) do nothing;
  select failures into current_failures from public.shoeapp_admin_login_limits
    where ip_hash = p_ip_hash for update;
  if p_success then
    update public.shoeapp_admin_login_limits set failures = 0, blocked_until = null, updated_at = now()
      where ip_hash = p_ip_hash;
  elsif current_failures >= 4 then
    update public.shoeapp_admin_login_limits set failures = current_failures + 1,
      blocked_until = now() + interval '15 minutes', updated_at = now()
      where ip_hash = p_ip_hash;
  else
    update public.shoeapp_admin_login_limits set failures = current_failures + 1, updated_at = now()
      where ip_hash = p_ip_hash;
  end if;
end;
$$;
revoke all on function public.shoeapp_admin_login_attempt(text, boolean) from public, anon, authenticated;
grant execute on function public.shoeapp_admin_login_attempt(text, boolean) to service_role;

alter table public.shoeapp_memberships enable row level security;
revoke all on table public.shoeapp_memberships from anon, authenticated;
grant select on table public.shoeapp_memberships to authenticated;
drop policy if exists "members can view own shoeapp membership" on public.shoeapp_memberships;
create policy "members can view own shoeapp membership"
  on public.shoeapp_memberships for select to authenticated using (user_id = auth.uid());

create or replace function public.add_shoeapp_membership_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.shoeapp_memberships (user_id, username, brand)
  values (
    new.id,
    lower(new.raw_user_meta_data ->> 'username'),
    new.raw_user_meta_data ->> 'brand'
  );
  return new;
end;
$$;

drop trigger if exists on_shoeapp_user_created on auth.users;
create trigger on_shoeapp_user_created
  after insert on auth.users
  for each row execute procedure public.add_shoeapp_membership_for_new_user();

alter table public.shoeapp enable row level security;
revoke all on table public.shoeapp from anon;
grant select, insert, update on table public.shoeapp to authenticated;

drop policy if exists "shoeapp dashboard state read signed in" on public.shoeapp;
drop policy if exists "shoeapp dashboard state insert signed in" on public.shoeapp;
drop policy if exists "shoeapp dashboard state update signed in" on public.shoeapp;
drop policy if exists "shoeapp users read assigned brand" on public.shoeapp;
create policy "shoeapp users read assigned brand"
  on public.shoeapp for select to authenticated
  using (exists (select 1 from public.shoeapp_memberships m where m.user_id = auth.uid() and m.brand = shoeapp.brand));
drop policy if exists "shoeapp users insert assigned brand" on public.shoeapp;
create policy "shoeapp users insert assigned brand"
  on public.shoeapp for insert to authenticated
  with check (exists (select 1 from public.shoeapp_memberships m where m.user_id = auth.uid() and m.brand = shoeapp.brand));
drop policy if exists "shoeapp users update assigned brand" on public.shoeapp;
create policy "shoeapp users update assigned brand"
  on public.shoeapp for update to authenticated
  using (exists (select 1 from public.shoeapp_memberships m where m.user_id = auth.uid() and m.brand = shoeapp.brand))
  with check (exists (select 1 from public.shoeapp_memberships m where m.user_id = auth.uid() and m.brand = shoeapp.brand));

-- Migrate the old shared-state JSON row into brand-specific rows, keeping the original row.
with brand_list(brand) as (
  values ('K2'),('아이더'),('WIDEANGLE'),('다이나핏'),('노르디스크'),('NEPA'),('K2 Safety'),('EIDER SAFETY'),('NEPA SAFETY')
), legacy as (
  select payload from public.shoeapp where dashboard_id = 'main' limit 1
)
insert into public.shoeapp (brand, payload)
select
  b.brand,
  jsonb_build_object(
    'samples', coalesce((select jsonb_agg(x.value) from jsonb_array_elements(coalesce(l.payload->'samples','[]'::jsonb)) as x(value) where x.value->>'brand'=b.brand),'[]'::jsonb),
    'books', coalesce((select jsonb_agg(x.value) from jsonb_array_elements(coalesce(l.payload->'books','[]'::jsonb)) as x(value) where x.value->>'brand'=b.brand),'[]'::jsonb),
    'season', coalesce(l.payload->'season','""'::jsonb)
  )
from brand_list b cross join legacy l
on conflict (brand) do nothing;

insert into public.shoeapp (brand, payload)
select b.brand, '{"samples":[],"books":[],"season":""}'::jsonb
from (values ('K2'),('아이더'),('WIDEANGLE'),('다이나핏'),('노르디스크'),('NEPA'),('K2 Safety'),('EIDER SAFETY'),('NEPA SAFETY')) as b(brand)
on conflict (brand) do nothing;

-- Return only occupied times for one date. Brand users can check availability
-- across all brands without reading other brands' booking details.
create or replace function public.shoeapp_reserved_slots(p_slot_date date)
returns table(slot_time text)
language sql
stable
security definer
set search_path = ''
as $$
  select distinct b.value->>'time' as slot_time
  from public.shoeapp s
  cross join lateral jsonb_array_elements(coalesce(s.payload->'books', '[]'::jsonb)) as b(value)
  where s.brand is not null
    and (b.value->>'completed') is distinct from 'true'
    and b.value->>'date' = p_slot_date::text
    and nullif(b.value->>'time', '') is not null;
$$;
revoke all on function public.shoeapp_reserved_slots(date) from public, anon;
grant execute on function public.shoeapp_reserved_slots(date) to authenticated;

-- Serialize booking writes and reject duplicate active date/time slots across
-- brands. A transaction advisory lock closes the race between simultaneous
-- requests; completed meetings release their slot.
create or replace function public.enforce_shoeapp_booking_slot()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if jsonb_typeof(coalesce(new.payload->'books', '[]'::jsonb)) <> 'array' then
    return new;
  end if;

  perform pg_advisory_xact_lock(hashtextextended('shoeapp_booking_slots', 0));

  if exists (
    select 1
    from jsonb_array_elements(coalesce(new.payload->'books', '[]'::jsonb)) with ordinality as a(value, position)
    join jsonb_array_elements(coalesce(new.payload->'books', '[]'::jsonb)) with ordinality as b(value, position)
      on a.value->>'date' = b.value->>'date'
     and a.value->>'time' = b.value->>'time'
     and a.position < b.position
    where (a.value->>'completed') is distinct from 'true'
      and (b.value->>'completed') is distinct from 'true'
      and nullif(a.value->>'date', '') is not null
      and nullif(a.value->>'time', '') is not null
  ) then
    raise exception '이미 예약된 날짜와 시간입니다.'
      using errcode = '23505', constraint = 'shoeapp_booking_slot_unique';
  end if;

  if exists (
    select 1
    from public.shoeapp other
    cross join lateral jsonb_array_elements(coalesce(other.payload->'books', '[]'::jsonb)) as existing(value)
    join lateral jsonb_array_elements(coalesce(new.payload->'books', '[]'::jsonb)) as candidate(value)
      on candidate.value->>'date' = existing.value->>'date'
     and candidate.value->>'time' = existing.value->>'time'
    where other.brand is not null
      and other.brand is distinct from new.brand
      and (existing.value->>'completed') is distinct from 'true'
      and (candidate.value->>'completed') is distinct from 'true'
      and nullif(candidate.value->>'date', '') is not null
      and nullif(candidate.value->>'time', '') is not null
  ) then
    raise exception '이미 다른 브랜드가 예약한 날짜와 시간입니다.'
      using errcode = '23505', constraint = 'shoeapp_booking_slot_unique';
  end if;

  return new;
end;
$$;
drop trigger if exists shoeapp_booking_slot_guard on public.shoeapp;
create trigger shoeapp_booking_slot_guard
  before insert or update of payload on public.shoeapp
  for each row execute function public.enforce_shoeapp_booking_slot();
-- Repair general-member availability lookup and preserve database-side duplicate protection.
-- Brand members see occupied times only. Reservation details remain protected by RLS.
create or replace function public.shoeapp_reserved_slots(p_slot_date date)
returns table(slot_time text)
language sql
stable
security definer
set search_path = ''
as $$
  select distinct b.value->>'time' as slot_time
  from public.shoeapp s
  cross join lateral jsonb_array_elements(coalesce(s.payload->'books', '[]'::jsonb)) as b(value)
  where s.brand is not null
    and (b.value->>'completed') is distinct from 'true'
    and b.value->>'date' = p_slot_date::text
    and nullif(b.value->>'time', '') is not null;
$$;
revoke all on function public.shoeapp_reserved_slots(date) from public, anon;
grant execute on function public.shoeapp_reserved_slots(date) to authenticated;

create or replace function public.enforce_shoeapp_booking_slot()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if jsonb_typeof(coalesce(new.payload->'books', '[]'::jsonb)) <> 'array' then
    return new;
  end if;

  perform pg_advisory_xact_lock(hashtextextended('shoeapp_booking_slots', 0));

  if exists (
    select 1
    from jsonb_array_elements(coalesce(new.payload->'books', '[]'::jsonb)) with ordinality as a(value, position)
    join jsonb_array_elements(coalesce(new.payload->'books', '[]'::jsonb)) with ordinality as b(value, position)
      on a.value->>'date' = b.value->>'date'
     and a.value->>'time' = b.value->>'time'
     and a.position < b.position
    where (a.value->>'completed') is distinct from 'true'
      and (b.value->>'completed') is distinct from 'true'
      and nullif(a.value->>'date', '') is not null
      and nullif(a.value->>'time', '') is not null
  ) then
    raise exception '이미 예약된 날짜와 시간입니다.'
      using errcode = '23505', constraint = 'shoeapp_booking_slot_unique';
  end if;

  if exists (
    select 1
    from public.shoeapp other
    cross join lateral jsonb_array_elements(coalesce(other.payload->'books', '[]'::jsonb)) as existing(value)
    join lateral jsonb_array_elements(coalesce(new.payload->'books', '[]'::jsonb)) as candidate(value)
      on candidate.value->>'date' = existing.value->>'date'
     and candidate.value->>'time' = existing.value->>'time'
    where other.brand is not null
      and other.brand is distinct from new.brand
      and (existing.value->>'completed') is distinct from 'true'
      and (candidate.value->>'completed') is distinct from 'true'
      and nullif(candidate.value->>'date', '') is not null
      and nullif(candidate.value->>'time', '') is not null
  ) then
    raise exception '이미 다른 브랜드가 예약한 날짜와 시간입니다.'
      using errcode = '23505', constraint = 'shoeapp_booking_slot_unique';
  end if;

  return new;
end;
$$;
drop trigger if exists shoeapp_booking_slot_guard on public.shoeapp;
create trigger shoeapp_booking_slot_guard
  before insert or update of payload on public.shoeapp
  for each row execute function public.enforce_shoeapp_booking_slot();

notify pgrst, 'reload schema';




-- Approval meeting calendar schedules: slots are shared across brands and editable only by the admin service.
create or replace function public.shoeapp_reserved_slots(p_slot_date date)
returns table(slot_time text)
language sql stable security definer set search_path = '' as $$
  select distinct slots.slot_time from (
    select b.value->>'time' as slot_time
    from public.shoeapp s cross join lateral jsonb_array_elements(coalesce(s.payload->'books','[]'::jsonb)) b(value)
    where s.brand is not null and (b.value->>'completed') is distinct from 'true'
      and b.value->>'date'=p_slot_date::text and nullif(b.value->>'time','') is not null
    union all
    select t.value as slot_time
    from public.shoeapp s cross join lateral jsonb_array_elements(coalesce(s.payload->'schedules','[]'::jsonb)) e(value)
      cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    where s.brand is not null and e.value->>'date'=p_slot_date::text and nullif(t.value,'') is not null
  ) slots;
$$;
revoke all on function public.shoeapp_reserved_slots(date) from public, anon;
grant execute on function public.shoeapp_reserved_slots(date) to authenticated;

create or replace function public.enforce_shoeapp_booking_slot()
returns trigger language plpgsql set search_path = '' as $$
begin
  if tg_op='UPDATE' and coalesce(auth.role(),'') <> 'service_role'
     and coalesce(new.payload->'schedules','[]'::jsonb) is distinct from coalesce(old.payload->'schedules','[]'::jsonb) then
    raise exception '관리자만 관리 일정을 변경할 수 있습니다.' using errcode='42501';
  end if;
  if tg_op='INSERT' and coalesce(auth.role(),'') <> 'service_role'
     and coalesce(new.payload->'schedules','[]'::jsonb) <> '[]'::jsonb then
    raise exception '관리자만 관리 일정을 등록할 수 있습니다.' using errcode='42501';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('shoeapp_booking_slots',0));
  if exists (
    select 1 from jsonb_array_elements(coalesce(new.payload->'books','[]'::jsonb)) with ordinality a(value,pos)
    join jsonb_array_elements(coalesce(new.payload->'books','[]'::jsonb)) with ordinality b(value,pos)
      on a.value->>'date'=b.value->>'date' and a.value->>'time'=b.value->>'time' and a.pos<b.pos
      and a.value->>'groupId' is distinct from b.value->>'groupId'
    where (a.value->>'completed') is distinct from 'true' and (b.value->>'completed') is distinct from 'true'
      and nullif(a.value->>'date','') is not null and nullif(a.value->>'time','') is not null
  ) then raise exception '이미 예약된 날짜와 시간입니다.' using errcode='23505', constraint='shoeapp_booking_slot_unique'; end if;
  if exists (
    select 1 from public.shoeapp other
    cross join lateral jsonb_array_elements(coalesce(other.payload->'books','[]'::jsonb)) existing(value)
    join lateral jsonb_array_elements(coalesce(new.payload->'books','[]'::jsonb)) candidate(value)
      on candidate.value->>'date'=existing.value->>'date' and candidate.value->>'time'=existing.value->>'time'
    where other.brand is not null and other.brand is distinct from new.brand
      and (existing.value->>'completed') is distinct from 'true' and (candidate.value->>'completed') is distinct from 'true'
  ) then raise exception '이미 다른 브랜드가 예약한 날짜와 시간입니다.' using errcode='23505', constraint='shoeapp_booking_slot_unique'; end if;
  if exists (
    select 1 from jsonb_array_elements(coalesce(new.payload->'books','[]'::jsonb)) b(value)
    join public.shoeapp s on s.brand is not null
    cross join lateral jsonb_array_elements(coalesce(s.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    where b.value->>'date'=e.value->>'date' and b.value->>'time'=t.value
      and (b.value->>'completed') is distinct from 'true'
      and nullif(b.value->>'date','') is not null and nullif(b.value->>'time','') is not null
  ) then raise exception '관리자 일정이 등록된 시간에는 미팅을 예약할 수 없습니다.' using errcode='23505', constraint='shoeapp_booking_schedule_unique'; end if;
  if exists (
    select 1 from public.shoeapp s
    cross join lateral jsonb_array_elements(coalesce(s.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    cross join lateral jsonb_array_elements(coalesce(new.payload->'books','[]'::jsonb)) b(value)
    where b.value->>'date'=e.value->>'date' and b.value->>'time'=t.value
      and (b.value->>'completed') is distinct from 'true'
  ) then raise exception '예약된 시간이 포함된 관리 일정은 저장할 수 없습니다.' using errcode='23505', constraint='shoeapp_booking_schedule_unique'; end if;
  return new;
end;
$$;
drop trigger if exists shoeapp_booking_slot_guard on public.shoeapp;
create trigger shoeapp_booking_slot_guard before insert or update of payload on public.shoeapp
for each row execute function public.enforce_shoeapp_booking_slot();
notify pgrst, 'reload schema';


-- V2.9 single start-time reservations; the versioned migration is the source of truth.
create or replace function public.shoeapp_booking_occupied_slots(p_books jsonb)
returns table(slot_date text, slot_time text, group_key text)
language sql immutable
set search_path = ''
as $$
  with active as (
    select b.value,
      coalesce(nullif(b.value->>'groupId',''), nullif(b.value->>'id',''), b.ordinality::text) as grp,
      b.value->>'date' as meeting_date,
      b.value->>'time' as start_time,
      coalesce(nullif(b.value->>'sample',''), nullif(b.value->>'title',''), nullif(b.value->>'id',''), b.ordinality::text) as sample_key
    from jsonb_array_elements(coalesce(p_books,'[]'::jsonb)) with ordinality b(value, ordinality)
    where (b.value->>'completed') is distinct from 'true'
      and b.value->>'date' ~ '^\d{4}-\d{2}-\d{2}$'
      and b.value->>'time' ~ '^(?:0[7-9]|1[0-9]|2[0-3]):(?:00|30)$'
  ), groups as (
    select meeting_date, grp, start_time, count(distinct sample_key)::integer as item_count
    from active group by meeting_date, grp, start_time
  )
  select g.meeting_date,
    to_char((g.start_time::time + make_interval(mins => (n * 30)::integer))::time, 'HH24:MI'),
    g.grp || '|' || g.start_time
  from groups g cross join lateral generate_series(0, greatest(g.item_count-1,0)) n
$$;

create or replace function public.shoeapp_reserved_slots(p_slot_date date, p_brand text default null)
returns table(slot_time text)
language plpgsql stable security definer set search_path = '' as $$
begin
  if auth.uid() is null then return; end if;
  return query
    select distinct x.slot_time from (
      select occupied.slot_time from public.shoeapp s
      cross join lateral public.shoeapp_booking_occupied_slots(s.payload->'books') occupied
      where s.brand is not null and (p_brand is null or s.brand=p_brand) and occupied.slot_date=p_slot_date::text
      union all
      select t.value from public.shoeapp_admin_schedules a
      cross join lateral jsonb_array_elements_text(a.times) t(value)
      where a.schedule_date=p_slot_date and (a.brand is null or a.brand=p_brand)
      union all
      select t.value from public.shoeapp s
      cross join lateral jsonb_array_elements(coalesce(s.payload->'schedules','[]'::jsonb)) e(value)
      cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
      where s.brand is not null and e.value->>'date'=p_slot_date::text
    ) x;
end $$;
revoke all on function public.shoeapp_reserved_slots(date,text) from public,anon;
grant execute on function public.shoeapp_reserved_slots(date,text) to authenticated;

create or replace function public.enforce_shoeapp_booking_slot()
returns trigger language plpgsql set search_path = '' as $$
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    if tg_op='UPDATE' then
      new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}',coalesce(old.payload->'schedules','[]'::jsonb),true);
    else new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}','[]'::jsonb,true); end if;
  end if;
  perform pg_advisory_xact_lock(hashtextextended('shoeapp_booking_slots',0));
  if exists (
    select 1 from public.shoeapp_booking_occupied_slots(new.payload->'books') a
    join public.shoeapp_booking_occupied_slots(new.payload->'books') b on a.slot_date=b.slot_date and a.slot_time=b.slot_time and a.group_key<b.group_key
  ) then raise exception '예약 시간이 다른 미팅과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;
  if exists (
    select 1 from public.shoeapp_booking_occupied_slots(new.payload->'books') b
    join public.shoeapp s on s.brand=new.brand and s.id<>new.id
    cross join lateral public.shoeapp_booking_occupied_slots(s.payload->'books') x
    where b.slot_date=x.slot_date and b.slot_time=x.slot_time
  ) then raise exception '이미 해당 브랜드에서 예약한 시간과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;
  if exists (
    select 1 from public.shoeapp_booking_occupied_slots(new.payload->'books') b
    join public.shoeapp_admin_schedules a on a.schedule_date=b.slot_date::date and (a.brand is null or a.brand=new.brand)
    cross join lateral jsonb_array_elements_text(a.times) t(value) where b.slot_time=t.value
  ) or exists (
    select 1 from public.shoeapp_booking_occupied_slots(new.payload->'books') b
    join public.shoeapp s on s.brand is not null
    cross join lateral jsonb_array_elements(coalesce(s.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    where b.slot_date=e.value->>'date' and b.slot_time=t.value
  ) then raise exception '관리자 일정이 등록된 시간에는 미팅을 예약할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;
  if exists (
    select 1 from jsonb_array_elements(coalesce(new.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    join public.shoeapp_booking_occupied_slots(new.payload->'books') b on b.slot_date=e.value->>'date' and b.slot_time=t.value
  ) then raise exception '예약된 시간이 포함된 관리 일정은 저장할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;
  return new;
end $$;
notify pgrst,'reload schema';


-- 2026-12-18 global meeting slot exclusion
-- Meeting reservations share a single room/time calendar across all brands.
-- Admin schedules remain scoped to their assigned brand (or shared when brand is null).
create or replace function public.shoeapp_reserved_slots(p_slot_date date, p_brand text default null)
returns table(slot_time text)
language plpgsql stable security definer set search_path = '' as $$
begin
  if auth.uid() is null then return; end if;
  return query
    select distinct x.slot_time from (
      select occupied.slot_time from public.shoeapp s
      cross join lateral public.shoeapp_booking_occupied_slots(s.payload->'books') occupied
      where s.brand is not null and occupied.slot_date=p_slot_date::text
      union all
      select t.value from public.shoeapp_admin_schedules a
      cross join lateral jsonb_array_elements_text(a.times) t(value)
      where a.schedule_date=p_slot_date and (a.brand is null or a.brand=p_brand)
      union all
      select t.value from public.shoeapp s
      cross join lateral jsonb_array_elements(coalesce(s.payload->'schedules','[]'::jsonb)) e(value)
      cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
      where s.brand=p_brand and e.value->>'date'=p_slot_date::text
    ) x;
end $$;
revoke all on function public.shoeapp_reserved_slots(date,text) from public,anon;
grant execute on function public.shoeapp_reserved_slots(date,text) to authenticated;

create or replace function public.enforce_shoeapp_booking_slot()
returns trigger language plpgsql set search_path = '' as $$
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    if tg_op='UPDATE' then
      new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}',coalesce(old.payload->'schedules','[]'::jsonb),true);
    else new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}','[]'::jsonb,true); end if;
  end if;
  perform pg_advisory_xact_lock(hashtextextended('shoeapp_booking_slots',0));
  if exists (
    select 1 from public.shoeapp_booking_occupied_slots(new.payload->'books') a
    join public.shoeapp_booking_occupied_slots(new.payload->'books') b on a.slot_date=b.slot_date and a.slot_time=b.slot_time and a.group_key<b.group_key
  ) then raise exception '예약 시간이 다른 미팅과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;
  if exists (
    select 1 from public.shoeapp_booking_occupied_slots(new.payload->'books') b
    join public.shoeapp s on s.id<>new.id
    cross join lateral public.shoeapp_booking_occupied_slots(s.payload->'books') x
    where b.slot_date=x.slot_date and b.slot_time=x.slot_time
  ) then raise exception '다른 브랜드의 미팅이 이미 예약한 시간과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;
  if exists (
    select 1 from public.shoeapp_booking_occupied_slots(new.payload->'books') b
    join public.shoeapp_admin_schedules a on a.schedule_date=b.slot_date::date and (a.brand is null or a.brand=new.brand)
    cross join lateral jsonb_array_elements_text(a.times) t(value) where b.slot_time=t.value
  ) or exists (
    select 1 from public.shoeapp_booking_occupied_slots(new.payload->'books') b
    join public.shoeapp s on s.brand=new.brand
    cross join lateral jsonb_array_elements(coalesce(s.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    where b.slot_date=e.value->>'date' and b.slot_time=t.value
  ) then raise exception '관리자 일정이 등록된 시간에는 미팅을 예약할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;
  if exists (
    select 1 from jsonb_array_elements(coalesce(new.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    join public.shoeapp_booking_occupied_slots(new.payload->'books') b on b.slot_date=e.value->>'date' and b.slot_time=t.value
  ) then raise exception '예약된 시간이 포함된 관리 일정은 저장할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;
  return new;
end $$;
notify pgrst,'reload schema';


-- 2026-12-18 validate only newly added booking slots
-- Revalidate only newly occupied 30-minute slots. Editing samples, confirming
-- progress, or completing an existing booking must not resubmit and reject
-- unrelated bookings that were already stored before the global guard existed.
create or replace function public.shoeapp_booking_added_slots(p_new_books jsonb, p_old_books jsonb)
returns table(slot_date text, slot_time text, group_key text)
language sql immutable set search_path = '' as $$
  with current_slots as (
    select * from public.shoeapp_booking_occupied_slots(p_new_books)
  ), prior_slots as (
    select * from public.shoeapp_booking_occupied_slots(p_old_books)
  )
  select n.slot_date, n.slot_time, n.group_key
  from current_slots n
  where not exists (
    select 1 from prior_slots o
    where o.slot_date=n.slot_date and o.slot_time=n.slot_time and o.group_key=n.group_key
  )
$$;

create or replace function public.enforce_shoeapp_booking_slot()
returns trigger language plpgsql set search_path = '' as $$
declare
  old_books jsonb := '[]'::jsonb;
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    if tg_op='UPDATE' then
      new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}',coalesce(old.payload->'schedules','[]'::jsonb),true);
    else new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}','[]'::jsonb,true); end if;
  end if;
  if tg_op='UPDATE' then old_books:=coalesce(old.payload->'books','[]'::jsonb); end if;
  perform pg_advisory_xact_lock(hashtextextended('shoeapp_booking_slots',0));

  -- Reject a newly added/extended slot that overlaps a different booking in
  -- this payload, while allowing unrelated updates to pre-existing records.
  if exists (
    select 1
    from public.shoeapp_booking_occupied_slots(new.payload->'books') a
    join public.shoeapp_booking_occupied_slots(new.payload->'books') b
      on a.slot_date=b.slot_date and a.slot_time=b.slot_time and a.group_key<b.group_key
    where exists (
      select 1 from public.shoeapp_booking_added_slots(new.payload->'books',old_books) x
      where x.slot_date=a.slot_date and x.slot_time=a.slot_time and x.group_key=a.group_key
    ) or exists (
      select 1 from public.shoeapp_booking_added_slots(new.payload->'books',old_books) x
      where x.slot_date=b.slot_date and x.slot_time=b.slot_time and x.group_key=b.group_key
    )
  ) then raise exception '예약 시간이 다른 미팅과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;

  if exists (
    select 1 from public.shoeapp_booking_added_slots(new.payload->'books',old_books) b
    join public.shoeapp s on s.id<>new.id
    cross join lateral public.shoeapp_booking_occupied_slots(s.payload->'books') x
    where b.slot_date=x.slot_date and b.slot_time=x.slot_time
  ) then raise exception '다른 브랜드의 미팅이 이미 예약한 시간과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;

  if exists (
    select 1 from public.shoeapp_booking_added_slots(new.payload->'books',old_books) b
    join public.shoeapp_admin_schedules a on a.schedule_date=b.slot_date::date and (a.brand is null or a.brand=new.brand)
    cross join lateral jsonb_array_elements_text(a.times) t(value) where b.slot_time=t.value
  ) or exists (
    select 1 from public.shoeapp_booking_added_slots(new.payload->'books',old_books) b
    cross join lateral jsonb_array_elements(coalesce(new.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    where b.slot_date=e.value->>'date' and b.slot_time=t.value
  ) then raise exception '관리자 일정이 등록된 시간에는 미팅을 예약할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;

  -- Legacy schedule changes are checked only when that schedule payload changes.
  if tg_op='INSERT' or new.payload->'schedules' is distinct from old.payload->'schedules' then
    if exists (
      select 1 from jsonb_array_elements(coalesce(new.payload->'schedules','[]'::jsonb)) e(value)
      cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
      join public.shoeapp_booking_occupied_slots(new.payload->'books') b
        on b.slot_date=e.value->>'date' and b.slot_time=t.value
    ) then raise exception '예약된 시간이 포함된 관리 일정은 저장할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;
  end if;

  return new;
end $$;
notify pgrst,'reload schema';


-- 2026-12-18 exclude current brand row from cross-brand booking guard
-- Revalidate only newly occupied 30-minute slots. Editing samples, confirming
-- progress, or completing an existing booking must not resubmit and reject
-- unrelated bookings that were already stored before the global guard existed.
create or replace function public.shoeapp_booking_added_slots(p_new_books jsonb, p_old_books jsonb)
returns table(slot_date text, slot_time text, group_key text)
language sql immutable set search_path = '' as $$
  with current_slots as (
    select * from public.shoeapp_booking_occupied_slots(p_new_books)
  ), prior_slots as (
    select * from public.shoeapp_booking_occupied_slots(p_old_books)
  )
  select n.slot_date, n.slot_time, n.group_key
  from current_slots n
  where not exists (
    select 1 from prior_slots o
    where o.slot_date=n.slot_date and o.slot_time=n.slot_time and o.group_key=n.group_key
  )
$$;

create or replace function public.enforce_shoeapp_booking_slot()
returns trigger language plpgsql set search_path = '' as $$
declare
  old_books jsonb := '[]'::jsonb;
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    if tg_op='UPDATE' then
      new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}',coalesce(old.payload->'schedules','[]'::jsonb),true);
    else new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}','[]'::jsonb,true); end if;
  end if;
  if tg_op='UPDATE' then old_books:=coalesce(old.payload->'books','[]'::jsonb); end if;
  perform pg_advisory_xact_lock(hashtextextended('shoeapp_booking_slots',0));

  -- Reject a newly added/extended slot that overlaps a different booking in
  -- this payload, while allowing unrelated updates to pre-existing records.
  if exists (
    select 1
    from public.shoeapp_booking_occupied_slots(new.payload->'books') a
    join public.shoeapp_booking_occupied_slots(new.payload->'books') b
      on a.slot_date=b.slot_date and a.slot_time=b.slot_time and a.group_key<b.group_key
    where exists (
      select 1 from public.shoeapp_booking_added_slots(new.payload->'books',old_books) x
      where x.slot_date=a.slot_date and x.slot_time=a.slot_time and x.group_key=a.group_key
    ) or exists (
      select 1 from public.shoeapp_booking_added_slots(new.payload->'books',old_books) x
      where x.slot_date=b.slot_date and x.slot_time=b.slot_time and x.group_key=b.group_key
    )
  ) then raise exception '예약 시간이 다른 미팅과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;

  if exists (
    select 1 from public.shoeapp_booking_added_slots(new.payload->'books',old_books) b
    join public.shoeapp s on s.brand<>new.brand
    cross join lateral public.shoeapp_booking_occupied_slots(s.payload->'books') x
    where b.slot_date=x.slot_date and b.slot_time=x.slot_time
  ) then raise exception '다른 브랜드의 미팅이 이미 예약한 시간과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;

  if exists (
    select 1 from public.shoeapp_booking_added_slots(new.payload->'books',old_books) b
    join public.shoeapp_admin_schedules a on a.schedule_date=b.slot_date::date and (a.brand is null or a.brand=new.brand)
    cross join lateral jsonb_array_elements_text(a.times) t(value) where b.slot_time=t.value
  ) or exists (
    select 1 from public.shoeapp_booking_added_slots(new.payload->'books',old_books) b
    cross join lateral jsonb_array_elements(coalesce(new.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    where b.slot_date=e.value->>'date' and b.slot_time=t.value
  ) then raise exception '관리자 일정이 등록된 시간에는 미팅을 예약할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;

  -- Legacy schedule changes are checked only when that schedule payload changes.
  if tg_op='INSERT' or new.payload->'schedules' is distinct from old.payload->'schedules' then
    if exists (
      select 1 from jsonb_array_elements(coalesce(new.payload->'schedules','[]'::jsonb)) e(value)
      cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
      join public.shoeapp_booking_occupied_slots(new.payload->'books') b
        on b.slot_date=e.value->>'date' and b.slot_time=t.value
    ) then raise exception '예약된 시간이 포함된 관리 일정은 저장할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;
  end if;

  return new;
end $$;
notify pgrst,'reload schema';

-- Room-based meeting reservations
-- Room names used by both old and new bookings.
create or replace function public.shoeapp_room_code(p_room text)
returns text language sql immutable set search_path = '' as $$
  select case coalesce(nullif(trim(p_room),''),'미팅룸 A')
    when '미팅룸 A' then 'A' when '소싱본부 신발쇼룸' then 'A'
    when '미팅룸 B' then 'B' when '소싱본부 대회의실' then 'B'
    when '미팅룸 C' then 'C' when '성능평가팀 평가실' then 'C'
    when '미팅룸 D' then 'D' when '그 외 미팅룸' then 'D'
    else trim(p_room) end
$$;

create or replace function public.shoeapp_room_occupied_slots(p_books jsonb)
returns table(slot_date text, slot_time text, group_key text, room_code text)
language sql immutable set search_path = '' as $$
  with normalized as (
    select jsonb_agg(jsonb_set(b.value,'{groupId}',to_jsonb(
      public.shoeapp_room_code(b.value->>'room') || '|' ||
      coalesce(nullif(b.value->>'groupId',''),nullif(b.value->>'id',''),b.ordinality::text)
    ),true) order by b.ordinality) as books
    from jsonb_array_elements(coalesce(p_books,'[]'::jsonb)) with ordinality b(value,ordinality)
  )
  select s.slot_date,s.slot_time,s.group_key,split_part(s.group_key,'|',1)
  from normalized n cross join lateral public.shoeapp_booking_occupied_slots(n.books) s
$$;

create or replace function public.shoeapp_room_added_slots(p_new jsonb,p_old jsonb)
returns table(slot_date text, slot_time text, group_key text, room_code text)
language sql immutable set search_path = '' as $$
  select n.* from public.shoeapp_room_occupied_slots(p_new) n
  where not exists (select 1 from public.shoeapp_room_occupied_slots(p_old) o
    where o.slot_date=n.slot_date and o.slot_time=n.slot_time and o.group_key=n.group_key)
$$;

create or replace function public.shoeapp_reserved_slots(p_slot_date date,p_brand text default null)
returns table(slot_time text)
language plpgsql stable security definer set search_path = '' as $$
begin
  if auth.uid() is null then return; end if;
  return query select distinct x.slot_time from (
    select b.slot_time from public.shoeapp s
    cross join lateral public.shoeapp_room_occupied_slots(s.payload->'books') b
    where b.slot_date=p_slot_date::text and (position('|' in coalesce(p_brand,''))=0
      or b.room_code=public.shoeapp_room_code(split_part(p_brand,'|',2)))
    union all
    select t.value from public.shoeapp_admin_schedules a
    cross join lateral jsonb_array_elements_text(a.times) t(value)
    where a.schedule_date=p_slot_date and (a.brand is null or a.brand=split_part(p_brand,'|',1))
    union all
    select t.value from public.shoeapp s
    cross join lateral jsonb_array_elements(coalesce(s.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    where s.brand=split_part(p_brand,'|',1) and e.value->>'date'=p_slot_date::text
  ) x;
end $$;

create or replace function public.enforce_shoeapp_booking_slot()
returns trigger language plpgsql set search_path = '' as $$
declare
  old_books jsonb := '[]'::jsonb;
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    if tg_op='UPDATE' then
      new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}',coalesce(old.payload->'schedules','[]'::jsonb),true);
    else new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}','[]'::jsonb,true); end if;
  end if;
  if tg_op='UPDATE' then old_books:=coalesce(old.payload->'books','[]'::jsonb); end if;
  perform pg_advisory_xact_lock(hashtextextended('shoeapp_booking_slots',0));

  -- Reject a newly added/extended slot that overlaps a different booking in
  -- this payload, while allowing unrelated updates to pre-existing records.
  if exists (
    select 1
    from public.shoeapp_room_occupied_slots(new.payload->'books') a
    join public.shoeapp_room_occupied_slots(new.payload->'books') b
      on a.slot_date=b.slot_date and a.slot_time=b.slot_time and a.room_code=b.room_code and a.group_key<b.group_key
    where exists (
      select 1 from public.shoeapp_room_added_slots(new.payload->'books',old_books) x
      where x.slot_date=a.slot_date and x.slot_time=a.slot_time and x.group_key=a.group_key
    ) or exists (
      select 1 from public.shoeapp_room_added_slots(new.payload->'books',old_books) x
      where x.slot_date=b.slot_date and x.slot_time=b.slot_time and x.group_key=b.group_key
    )
  ) then raise exception '같은 미팅룸에 이미 예약된 시간과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;

  if exists (
    select 1 from public.shoeapp_room_added_slots(new.payload->'books',old_books) b
    join public.shoeapp s on s.brand<>new.brand
    cross join lateral public.shoeapp_room_occupied_slots(s.payload->'books') x
    where b.slot_date=x.slot_date and b.slot_time=x.slot_time and b.room_code=x.room_code
  ) then raise exception '같은 미팅룸에 이미 예약된 시간과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;

  if exists (
    select 1 from public.shoeapp_room_added_slots(new.payload->'books',old_books) b
    join public.shoeapp_admin_schedules a on a.schedule_date=b.slot_date::date and (a.brand is null or a.brand=new.brand)
    cross join lateral jsonb_array_elements_text(a.times) t(value) where b.slot_time=t.value
  ) or exists (
    select 1 from public.shoeapp_room_added_slots(new.payload->'books',old_books) b
    cross join lateral jsonb_array_elements(coalesce(new.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    where b.slot_date=e.value->>'date' and b.slot_time=t.value
  ) then raise exception '관리자 일정이 등록된 시간에는 미팅을 예약할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;

  -- Legacy schedule changes are checked only when that schedule payload changes.
  if tg_op='INSERT' or new.payload->'schedules' is distinct from old.payload->'schedules' then
    if exists (
      select 1 from jsonb_array_elements(coalesce(new.payload->'schedules','[]'::jsonb)) e(value)
      cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
      join public.shoeapp_room_occupied_slots(new.payload->'books') b
        on b.slot_date=e.value->>'date' and b.slot_time=t.value
    ) then raise exception '예약된 시간이 포함된 관리 일정은 저장할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;
  end if;

  return new;
end $$;
notify pgrst,'reload schema';

-- Meetings also share time across brands assigned to the same manager
-- Meeting conflicts also follow the brands assigned to the same manager.
create or replace function public.shoeapp_same_meeting_manager(p_a text,p_b text)
returns boolean language sql stable set search_path = '' as $$
  select coalesce(p_a=p_b,false) or exists (
    select 1 from public.shoeapp_admin_manager_brands a
    join public.shoeapp_admin_manager_brands b on a.manager_slot=b.manager_slot
    where a.brand=p_a and b.brand=p_b
  )
$$;

create or replace function public.shoeapp_reserved_slots(p_slot_date date,p_brand text default null)
returns table(slot_time text)
language plpgsql stable security definer set search_path = '' as $$
begin
  if auth.uid() is null then return; end if;
  return query select distinct x.slot_time from (
    select b.slot_time from public.shoeapp s
    cross join lateral public.shoeapp_room_occupied_slots(s.payload->'books') b
    where b.slot_date=p_slot_date::text and (position('|' in coalesce(p_brand,''))=0
      or b.room_code=public.shoeapp_room_code(split_part(p_brand,'|',2))
      or public.shoeapp_same_meeting_manager(s.brand,split_part(p_brand,'|',1)))
    union all
    select t.value from public.shoeapp_admin_schedules a
    cross join lateral jsonb_array_elements_text(a.times) t(value)
    where a.schedule_date=p_slot_date and (a.brand is null or a.brand=split_part(p_brand,'|',1))
    union all
    select t.value from public.shoeapp s
    cross join lateral jsonb_array_elements(coalesce(s.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    where s.brand=split_part(p_brand,'|',1) and e.value->>'date'=p_slot_date::text
  ) x;
end $$;

create or replace function public.enforce_shoeapp_booking_slot()
returns trigger language plpgsql set search_path = '' as $$
declare
  old_books jsonb := '[]'::jsonb;
begin
  if coalesce(auth.role(),'') <> 'service_role' then
    if tg_op='UPDATE' then
      new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}',coalesce(old.payload->'schedules','[]'::jsonb),true);
    else new.payload:=jsonb_set(coalesce(new.payload,'{}'::jsonb),'{schedules}','[]'::jsonb,true); end if;
  end if;
  if tg_op='UPDATE' then old_books:=coalesce(old.payload->'books','[]'::jsonb); end if;
  perform pg_advisory_xact_lock(hashtextextended('shoeapp_booking_slots',0));

  -- Reject a newly added/extended slot that overlaps a different booking in
  -- this payload, while allowing unrelated updates to pre-existing records.
  if exists (
    select 1
    from public.shoeapp_room_occupied_slots(new.payload->'books') a
    join public.shoeapp_room_occupied_slots(new.payload->'books') b
      on a.slot_date=b.slot_date and a.slot_time=b.slot_time and a.group_key<b.group_key
    where exists (
      select 1 from public.shoeapp_room_added_slots(new.payload->'books',old_books) x
      where x.slot_date=a.slot_date and x.slot_time=a.slot_time and x.group_key=a.group_key
    ) or exists (
      select 1 from public.shoeapp_room_added_slots(new.payload->'books',old_books) x
      where x.slot_date=b.slot_date and x.slot_time=b.slot_time and x.group_key=b.group_key
    )
  ) then raise exception '같은 미팅룸 또는 담당 브랜드의 미팅 시간과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;

  if exists (
    select 1 from public.shoeapp_room_added_slots(new.payload->'books',old_books) b
    join public.shoeapp s on s.brand<>new.brand
    cross join lateral public.shoeapp_room_occupied_slots(s.payload->'books') x
    where b.slot_date=x.slot_date and b.slot_time=x.slot_time and (b.room_code=x.room_code or public.shoeapp_same_meeting_manager(s.brand,new.brand))
  ) then raise exception '같은 미팅룸 또는 담당 브랜드의 미팅 시간과 겹칩니다.' using errcode='23505',constraint='shoeapp_booking_slot_unique'; end if;

  if exists (
    select 1 from public.shoeapp_room_added_slots(new.payload->'books',old_books) b
    join public.shoeapp_admin_schedules a on a.schedule_date=b.slot_date::date and (a.brand is null or a.brand=new.brand)
    cross join lateral jsonb_array_elements_text(a.times) t(value) where b.slot_time=t.value
  ) or exists (
    select 1 from public.shoeapp_room_added_slots(new.payload->'books',old_books) b
    cross join lateral jsonb_array_elements(coalesce(new.payload->'schedules','[]'::jsonb)) e(value)
    cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
    where b.slot_date=e.value->>'date' and b.slot_time=t.value
  ) then raise exception '관리자 일정이 등록된 시간에는 미팅을 예약할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;

  -- Legacy schedule changes are checked only when that schedule payload changes.
  if tg_op='INSERT' or new.payload->'schedules' is distinct from old.payload->'schedules' then
    if exists (
      select 1 from jsonb_array_elements(coalesce(new.payload->'schedules','[]'::jsonb)) e(value)
      cross join lateral jsonb_array_elements_text(coalesce(e.value->'times','[]'::jsonb)) t(value)
      join public.shoeapp_room_occupied_slots(new.payload->'books') b
        on b.slot_date=e.value->>'date' and b.slot_time=t.value
    ) then raise exception '예약된 시간이 포함된 관리 일정은 저장할 수 없습니다.' using errcode='23505',constraint='shoeapp_booking_schedule_unique'; end if;
  end if;

  return new;
end $$;
notify pgrst,'reload schema';
