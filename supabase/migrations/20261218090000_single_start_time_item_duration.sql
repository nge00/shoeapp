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
