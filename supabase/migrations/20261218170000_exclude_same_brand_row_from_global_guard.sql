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

