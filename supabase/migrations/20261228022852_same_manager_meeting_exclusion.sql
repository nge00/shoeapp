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
