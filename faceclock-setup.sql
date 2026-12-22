-- =====================================================================
-- FaceClock database setup (version 2)
-- Paste this whole script into Supabase > SQL Editor and press Run.
-- It is safe to run again later: it never deletes your data.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- Tables ----------------------------------------------------

create table if not exists public.sites (
  id          uuid primary key default gen_random_uuid(),
  name        text not null,
  active      boolean not null default true,
  created_at  timestamptz not null default now()
);

create table if not exists public.jobs (
  id          uuid primary key default gen_random_uuid(),
  code        text not null,
  name        text not null default '',
  active      boolean not null default true,
  created_at  timestamptz not null default now()
);

create table if not exists public.employees (
  id                uuid primary key default gen_random_uuid(),
  name              text not null,
  emp_code          text,
  pay_rate          numeric(10,2) not null default 0,
  active            boolean not null default true,
  face_descriptors  jsonb not null default '[]'::jsonb,
  face_consent_at   timestamptz,
  has_pin           boolean not null default false,
  created_at        timestamptz not null default now()
);

-- PINs are stored hashed, in a table no app user can read directly.
create table if not exists public.employee_pins (
  employee_id  uuid primary key references public.employees(id) on delete cascade,
  pin_hash     text not null
);

create table if not exists public.app_users (
  user_id     uuid primary key references auth.users(id) on delete cascade,
  email       text,
  role        text not null check (role in ('admin','site')),
  site_id     uuid references public.sites(id) on delete set null,
  created_at  timestamptz not null default now()
);

create table if not exists public.punches (
  id           uuid primary key default gen_random_uuid(),
  client_id    text unique,
  employee_id  uuid not null references public.employees(id) on delete cascade,
  site_id      uuid references public.sites(id) on delete set null,
  kind         text not null check (kind in ('in','out','break_start','break_end')),
  ts           timestamptz not null,
  method       text not null check (method in ('face','pin','admin')),
  job_id       uuid references public.jobs(id) on delete set null,
  photo        text,
  lat          double precision,
  lng          double precision,
  note         text,
  created_by   uuid default auth.uid(),
  created_at   timestamptz not null default now()
);
create index if not exists punches_ts_idx     on public.punches (ts);
create index if not exists punches_emp_ts_idx on public.punches (employee_id, ts);

create table if not exists public.settings (
  id    int primary key default 1 check (id = 1),
  data  jsonb not null default '{}'::jsonb
);
insert into public.settings (id) values (1) on conflict (id) do nothing;

-- Site location lock (added in version 2.2)
alter table public.sites add column if not exists lat double precision;
alter table public.sites add column if not exists lng double precision;
alter table public.sites add column if not exists radius_m int not null default 300;

-- ---------- Helper functions -----------------------------------------

create or replace function public.fc_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.app_users where user_id = auth.uid()
$$;

create or replace function public.fc_is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.app_users where user_id = auth.uid() and role = 'admin')
$$;

create or replace function public.fc_site() returns uuid
language sql stable security definer set search_path = public as $$
  select site_id from public.app_users where user_id = auth.uid()
$$;

create or replace function public.fc_has_access() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.app_users where user_id = auth.uid())
$$;

-- Location rules (version 2.2)
create or replace function public.fc_require_location() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select (data->>'requireLocation')::boolean from public.settings where id = 1), false)
$$;
create or replace function public.fc_within_site(p_site uuid, p_lat double precision, p_lng double precision) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((
    select case when s.lat is null or s.lng is null then true
      else 2 * 6371000 * asin(sqrt(
             power(sin(radians(p_lat - s.lat) / 2), 2) +
             cos(radians(s.lat)) * cos(radians(p_lat)) * power(sin(radians(p_lng - s.lng) / 2), 2)
           )) <= s.radius_m end
    from public.sites s where s.id = p_site), true)
$$;

-- Is there an admin yet? (Lets the very first login become the admin.)
create or replace function public.admin_exists() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.app_users where role = 'admin')
$$;

-- The first signed-in person can make themselves the admin. Only works once.
create or replace function public.claim_admin() returns void
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'Sign in first.'; end if;
  perform pg_advisory_xact_lock(4242);
  if exists (select 1 from public.app_users where role = 'admin') then
    raise exception 'An admin already exists. Ask them to give you access.';
  end if;
  insert into public.app_users (user_id, email, role)
  values (auth.uid(), (select email from auth.users where id = auth.uid()), 'admin')
  on conflict (user_id) do update set role = 'admin', site_id = null;
end $$;

-- Admin: give a login access as a site iPad or as another admin.
create or replace function public.grant_access(p_email text, p_role text, p_site uuid)
returns void language plpgsql security definer set search_path = public as $$
declare v_uid uuid;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_role not in ('admin','site') then raise exception 'Role must be admin or site.'; end if;
  if p_role = 'site' and p_site is null then raise exception 'Pick a site for a site iPad login.'; end if;
  select id into v_uid from auth.users where lower(email) = lower(trim(p_email));
  if v_uid is null then
    raise exception 'No login with that email. Create it first in Supabase > Authentication > Users.';
  end if;
  if v_uid = auth.uid() and p_role <> 'admin' then
    raise exception 'You cannot remove your own admin access.';
  end if;
  insert into public.app_users (user_id, email, role, site_id)
  values (v_uid, lower(trim(p_email)), p_role, case when p_role = 'site' then p_site end)
  on conflict (user_id) do update
    set email = excluded.email, role = excluded.role, site_id = excluded.site_id;
end $$;

create or replace function public.revoke_access(p_user uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_user = auth.uid() then raise exception 'You cannot remove your own access.'; end if;
  delete from public.app_users where user_id = p_user;
end $$;

-- Admin: set or clear an employee PIN (4 to 6 digits, must be unique).
create or replace function public.set_pin(p_employee uuid, p_pin text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_pin is null or p_pin = '' then
    delete from public.employee_pins where employee_id = p_employee;
    update public.employees set has_pin = false where id = p_employee;
    return;
  end if;
  if p_pin !~ '^[0-9]{4,6}$' then raise exception 'PIN must be 4 to 6 digits.'; end if;
  if exists (select 1 from public.employee_pins
             where employee_id <> p_employee and pin_hash = crypt(p_pin, pin_hash)) then
    raise exception 'Another employee already uses that PIN.';
  end if;
  insert into public.employee_pins (employee_id, pin_hash, pin_enc)
  values (p_employee, crypt(p_pin, gen_salt('bf', 8)), public.fc_pin_enc(p_pin))
  on conflict (employee_id) do update set pin_hash = excluded.pin_hash, pin_enc = excluded.pin_enc;
  update public.employees set has_pin = true where id = p_employee;
end $$;

-- Site iPads and admins: find the active employee with this PIN.
create or replace function public.pin_lookup(p_pin text) returns uuid
language plpgsql stable security definer set search_path = public, extensions as $$
declare v uuid;
begin
  if not public.fc_has_access() then raise exception 'No access.'; end if;
  if p_pin is null or p_pin !~ '^[0-9]{4,6}$' then return null; end if;
  select p.employee_id into v
  from public.employee_pins p join public.employees e on e.id = p.employee_id
  where e.active and p.pin_hash = crypt(p_pin, p.pin_hash)
  limit 1;
  return v;
end $$;

-- Admin: drop punch photos older than N days to save database space.
create or replace function public.purge_old_photos(p_days int) returns int
language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  update public.punches set photo = null
  where photo is not null and ts < now() - make_interval(days => greatest(p_days, 1));
  get diagnostics n = row_count;
  return n;
end $$;

revoke all on function public.claim_admin()                   from public, anon;
revoke all on function public.grant_access(text, text, uuid)  from public, anon;
revoke all on function public.revoke_access(uuid)             from public, anon;
revoke all on function public.set_pin(uuid, text)             from public, anon;
revoke all on function public.pin_lookup(text)                from public, anon;
revoke all on function public.purge_old_photos(int)           from public, anon;
revoke all on function public.admin_exists()                  from public, anon;
grant execute on function public.claim_admin()                  to authenticated;
grant execute on function public.grant_access(text, text, uuid) to authenticated;
grant execute on function public.revoke_access(uuid)            to authenticated;
grant execute on function public.set_pin(uuid, text)            to authenticated;
grant execute on function public.pin_lookup(text)               to authenticated;
grant execute on function public.purge_old_photos(int)          to authenticated;
grant execute on function public.admin_exists()                 to authenticated;

-- ---------- Security rules (row level security) ----------------------

alter table public.sites         enable row level security;
alter table public.jobs          enable row level security;
alter table public.employees     enable row level security;
alter table public.employee_pins enable row level security;
alter table public.app_users     enable row level security;
alter table public.punches       enable row level security;
alter table public.settings      enable row level security;

revoke all on public.sites, public.jobs, public.employees, public.employee_pins,
              public.app_users, public.punches, public.settings from anon;
revoke all on public.employee_pins from authenticated;
grant select, insert, update, delete on public.sites, public.jobs, public.employees,
              public.punches, public.settings to authenticated;
grant select on public.app_users to authenticated;

-- sites, jobs, employees, settings: anyone with access reads, admins change
do $$
declare t text;
begin
  foreach t in array array['sites','jobs','employees','settings'] loop
    execute format('drop policy if exists fc_read on public.%I', t);
    execute format('drop policy if exists fc_admin_write on public.%I', t);
    execute format('create policy fc_read on public.%I for select to authenticated using (public.fc_has_access())', t);
    execute format('create policy fc_admin_write on public.%I for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin())', t);
  end loop;
end $$;

-- app_users: you see your own row, admins see everyone (changes go through functions)
drop policy if exists fc_read on public.app_users;
create policy fc_read on public.app_users for select to authenticated
  using (user_id = auth.uid() or public.fc_is_admin());

-- punches
drop policy if exists fc_read          on public.punches;
drop policy if exists fc_admin_insert  on public.punches;
drop policy if exists fc_site_insert   on public.punches;
drop policy if exists fc_admin_update  on public.punches;
drop policy if exists fc_admin_delete  on public.punches;

-- Admins see all punches; site iPads only see the last 3 days (to know who is on the clock).
create policy fc_read on public.punches for select to authenticated
  using (public.fc_is_admin() or (public.fc_has_access() and ts > now() - interval '3 days'));

create policy fc_admin_insert on public.punches for insert to authenticated
  with check (public.fc_is_admin());

-- Face required (added in version 2.12): PIN punches only for employees the office marks as an exception.
alter table public.employees add column if not exists face_exempt boolean not null default false;
alter table public.employees add column if not exists pending boolean not null default false;   -- new hire signed up online, not yet approved
create or replace function public.fc_require_face() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select (data->>'requireFace')::boolean from public.settings where id = 1), true)
$$;
grant execute on function public.fc_require_face() to authenticated;
drop policy if exists fc_site_insert on public.punches;

-- A site iPad can only add face/PIN punches for its own site, for "now"
-- (up to 7 days late, so punches saved during an internet outage can catch up).
create policy fc_site_insert on public.punches for insert to authenticated
  with check (
    public.fc_role() = 'site'
    and site_id = public.fc_site()
    and method in ('face','pin')
    and not exists (select 1 from public.employees e where e.id = employee_id and e.pending)
    and (method = 'face' or not public.fc_require_face()
         or exists (select 1 from public.employees e where e.id = employee_id and e.face_exempt))
    and created_by = auth.uid()
    and ts between now() - interval '7 days' and now() + interval '5 minutes'
    and (not public.fc_require_location()
         or (lat is not null and lng is not null and public.fc_within_site(site_id, lat, lng)))
  );

create policy fc_admin_update on public.punches for update to authenticated
  using (public.fc_is_admin()) with check (public.fc_is_admin());
create policy fc_admin_delete on public.punches for delete to authenticated
  using (public.fc_is_admin());

-- ---------- Signed consent for face recognition (added in version 2.1) ----------

create table if not exists public.employee_consents (
  id            uuid primary key default gen_random_uuid(),
  employee_id   uuid not null references public.employees(id) on delete cascade,
  signed_name   text not null,
  signature     text not null,            -- PNG of the finger signature
  consent_text  text not null,            -- exact wording the employee agreed to
  signed_at     timestamptz not null default now(),
  site_id       uuid references public.sites(id) on delete set null,
  method        text not null default 'manager' check (method in ('manager','kiosk')),
  created_by    uuid default auth.uid()
);
create index if not exists employee_consents_emp_idx on public.employee_consents (employee_id, signed_at);
alter table public.employee_consents enable row level security;
revoke all on public.employee_consents from anon;
grant select, insert, delete on public.employee_consents to authenticated;
drop policy if exists fc_admin_all on public.employee_consents;
create policy fc_admin_all on public.employee_consents for all to authenticated
  using (public.fc_is_admin()) with check (public.fc_is_admin());

-- First-time setup at a site iPad: the employee proves who they are with their PIN,
-- signs the consent, and their face is saved. Only works if they have no face on file yet,
-- so nobody can replace someone else's face. Re-enrolling needs a manager.
create or replace function public.self_enroll(p_pin text, p_descriptors jsonb, p_signed_name text,
                                              p_signature text, p_consent_text text, p_site uuid)
returns text language plpgsql security definer set search_path = public as $$
declare v_emp uuid; v_name text; v_faces jsonb; v_site uuid; d jsonb;
begin
  if not public.fc_has_access() then raise exception 'No access.'; end if;
  v_emp := public.pin_lookup(p_pin);
  if v_emp is null then raise exception 'PIN not recognised.'; end if;
  select name, face_descriptors into v_name, v_faces from public.employees where id = v_emp for update;
  if jsonb_array_length(coalesce(v_faces, '[]'::jsonb)) > 0 then
    raise exception 'Your face is already set up. Ask a manager if it needs to be redone.';
  end if;
  if coalesce(length(trim(p_signed_name)), 0) < 2 then raise exception 'Type your full name.'; end if;
  if p_signature is null or p_signature not like 'data:image/png;base64,%' or length(p_signature) > 300000 then
    raise exception 'Please sign with your finger.';
  end if;
  if jsonb_typeof(p_descriptors) <> 'array' or jsonb_array_length(p_descriptors) not between 3 and 10 then
    raise exception 'Face scan incomplete. Try again.';
  end if;
  for d in select * from jsonb_array_elements(p_descriptors) loop
    if jsonb_typeof(d) <> 'array' or jsonb_array_length(d) <> 128 then raise exception 'Face scan invalid. Try again.'; end if;
  end loop;
  v_site := case when public.fc_role() = 'site' then public.fc_site() else p_site end;
  insert into public.employee_consents (employee_id, signed_name, signature, consent_text, site_id, method)
  values (v_emp, trim(p_signed_name), p_signature, p_consent_text, v_site, 'kiosk');
  update public.employees set face_descriptors = p_descriptors, face_consent_at = now() where id = v_emp;
  return v_name;
end $$;
revoke all on function public.self_enroll(text, jsonb, text, text, text, uuid) from public, anon;
grant execute on function public.self_enroll(text, jsonb, text, text, text, uuid) to authenticated;

-- ---------- Phone clock-in for service techs (added in version 2.3) ----------

-- Employees who don't use the time clock (owners, salaried office staff). They can still request time off.
alter table public.employees add column if not exists clocks_in boolean not null default true;

alter table public.app_users add column if not exists employee_id uuid references public.employees(id) on delete cascade;
alter table public.app_users drop constraint if exists app_users_role_check;
alter table public.app_users add constraint app_users_role_check check (role in ('admin','site','mobile'));
alter table public.punches drop constraint if exists punches_method_check;
alter table public.punches add constraint punches_method_check check (method in ('face','pin','admin','mobile'));

create or replace function public.fc_employee() returns uuid
language sql stable security definer set search_path = public as $$
  select employee_id from public.app_users where user_id = auth.uid()
$$;

-- Admin: let one employee clock in from their own phone with this login.
create or replace function public.grant_mobile(p_email text, p_employee uuid) returns void
language plpgsql security definer set search_path = public as $$
declare v_uid uuid;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_employee is null then raise exception 'Pick the employee.'; end if;
  select id into v_uid from auth.users where lower(email) = lower(trim(p_email));
  if v_uid is null then
    raise exception 'No login with that email. Create it first in Supabase > Authentication > Users.';
  end if;
  if v_uid = auth.uid() then raise exception 'You cannot change your own admin access.'; end if;
  insert into public.app_users (user_id, email, role, site_id, employee_id)
  values (v_uid, lower(trim(p_email)), 'mobile', null, p_employee)
  on conflict (user_id) do update
    set email = excluded.email, role = 'mobile', site_id = null, employee_id = excluded.employee_id;
end $$;
revoke all on function public.grant_mobile(text, uuid) from public, anon;
grant execute on function public.grant_mobile(text, uuid) to authenticated;

-- grant_access (admin / site) clears any phone link
create or replace function public.grant_access(p_email text, p_role text, p_site uuid)
returns void language plpgsql security definer set search_path = public as $$
declare v_uid uuid;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_role not in ('admin','site') then raise exception 'Role must be admin or site.'; end if;
  if p_role = 'site' and p_site is null then raise exception 'Pick a site for a site iPad login.'; end if;
  select id into v_uid from auth.users where lower(email) = lower(trim(p_email));
  if v_uid is null then
    raise exception 'No login with that email. Create it first in Supabase > Authentication > Users.';
  end if;
  if v_uid = auth.uid() and p_role <> 'admin' then
    raise exception 'You cannot remove your own admin access.';
  end if;
  insert into public.app_users (user_id, email, role, site_id, employee_id)
  values (v_uid, lower(trim(p_email)), p_role, case when p_role = 'site' then p_site end, null)
  on conflict (user_id) do update
    set email = excluded.email, role = excluded.role, site_id = excluded.site_id, employee_id = null;
end $$;

-- PIN lookup is only for site iPads and admins
create or replace function public.pin_lookup(p_pin text) returns uuid
language plpgsql stable security definer set search_path = public, extensions as $$
declare v uuid;
begin
  if coalesce(public.fc_role(), '') not in ('admin','site') then raise exception 'No access.'; end if;
  if p_pin is null or p_pin !~ '^[0-9]{4,6}$' then return null; end if;
  select p.employee_id into v
  from public.employee_pins p join public.employees e on e.id = p.employee_id
  where e.active and p.pin_hash = crypt(p_pin, p.pin_hash)
  limit 1;
  return v;
end $$;

-- A phone login only sees its own employee record
drop policy if exists fc_read on public.employees;
create policy fc_read on public.employees for select to authenticated
  using (public.fc_role() in ('admin','site') or (public.fc_role() = 'mobile' and id = public.fc_employee()));

-- Punches: admins see all; site iPads see the last 3 days; phones see only their own last 3 days
drop policy if exists fc_read on public.punches;
create policy fc_read on public.punches for select to authenticated
  using (public.fc_is_admin()
         or (public.fc_role() = 'site' and ts > now() - interval '3 days')
         or (public.fc_role() = 'mobile' and employee_id = public.fc_employee() and ts > now() - interval '3 days'));

-- A phone can only add its own employee's punches, for "now", always with a location
drop policy if exists fc_mobile_insert on public.punches;
create policy fc_mobile_insert on public.punches for insert to authenticated
  with check (
    public.fc_role() = 'mobile'
    and employee_id = public.fc_employee()
    and method = 'mobile'
    and site_id is null
    and created_by = auth.uid()
    and lat is not null and lng is not null
    and ts between now() - interval '7 days' and now() + interval '5 minutes'
    and exists (select 1 from public.employees e where e.id = employee_id and e.active and e.clocks_in and not e.pending)
  );

-- ---------- Time-off requests (added in version 2.5) ----------

create table if not exists public.leave_requests (
  id             uuid primary key default gen_random_uuid(),
  employee_id    uuid not null references public.employees(id) on delete cascade,
  kind           text not null check (kind in ('sick','vacation','personal','other')),
  start_date     date not null,
  end_date       date not null,
  hours_per_day  numeric(4,2) not null default 8 check (hours_per_day > 0 and hours_per_day <= 24),
  note           text,
  status         text not null default 'pending' check (status in ('pending','approved','denied')),
  decision_note  text,
  decided_by     uuid,
  decided_at     timestamptz,
  site_id        uuid references public.sites(id) on delete set null,
  created_by     uuid default auth.uid(),
  created_at     timestamptz not null default now(),
  check (end_date >= start_date and end_date <= start_date + 31)
);
create index if not exists leave_requests_emp_idx on public.leave_requests (employee_id, start_date);
alter table public.leave_requests enable row level security;
revoke all on public.leave_requests from anon;
grant select, insert, update, delete on public.leave_requests to authenticated;

drop policy if exists fc_admin_all on public.leave_requests;
drop policy if exists fc_site_read on public.leave_requests;
drop policy if exists fc_site_insert on public.leave_requests;
drop policy if exists fc_mobile_read on public.leave_requests;
drop policy if exists fc_mobile_insert on public.leave_requests;
create policy fc_admin_all on public.leave_requests for all to authenticated
  using (public.fc_is_admin()) with check (public.fc_is_admin());
-- site iPads: see recent requests (to show employees their status) and submit new pending ones
create policy fc_site_read on public.leave_requests for select to authenticated
  using (public.fc_role() = 'site' and created_at > now() - interval '60 days');
create policy fc_site_insert on public.leave_requests for insert to authenticated
  with check (public.fc_role() = 'site' and status = 'pending' and decided_by is null and decided_at is null
              and created_by = auth.uid() and start_date >= current_date - 30);
-- phones: only their own employee
create policy fc_mobile_read on public.leave_requests for select to authenticated
  using (public.fc_role() = 'mobile' and employee_id = public.fc_employee());
create policy fc_mobile_insert on public.leave_requests for insert to authenticated
  with check (public.fc_role() = 'mobile' and employee_id = public.fc_employee() and status = 'pending'
              and decided_by is null and decided_at is null and created_by = auth.uid() and start_date >= current_date - 30);

-- Doctor's notes for time-off requests (added in version 2.10). Only admins can read them.
create table if not exists public.leave_docs (
  id           uuid primary key default gen_random_uuid(),
  request_id   uuid not null references public.leave_requests(id) on delete cascade,
  mime         text not null,
  data         text not null,
  uploaded_at  timestamptz not null default now()
);
alter table public.leave_docs enable row level security;
revoke all on public.leave_docs from anon, authenticated;
grant select, delete on public.leave_docs to authenticated;
drop policy if exists fc_admin_read on public.leave_docs;
create policy fc_admin_read on public.leave_docs for select to authenticated using (public.fc_is_admin());
drop policy if exists fc_admin_delete on public.leave_docs;
create policy fc_admin_delete on public.leave_docs for delete to authenticated using (public.fc_is_admin());

-- ---------- Time-off requests from the website (added in version 2.6) ----------
-- Employees enter their employee # and PIN. 5 wrong tries locks that employee # for an hour.

create table if not exists public.web_attempts (
  id          bigserial primary key,
  emp_code    text,
  ok          boolean not null,
  at          timestamptz not null default now()
);
alter table public.web_attempts enable row level security;   -- no policies: nobody reads it directly
revoke all on public.web_attempts from anon, authenticated;

-- A failed check must not raise an error, or the logged attempt would be rolled back and the lockout would never trigger.
drop function if exists public.web_check_employee(text, text);
drop function if exists public.web_request_leave(text, text, text, date, date, numeric, text);
drop function if exists public.web_my_requests(text, text);

create or replace function public.web_check_employee(p_emp_code text, p_pin text, out emp uuid, out err text)
language plpgsql security definer set search_path = public, extensions as $$
declare v_code text := upper(trim(coalesce(p_emp_code, '')));
begin
  delete from public.web_attempts where at < now() - interval '1 day';
  if (select count(*) from public.web_attempts where not ok and at > now() - interval '1 minute') > 30 then
    err := 'The system is busy. Try again in a minute.'; return;
  end if;
  if (select count(*) from public.web_attempts where emp_code = v_code and not ok and at > now() - interval '1 hour') >= 5 then
    err := 'Too many wrong tries. Wait an hour, or ask the office.'; return;
  end if;
  select e.id into emp from public.employees e join public.employee_pins p on p.employee_id = e.id
  where e.active and upper(trim(e.emp_code)) = v_code and p_pin ~ '^[0-9]{4,6}$' and p.pin_hash = crypt(p_pin, p.pin_hash);
  insert into public.web_attempts (emp_code, ok) values (v_code, emp is not null);
  if emp is null then err := 'Employee # or PIN is wrong.'; end if;
end $$;
revoke all on function public.web_check_employee(text, text) from public, anon, authenticated;

create or replace function public.web_request_leave(p_emp_code text, p_pin text, p_kind text, p_start date,
                                                    p_end date, p_hours numeric, p_note text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare c record; v_name text; v_id uuid;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  if p_kind is null or p_kind not in ('sick','vacation','personal','other') then return jsonb_build_object('error', 'Pick a type of time off.'); end if;
  if p_start is null or p_end is null or p_end < p_start then return jsonb_build_object('error', 'Check the dates.'); end if;
  if p_start < current_date - 30 then return jsonb_build_object('error', 'The first day is too far in the past. Ask the office.'); end if;
  if p_end > p_start + 31 then return jsonb_build_object('error', 'Requests can cover up to 31 days.'); end if;
  if p_hours is null or p_hours <= 0 or p_hours > 24 then return jsonb_build_object('error', 'Hours per day must be between 1 and 24.'); end if;
  insert into public.leave_requests (employee_id, kind, start_date, end_date, hours_per_day, note, created_by)
  values (c.emp, p_kind, p_start, p_end, p_hours, nullif(left(trim(coalesce(p_note, '')), 300), ''), null) returning id into v_id;
  select name into v_name from public.employees where id = c.emp;
  return jsonb_build_object('name', v_name, 'id', v_id);
end $$;

create or replace function public.web_my_requests(p_emp_code text, p_pin text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare c record; v_name text; v_list jsonb;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  select name into v_name from public.employees where id = c.emp;
  select coalesce(jsonb_agg(x order by x.start_date desc), '[]'::jsonb) into v_list from (
    select r.id, r.kind, r.start_date, r.end_date, r.hours_per_day, r.status, r.decision_note,
           exists (select 1 from public.leave_docs d where d.request_id = r.id) as has_doc
    from public.leave_requests r where r.employee_id = c.emp and r.end_date >= current_date - 60
    order by r.start_date desc limit 10) x;
  return jsonb_build_object('name', v_name, 'requests', v_list);
end $$;
revoke all on function public.web_request_leave(text, text, text, date, date, numeric, text) from public;
revoke all on function public.web_my_requests(text, text) from public;
grant execute on function public.web_request_leave(text, text, text, date, date, numeric, text) to anon, authenticated;
grant execute on function public.web_my_requests(text, text) to anon, authenticated;

-- ---------- Last 4 of SSN, for the time-off website (added in version 2.7) ----------
-- Stored hashed like PINs, in a table no app user can read. Only the last 4 digits, never the full number.
create table if not exists public.employee_ssn4 (
  employee_id  uuid primary key references public.employees(id) on delete cascade,
  ssn4_hash    text not null
);
alter table public.employee_ssn4 enable row level security;
revoke all on public.employee_ssn4 from anon, authenticated;
alter table public.employees add column if not exists has_ssn4 boolean not null default false;

create or replace function public.set_ssn4(p_employee uuid, p_ssn4 text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_ssn4 is null or p_ssn4 = '' then
    delete from public.employee_ssn4 where employee_id = p_employee;
    update public.employees set has_ssn4 = false where id = p_employee;
    return;
  end if;
  if p_ssn4 !~ '^[0-9]{4}$' then raise exception 'Last 4 of SSN must be 4 digits.'; end if;
  insert into public.employee_ssn4 (employee_id, ssn4_hash) values (p_employee, crypt(p_ssn4, gen_salt('bf', 8)))
  on conflict (employee_id) do update set ssn4_hash = excluded.ssn4_hash;
  update public.employees set has_ssn4 = true where id = p_employee;
end $$;
revoke all on function public.set_ssn4(uuid, text) from public, anon;
grant execute on function public.set_ssn4(uuid, text) to authenticated;

-- Website check: last 4 of SSN + PIN. PINs are unique, so the PIN finds the person and the SSN digits confirm it.
create or replace function public.web_check_employee(p_emp_code text, p_pin text, out emp uuid, out err text)
language plpgsql security definer set search_path = public, extensions as $$
declare v_code text := regexp_replace(coalesce(p_emp_code, ''), '[^0-9]', '', 'g');
begin
  delete from public.web_attempts where at < now() - interval '1 day';
  if (select count(*) from public.web_attempts where not ok and at > now() - interval '1 minute') > 30 then
    err := 'The system is busy. Try again in a minute.'; return;
  end if;
  if (select count(*) from public.web_attempts where emp_code = v_code and not ok and at > now() - interval '1 hour') >= 5 then
    err := 'Too many wrong tries. Wait an hour, or ask the office.'; return;
  end if;
  if v_code ~ '^[0-9]{4}$' and p_pin ~ '^[0-9]{4,6}$' then
    select e.id into emp from public.employees e
      join public.employee_pins p on p.employee_id = e.id
      join public.employee_ssn4 s on s.employee_id = e.id
    where e.active and p.pin_hash = crypt(p_pin, p.pin_hash) and s.ssn4_hash = crypt(v_code, s.ssn4_hash);
  end if;
  insert into public.web_attempts (emp_code, ok) values (v_code, emp is not null);
  if emp is null then err := 'Last 4 of SSN or PIN is wrong.'; end if;
end $$;
revoke all on function public.web_check_employee(text, text) from public, anon, authenticated;

-- ---------- Doctor's note upload from the website (added in version 2.10) ----------
create or replace function public.web_add_doc(p_emp_code text, p_pin text, p_request uuid, p_mime text, p_data text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare c record;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  if not exists (select 1 from public.leave_requests where id = p_request and employee_id = c.emp) then
    return jsonb_build_object('error', 'Request not found.');
  end if;
  if p_mime not in ('image/jpeg', 'image/png', 'application/pdf') or left(coalesce(p_data, ''), length('data:' || p_mime || ';base64,')) <> 'data:' || p_mime || ';base64,' then
    return jsonb_build_object('error', 'Send a photo or a PDF.');
  end if;
  if length(p_data) > 7000000 then return jsonb_build_object('error', 'That file is too big (5 MB max). Try a photo instead.'); end if;
  if (select count(*) from public.leave_docs where request_id = p_request) >= 3 then
    return jsonb_build_object('error', 'This request already has 3 files. Ask the office if you need to replace one.');
  end if;
  insert into public.leave_docs (request_id, mime, data) values (p_request, p_mime, p_data);
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.web_add_doc(text, text, uuid, text, text) from public;
grant execute on function public.web_add_doc(text, text, uuid, text, text) to anon, authenticated;

-- ---------- Employees pick their own PIN on the website (added in version 2.9) ----------
-- Needs last 4 of SSN + current PIN. New PIN: 6 digits, not an easy pattern, not their SSN digits, not used by
-- anyone else. Up to 10 changes or rejected picks per person per day.
create or replace function public.web_change_pin(p_emp_code text, p_pin text, p_new_pin text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare c record; v_key text; d text[]; v_seq boolean;
begin
  -- Turned off in version 2.18: only the office sets PINs.
  return jsonb_build_object('error', 'PINs are set by the office. Call the office if you need yours changed.');
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  v_key := 'chg:' || c.emp::text;
  if (select count(*) from public.web_attempts where emp_code = v_key and at > now() - interval '1 day') >= 10 then
    return jsonb_build_object('error', 'Too many PIN changes today. Try again tomorrow, or ask the office.');
  end if;
  if coalesce(p_new_pin, '') !~ '^[0-9]{6}$' then return jsonb_build_object('error', 'Your new PIN must be exactly 6 digits.'); end if;
  insert into public.web_attempts (emp_code, ok) values (v_key, true);
  d := regexp_split_to_array(p_new_pin, '');
  v_seq := (select bool_and(d[i]::int - d[i-1]::int = 1) from generate_series(2, 6) i)
        or (select bool_and(d[i-1]::int - d[i]::int = 1) from generate_series(2, 6) i);
  if (select count(distinct x) from unnest(d) x) < 3 or v_seq
     or p_new_pin in ('123123', '121212', '112233', '102030', '696969', '147258', '159753', '852456')
     or exists (select 1 from public.employee_ssn4 s where s.employee_id = c.emp
                and (s.ssn4_hash = crypt(left(p_new_pin, 4), s.ssn4_hash) or s.ssn4_hash = crypt(right(p_new_pin, 4), s.ssn4_hash)))
     or exists (select 1 from public.employee_pins where employee_id <> c.emp and pin_hash = crypt(p_new_pin, pin_hash)) then
    return jsonb_build_object('error', 'That PIN is too easy to guess or can''t be used. Pick a different 6 digits.');
  end if;
  update public.employee_pins set pin_hash = crypt(p_new_pin, gen_salt('bf', 8)) where employee_id = c.emp;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.web_change_pin(text, text, text) from public;
grant execute on function public.web_change_pin(text, text, text) to anon, authenticated;

-- ---------- Weekly hours approval by employees (added in version 2.11) ----------
create table if not exists public.time_approvals (
  employee_id  uuid not null references public.employees(id) on delete cascade,
  week_start   date not null,
  status       text not null check (status in ('approved', 'disputed')),
  note         text,
  minutes      numeric,
  via          text,
  at           timestamptz not null default now(),
  primary key (employee_id, week_start)
);
alter table public.time_approvals enable row level security;
revoke all on public.time_approvals from anon, authenticated;
grant select, delete on public.time_approvals to authenticated;
drop policy if exists fc_admin_read on public.time_approvals;
create policy fc_admin_read on public.time_approvals for select to authenticated using (public.fc_is_admin());
drop policy if exists fc_admin_delete on public.time_approvals;
create policy fc_admin_delete on public.time_approvals for delete to authenticated using (public.fc_is_admin());

-- One employee's punches around one pay week, plus approved time off and their approval. Internal only.
create or replace function public.fc_week_data(p_emp uuid, p_week date) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'name', e.name, 'clocks_in', e.clocks_in,
    'settings', (select data from public.settings where id = 1),
    'punches', coalesce((select jsonb_agg(jsonb_build_object('ts', p.ts, 'kind', p.kind, 'site_id', p.site_id, 'job_id', p.job_id,
                                                             'site', s.name, 'job', j.code) order by p.ts, p.id)
                         from public.punches p left join public.sites s on s.id = p.site_id left join public.jobs j on j.id = p.job_id
                         where p.employee_id = p_emp and p.ts >= p_week - interval '2 days' and p.ts < p_week + interval '9 days'), '[]'::jsonb),
    'leave', coalesce((select jsonb_agg(jsonb_build_object('kind', l.kind, 'start_date', l.start_date, 'end_date', l.end_date, 'hours_per_day', l.hours_per_day))
                       from public.leave_requests l where l.employee_id = p_emp and l.status = 'approved'
                       and l.end_date >= p_week and l.start_date <= p_week + 6), '[]'::jsonb),
    'approval', (select jsonb_build_object('status', a.status, 'note', a.note, 'at', a.at) from public.time_approvals a
                 where a.employee_id = p_emp and a.week_start = p_week))
  from public.employees e where e.id = p_emp;
$$;
revoke all on function public.fc_week_data(uuid, date) from public, anon, authenticated;

create or replace function public.fc_save_approval(p_emp uuid, p_week date, p_ok boolean, p_note text, p_minutes numeric, p_via text)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if p_week is null or p_week > current_date + 1 or p_week < current_date - 42 then
    return jsonb_build_object('error', 'You can only approve the last few weeks.');
  end if;
  if not coalesce(p_ok, false) and coalesce(trim(p_note), '') = '' then
    return jsonb_build_object('error', 'Tell the office what is missing or wrong.');
  end if;
  insert into public.time_approvals (employee_id, week_start, status, note, minutes, via)
  values (p_emp, p_week, case when p_ok then 'approved' else 'disputed' end, nullif(left(trim(coalesce(p_note, '')), 500), ''), p_minutes, p_via)
  on conflict (employee_id, week_start) do update set status = excluded.status, note = excluded.note,
    minutes = excluded.minutes, via = excluded.via, at = now();
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.fc_save_approval(uuid, date, boolean, text, numeric, text) from public, anon, authenticated;

-- Website: last 4 of SSN + PIN
create or replace function public.web_my_week(p_emp_code text, p_pin text, p_week date)
returns jsonb language plpgsql security definer set search_path = public as $$
declare c record;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  return public.fc_week_data(c.emp, p_week);
end $$;
create or replace function public.web_approve_week(p_emp_code text, p_pin text, p_week date, p_ok boolean, p_note text, p_minutes numeric)
returns jsonb language plpgsql security definer set search_path = public as $$
declare c record;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  return public.fc_save_approval(c.emp, p_week, p_ok, p_note, p_minutes, 'web');
end $$;
revoke all on function public.web_my_week(text, text, date) from public;
revoke all on function public.web_approve_week(text, text, date, boolean, text, numeric) from public;
grant execute on function public.web_my_week(text, text, date) to anon, authenticated;
grant execute on function public.web_approve_week(text, text, date, boolean, text, numeric) to anon, authenticated;

-- Site iPads and admins (any employee), phones (only their own person)
create or replace function public.kiosk_week(p_employee uuid, p_week date) returns jsonb
language plpgsql stable security definer set search_path = public as $$
begin
  if not (public.fc_role() in ('site', 'admin') or (public.fc_role() = 'mobile' and p_employee = public.fc_employee())) then
    raise exception 'Not allowed.';
  end if;
  return public.fc_week_data(p_employee, p_week);
end $$;
create or replace function public.kiosk_approve_week(p_employee uuid, p_week date, p_ok boolean, p_note text, p_minutes numeric)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not (public.fc_role() in ('site', 'admin') or (public.fc_role() = 'mobile' and p_employee = public.fc_employee())) then
    raise exception 'Not allowed.';
  end if;
  return public.fc_save_approval(p_employee, p_week, p_ok, p_note, p_minutes, public.fc_role());
end $$;
revoke all on function public.kiosk_week(uuid, date) from public, anon;
revoke all on function public.kiosk_approve_week(uuid, date, boolean, text, numeric) from public, anon;
grant execute on function public.kiosk_week(uuid, date) to authenticated;
grant execute on function public.kiosk_approve_week(uuid, date, boolean, text, numeric) to authenticated;

-- ---------- New hires sign themselves up (added in version 2.13) ----------
-- They need the code you set in Settings. They start as "pending": they can use the website (onboarding forms,
-- time off) but can't clock in until you approve them in Employees.
create table if not exists public.employee_contacts (
  employee_id  uuid primary key references public.employees(id) on delete cascade,
  phone        text,
  email        text,
  created_at   timestamptz not null default now()
);
alter table public.employee_contacts enable row level security;
revoke all on public.employee_contacts from anon, authenticated;
grant select, insert, update, delete on public.employee_contacts to authenticated;
drop policy if exists fc_admin_all on public.employee_contacts;
create policy fc_admin_all on public.employee_contacts for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());

create or replace function public.web_new_hire(p_code text, p_name text, p_phone text, p_email text, p_ssn4 text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_code text; v_name text := regexp_replace(trim(coalesce(p_name, '')), '\s+', ' ', 'g');
        v_phone text := regexp_replace(coalesce(p_phone, ''), '[^0-9]', '', 'g'); v_emp uuid; v_pin text; d text[]; tries int := 0;
begin
  select nullif(trim(data->>'newHireCode'), '') into v_code from public.settings where id = 1;
  if v_code is null then return jsonb_build_object('error', 'Online sign-up is turned off. Ask the office.'); end if;
  if (select count(*) from public.web_attempts where emp_code = 'newhire-code' and not ok and at > now() - interval '1 hour') >= 10 then
    return jsonb_build_object('error', 'Too many wrong tries. Try again in an hour, or ask the office.');
  end if;
  if upper(trim(coalesce(p_code, ''))) <> upper(v_code) then
    insert into public.web_attempts (emp_code, ok) values ('newhire-code', false);
    return jsonb_build_object('error', 'That company code is wrong. Ask the office for it.');
  end if;
  if (select count(*) from public.web_attempts where emp_code = 'newhire' and at > now() - interval '1 day') >= 25 then
    return jsonb_build_object('error', 'Too many sign-ups today. Ask the office.');
  end if;
  if length(v_name) < 3 or length(v_name) > 80 or v_name !~ ' ' then return jsonb_build_object('error', 'Enter your first and last name.'); end if;
  if length(v_phone) = 11 and left(v_phone, 1) = '1' then v_phone := substr(v_phone, 2); end if;
  if length(v_phone) <> 10 then return jsonb_build_object('error', 'Enter your 10-digit cell phone number.'); end if;
  if coalesce(p_email, '') <> '' and p_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then return jsonb_build_object('error', 'Check your email address.'); end if;
  if coalesce(p_ssn4, '') !~ '^[0-9]{4}$' then return jsonb_build_object('error', 'Enter the last 4 digits of your SSN.'); end if;
  if exists (select 1 from public.employees e join public.employee_contacts c on c.employee_id = e.id where e.pending and c.phone = v_phone) then
    return jsonb_build_object('error', 'You already signed up with this phone number. Ask the office for your PIN.');
  end if;
  insert into public.web_attempts (emp_code, ok) values ('newhire', true);
  loop   -- a random 5-digit PIN nobody else has, not an easy pattern
    tries := tries + 1; if tries > 50 then raise exception 'Could not make a PIN. Try again.'; end if;
    v_pin := lpad((floor(random() * 100000))::int::text, 5, '0');
    d := regexp_split_to_array(v_pin, '');
    continue when (select count(distinct x) from unnest(d) x) < 3;
    continue when exists (select 1 from public.employee_pins where pin_hash = crypt(v_pin, pin_hash));
    exit;
  end loop;
  insert into public.employees (name, active, pending, clocks_in, has_pin, has_ssn4) values (v_name, true, true, true, true, true) returning id into v_emp;
  insert into public.employee_pins (employee_id, pin_hash, pin_enc) values (v_emp, crypt(v_pin, gen_salt('bf', 8)), public.fc_pin_enc(v_pin));
  insert into public.employee_ssn4 (employee_id, ssn4_hash) values (v_emp, crypt(p_ssn4, gen_salt('bf', 8)));
  insert into public.employee_contacts (employee_id, phone, email) values (v_emp, v_phone, nullif(lower(trim(coalesce(p_email, ''))), ''));
  return jsonb_build_object('name', v_name, 'pin', v_pin);
end $$;
revoke all on function public.web_new_hire(text, text, text, text, text) from public;
grant execute on function public.web_new_hire(text, text, text, text, text) to anon, authenticated;

-- Job address for each site (added in version 2.14)
alter table public.sites add column if not exists address text;

-- Jobs can belong to a site, so that site's iPad asks which one (added in version 2.15)
alter table public.jobs add column if not exists site_id uuid references public.sites(id) on delete set null;

-- Office-only PINs; admins can reprint slips without changing PINs (added in version 2.18)
-- Each PIN is also kept encrypted with a key stored in Supabase Vault, so an admin can reprint a slip.
alter table public.employee_pins add column if not exists pin_enc bytea;
do $$ begin
  if not exists (select 1 from vault.secrets where name = 'fc_pin_key') then
    perform vault.create_secret(encode(extensions.gen_random_bytes(32), 'hex'), 'fc_pin_key', 'Encrypts time clock PINs so admins can reprint slips');
  end if;
end $$;
create or replace function public.fc_pin_enc(p_pin text) returns bytea
language sql stable security definer set search_path = public, extensions as $$
  select extensions.pgp_sym_encrypt(p_pin, (select decrypted_secret from vault.decrypted_secrets where name = 'fc_pin_key'))
$$;
revoke all on function public.fc_pin_enc(text) from public, anon, authenticated;
-- Admin: read current PINs to reprint slips. PINs set before version 2.18 come back empty.
create or replace function public.get_pins(p_ids uuid[]) returns table (employee_id uuid, pin text)
language plpgsql stable security definer set search_path = public, extensions as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  return query
    select p.employee_id,
           case when p.pin_enc is null then null
                else extensions.pgp_sym_decrypt(p.pin_enc, (select decrypted_secret from vault.decrypted_secrets where name = 'fc_pin_key')) end
    from public.employee_pins p where p.employee_id = any(p_ids);
end $$;
revoke all on function public.get_pins(uuid[]) from public, anon;
grant execute on function public.get_pins(uuid[]) to authenticated;

-- Employee trade, for the per diem report (added in version 2.20)
alter table public.employees add column if not exists trade text;

-- Who entered or changed office punches (added in version 2.24). Filled in by the database, so it can't be faked.
alter table public.punches add column if not exists entered_by text;
alter table public.punches add column if not exists edited_by text;
alter table public.punches add column if not exists edited_at timestamptz;
create or replace function public.fc_punch_who() returns trigger language plpgsql as $$
declare who text := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text);
begin
  if tg_op = 'INSERT' then
    new.entered_by := case when new.method = 'admin' then who else null end;
    new.edited_by := null; new.edited_at := null;
  else
    new.entered_by := old.entered_by;
    if row(new.kind, new.ts, new.site_id, new.job_id, new.note) is distinct from row(old.kind, old.ts, old.site_id, old.job_id, old.note) then
      new.edited_by := who; new.edited_at := now();
    else
      new.edited_by := old.edited_by; new.edited_at := old.edited_at;
    end if;
  end if;
  return new;
end $$;
drop trigger if exists fc_punch_who on public.punches;
create trigger fc_punch_who before insert or update on public.punches for each row execute function public.fc_punch_who();

-- Phone clock-in only inside the job's site area (added in version 2.25; phone clock-ins save the job's site from 2.26).
-- A job's location is the site it is assigned to; jobs with no site location can't be clocked into by phone.
create or replace function public.fc_job_in_reach(p_job uuid, p_lat double precision, p_lng double precision) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((
    select 2 * 6371000 * asin(sqrt(
             power(sin(radians(p_lat - s.lat) / 2), 2) +
             cos(radians(s.lat)) * cos(radians(p_lat)) * power(sin(radians(p_lng - s.lng) / 2), 2)
           )) <= s.radius_m
    from public.jobs j join public.sites s on s.id = j.site_id
    where j.id = p_job and s.lat is not null and s.lng is not null), false)
$$;
revoke all on function public.fc_job_in_reach(uuid, double precision, double precision) from public, anon;
grant execute on function public.fc_job_in_reach(uuid, double precision, double precision) to authenticated;
drop policy if exists fc_mobile_insert on public.punches;
create policy fc_mobile_insert on public.punches for insert to authenticated
  with check (
    public.fc_role() = 'mobile'
    and employee_id = public.fc_employee()
    and method = 'mobile'
    and (site_id is null or site_id = (select j.site_id from public.jobs j where j.id = job_id))
    and created_by = auth.uid()
    and lat is not null and lng is not null
    and ts between now() - interval '7 days' and now() + interval '5 minutes'
    and exists (select 1 from public.employees e where e.id = employee_id and e.active and e.clocks_in and not e.pending)
    and (kind <> 'in' or (job_id is not null and public.fc_job_in_reach(job_id, lat, lng)))
  );

-- Employees who may clock in by phone from anywhere (added in version 2.27)
alter table public.employees add column if not exists any_location boolean not null default false;
drop policy if exists fc_mobile_insert on public.punches;
create policy fc_mobile_insert on public.punches for insert to authenticated
  with check (
    public.fc_role() = 'mobile'
    and employee_id = public.fc_employee()
    and method = 'mobile'
    and (site_id is null or site_id = (select j.site_id from public.jobs j where j.id = job_id))
    and created_by = auth.uid()
    and lat is not null and lng is not null
    and ts between now() - interval '7 days' and now() + interval '5 minutes'
    and exists (select 1 from public.employees e where e.id = employee_id and e.active and e.clocks_in and not e.pending)
    and (kind <> 'in'
         or (job_id is not null and public.fc_job_in_reach(job_id, lat, lng))
         or exists (select 1 from public.employees e where e.id = employee_id and e.any_location))
  );

-- Lets the app check this script has been run (bump when the script changes)
create or replace function public.fc_schema_version() returns int language sql immutable as $$ select 19 $$;
grant execute on function public.fc_schema_version() to authenticated;

-- Done. Go back to FaceClock and connect.
