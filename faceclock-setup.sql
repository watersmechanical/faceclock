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
  kind           text not null check (kind in ('sick','vacation','personal','other','holiday','smwdp')),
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
  if p_kind is distinct from 'sick' then return jsonb_build_object('error', 'Only sick time can be requested here. See the office for vacation or other time off.'); end if;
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

-- ===== Version 2.28: cost codes, week locks, deleted-punch log, morning alert and weekly backup emails =====

-- Cost codes under a job, and the cost code on each punch
alter table public.jobs add column if not exists cost_codes jsonb not null default '[]'::jsonb;
alter table public.punches add column if not exists cost_code text;

-- Deleted punches are kept here so you can see who deleted what (admins only)
create table if not exists public.punch_deletions (
  id          bigserial primary key,
  punch       jsonb not null,
  employee_id uuid,
  deleted_by  text,
  deleted_at  timestamptz not null default now()
);
alter table public.punch_deletions enable row level security;
revoke all on public.punch_deletions from anon, authenticated;
grant select on public.punch_deletions to authenticated;
drop policy if exists fc_admin_read on public.punch_deletions;
create policy fc_admin_read on public.punch_deletions for select to authenticated using (public.fc_is_admin());
create or replace function public.fc_punch_deleted() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.punch_deletions (punch, employee_id, deleted_by)
  values (to_jsonb(old) - 'photo', old.employee_id, coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text, 'system'));
  return old;
end $$;
drop trigger if exists fc_punch_deleted on public.punches;
create trigger fc_punch_deleted after delete on public.punches for each row execute function public.fc_punch_deleted();

-- Approved weeks can be locked; locked punches can't be added, changed or deleted until unlocked
create table if not exists public.punch_locks (
  id            uuid primary key default gen_random_uuid(),
  starts        timestamptz not null,
  ends          timestamptz not null,
  label         text,
  locked_by     text,
  locked_at     timestamptz not null default now(),
  unlocked_by   text,
  unlocked_at   timestamptz,
  unlock_reason text
);
alter table public.punch_locks enable row level security;
revoke all on public.punch_locks from anon, authenticated;
grant select on public.punch_locks to authenticated;
drop policy if exists fc_read on public.punch_locks;
create policy fc_read on public.punch_locks for select to authenticated using (public.fc_has_access());

create or replace function public.fc_is_locked(p_ts timestamptz) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.punch_locks where unlocked_at is null and p_ts >= starts and p_ts < ends)
$$;
create or replace function public.lock_week(p_starts timestamptz, p_ends timestamptz, p_label text) returns uuid
language plpgsql security definer set search_path = public as $$
declare v uuid;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_ends <= p_starts or p_ends - p_starts > interval '32 days' then raise exception 'Pick one week to lock.'; end if;
  if exists (select 1 from public.punch_locks where unlocked_at is null and starts < p_ends and ends > p_starts) then
    raise exception 'Part of that week is already locked.';
  end if;
  insert into public.punch_locks (starts, ends, label, locked_by)
  values (p_starts, p_ends, p_label, coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text))
  returning id into v;
  return v;
end $$;
create or replace function public.unlock_week(p_id uuid, p_reason text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if coalesce(trim(p_reason), '') = '' then raise exception 'Please give a reason for unlocking.'; end if;
  update public.punch_locks set unlocked_at = now(), unlock_reason = trim(p_reason),
         unlocked_by = coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text)
  where id = p_id and unlocked_at is null;
end $$;
create or replace function public.fc_punch_lock() returns trigger language plpgsql as $$
begin
  if tg_op = 'INSERT' then
    if public.fc_is_locked(new.ts) then raise exception 'That week is approved and locked. Unlock it in Timesheets to make changes.'; end if;
    return new;
  elsif tg_op = 'UPDATE' then
    if row(new.employee_id, new.kind, new.ts, new.site_id, new.job_id, new.note, new.cost_code)
         is distinct from row(old.employee_id, old.kind, old.ts, old.site_id, old.job_id, old.note, old.cost_code)
       and (public.fc_is_locked(old.ts) or public.fc_is_locked(new.ts)) then
      raise exception 'That week is approved and locked. Unlock it in Timesheets to make changes.';
    end if;
    return new;
  else
    if public.fc_is_locked(old.ts) then raise exception 'That week is approved and locked. Unlock it in Timesheets to make changes.'; end if;
    return old;
  end if;
end $$;
drop trigger if exists fc_punch_lock on public.punches;
create trigger fc_punch_lock before insert or update or delete on public.punches for each row execute function public.fc_punch_lock();

revoke all on function public.lock_week(timestamptz, timestamptz, text) from public, anon;
revoke all on function public.unlock_week(uuid, text)                   from public, anon;
grant execute on function public.lock_week(timestamptz, timestamptz, text) to authenticated;
grant execute on function public.unlock_week(uuid, text)                   to authenticated;

-- Email alerts and backups (sent through Resend; the key is kept in Supabase Vault)
create extension if not exists pg_net with schema extensions;
do $$ begin
  create extension if not exists pg_cron;
exception when others then raise notice 'pg_cron is not available: %', sqlerrm;
end $$;

create table if not exists public.fc_alerts (
  id        int primary key default 1 check (id = 1),
  email     text,
  morning   boolean not null default true,
  backup    boolean not null default true,
  from_addr text
);
alter table public.fc_alerts enable row level security;
revoke all on public.fc_alerts from anon, authenticated;
insert into public.fc_alerts (id) values (1) on conflict (id) do nothing;

create or replace function public.fc_html(p text) returns text language sql immutable as $$
  select replace(replace(replace(coalesce(p, ''), '&', '&amp;'), '<', '&lt;'), '>', '&gt;')
$$;
create or replace function public.fc_csv(p text) returns text language sql immutable as $$
  select '"' || replace(coalesce(p, ''), '"', '""') || '"'
$$;

create or replace function public.get_alerts() returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  return (select jsonb_build_object(
      'email', a.email, 'morning', a.morning, 'backup', a.backup, 'from_addr', a.from_addr,
      'has_key', exists (select 1 from vault.decrypted_secrets where name = 'resend_api_key' and decrypted_secret not like 'PASTE_%'),
      'cron', exists (select 1 from pg_extension where extname = 'pg_cron'))
    from public.fc_alerts a where a.id = 1);
end $$;
create or replace function public.set_alerts(p_email text, p_morning boolean, p_backup boolean, p_from text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if coalesce(trim(p_email), '') <> '' and trim(p_email) !~ '^[^@\s,]+@[^@\s,]+\.[^@\s,]+(\s*,\s*[^@\s,]+@[^@\s,]+\.[^@\s,]+)*$' then
    raise exception 'Check the email address. Separate more than one with commas.';
  end if;
  update public.fc_alerts set email = nullif(trim(p_email), ''), morning = coalesce(p_morning, true),
         backup = coalesce(p_backup, true), from_addr = nullif(trim(p_from), '') where id = 1;
end $$;
create or replace function public.set_resend_key(p_key text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if coalesce(trim(p_key), '') !~ '^re_[A-Za-z0-9_]{10,}$' then raise exception 'That does not look like a Resend API key (it starts with re_).'; end if;
  if exists (select 1 from vault.secrets where name = 'resend_api_key') then
    perform vault.update_secret((select id from vault.secrets where name = 'resend_api_key'), trim(p_key));
  else
    perform vault.create_secret(trim(p_key), 'resend_api_key', 'Sends time clock and form emails');
  end if;
end $$;

-- Sends one email to the alert address(es). Returns false if email isn't set up.
create or replace function public.fc_send(p_subject text, p_html text, p_attach jsonb default null) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare v_to text; v_from text; v_key text; v_body jsonb;
begin
  select email, from_addr into v_to, v_from from public.fc_alerts where id = 1;
  select decrypted_secret into v_key from vault.decrypted_secrets where name = 'resend_api_key';
  if v_to is null or v_key is null or v_key like 'PASTE_%' then return false; end if;
  v_body := jsonb_build_object(
    'from', coalesce(v_from, 'Waters Mechanical Time Clock <onboarding@resend.dev>'),
    'to', to_jsonb(regexp_split_to_array(v_to, '\s*,\s*')),
    'subject', p_subject, 'html', p_html);
  if p_attach is not null then v_body := v_body || jsonb_build_object('attachments', p_attach); end if;
  perform net.http_post(url := 'https://api.resend.com/emails',
    headers := jsonb_build_object('Authorization', 'Bearer ' || v_key, 'Content-Type', 'application/json'),
    body := v_body);
  return true;
end $$;

-- Morning email: people still clocked in from yesterday, and people close to overtime this week.
create or replace function public.fc_morning_alert(p_force boolean default false) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare
  tz constant text := 'America/New_York';
  v_on boolean; st jsonb; v_today date; v_ws int; v_week date; v_start timestamptz; v_warn numeric; v_ot numeric;
  v_missed text := ''; v_close text := ''; n_missed int := 0; n_close int := 0; r record;
begin
  select morning into v_on from public.fc_alerts where id = 1;
  if not coalesce(v_on, false) and not p_force then return 'off'; end if;
  select data into st from public.settings where id = 1;
  v_today := (now() at time zone tz)::date;
  v_ws := coalesce((st ->> 'weekStart')::int, 1);
  v_week := v_today - ((extract(dow from v_today)::int - v_ws + 7) % 7);
  v_start := v_week::timestamp at time zone tz;
  v_ot := coalesce((st ->> 'otWeekly')::numeric, 40);
  v_warn := coalesce((st ->> 'otWarn')::numeric, v_ot - 8);

  for r in
    select e.name, l.kind, l.ts from (
      select distinct on (employee_id) employee_id, kind, ts from public.punches
      where ts > now() - interval '4 days' order by employee_id, ts desc) l
    join public.employees e on e.id = l.employee_id
    where e.active and l.kind <> 'out' and l.ts < (v_today::timestamp at time zone tz)
    order by e.name
  loop
    n_missed := n_missed + 1;
    v_missed := v_missed || '<li><b>' || fc_html(r.name) || '</b>: last punch ' ||
      case r.kind when 'in' then 'clock in' when 'break_start' then 'start break' else 'end break' end || ' ' ||
      to_char(r.ts at time zone tz, 'Dy Mon DD "at" HH12:MI AM') || '</li>';
  end loop;

  for r in
    with p as (
      select employee_id, kind, ts, lead(kind) over w as nk, lead(ts) over w as nts
      from public.punches where ts >= v_start - interval '1 day'
      window w as (partition by employee_id order by ts)),
    m as (
      select employee_id, sum(extract(epoch from (least(coalesce(nts, now()), now()) - greatest(ts, v_start))) / 3600) as h
      from p
      where kind in ('in', 'break_end') and (nk is null or nk in ('out', 'break_start'))
        and coalesce(nts, now()) > v_start and (nts is not null or ts > now() - interval '16 hours')
      group by employee_id)
    select e.name, round(m.h::numeric, 1) as h from m join public.employees e on e.id = m.employee_id
    where e.active and m.h >= v_warn order by m.h desc
  loop
    n_close := n_close + 1;
    v_close := v_close || '<li><b>' || fc_html(r.name) || '</b>: about ' || r.h || ' hours' ||
      case when r.h >= v_ot then ' <b style="color:#b91c1c">(over ' || v_ot || ')</b>' else '' end || '</li>';
  end loop;

  if n_missed = 0 and n_close = 0 and not p_force then return 'nothing to report'; end if;
  if not public.fc_send(
      'Time clock: ' || case when n_missed > 0 then n_missed || ' missed clock-out' || case when n_missed > 1 then 's' else '' end else 'morning check' end ||
        case when n_close > 0 then ', ' || n_close || ' near overtime' else '' end,
      '<div style="font-family:Arial,sans-serif;font-size:14px">' ||
      '<h3 style="margin:0 0 6px">Still clocked in from before today</h3>' ||
      case when n_missed > 0 then '<ul>' || v_missed || '</ul><p>Fix these in Timesheets (click the person) or in Clock in/out → Edit times.</p>' else '<p>None. Everyone clocked out.</p>' end ||
      '<h3 style="margin:16px 0 6px">Close to overtime this week (' || v_warn || '+ hours)</h3>' ||
      case when n_close > 0 then '<ul>' || v_close || '</ul><p style="color:#64748b;font-size:12px">Hours are before the automatic lunch is taken out, so the timesheet may show a little less.</p>' else '<p>Nobody yet.</p>' end ||
      '<p><a href="https://clock.watersmechanical.net/">Open the time clock</a></p></div>') then
    return 'email not set up';
  end if;
  return 'sent';
end $$;

-- Weekly backup email: last week's punches and the employee list as spreadsheet files.
create or replace function public.fc_weekly_backup(p_force boolean default false) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare
  tz constant text := 'America/New_York';
  v_on boolean; v_p text; v_e text; v_n int;
begin
  select backup into v_on from public.fc_alerts where id = 1;
  if not coalesce(v_on, false) and not p_force then return 'off'; end if;
  select count(*), coalesce(string_agg(concat_ws(',',
      fc_csv(to_char(p.ts at time zone tz, 'YYYY-MM-DD')), fc_csv(to_char(p.ts at time zone tz, 'HH24:MI')),
      fc_csv(e.name), fc_csv(e.emp_code), fc_csv(p.kind), fc_csv(s.name), fc_csv(j.code), fc_csv(p.cost_code),
      fc_csv(p.method), fc_csv(p.note), fc_csv(p.entered_by), fc_csv(p.edited_by)), E'\r\n' order by p.ts), '')
    into v_n, v_p
  from public.punches p
  left join public.employees e on e.id = p.employee_id
  left join public.sites s on s.id = p.site_id
  left join public.jobs j on j.id = p.job_id
  where p.ts >= now() - interval '8 days';
  v_p := 'Date,Time,Employee,Employee #,Punch,Site,Job,Cost code,How,Note,Entered by,Changed by' || E'\r\n' || v_p;
  select 'Name,Employee #,Trade,Active' || E'\r\n' || coalesce(string_agg(concat_ws(',', fc_csv(name), fc_csv(emp_code), fc_csv(trade), fc_csv(case when active then 'yes' else 'no' end)), E'\r\n' order by name), '')
    into v_e from public.employees;
  if not public.fc_send(
      'Time clock weekly backup: ' || to_char(now() at time zone tz, 'Mon DD, YYYY'),
      '<div style="font-family:Arial,sans-serif;font-size:14px"><p>Attached: the last 8 days of time clock punches (' || v_n ||
      ' punches) and the employee list, as spreadsheet files.</p><p>Save this email or its files with your company records.</p></div>',
      jsonb_build_array(
        jsonb_build_object('filename', 'punches-' || to_char(now() at time zone tz, 'YYYY-MM-DD') || '.csv',
                           'content', replace(encode(convert_to(v_p, 'UTF8'), 'base64'), E'\n', '')),
        jsonb_build_object('filename', 'employees-' || to_char(now() at time zone tz, 'YYYY-MM-DD') || '.csv',
                           'content', replace(encode(convert_to(v_e, 'UTF8'), 'base64'), E'\n', '')))) then
    return 'email not set up';
  end if;
  return 'sent';
end $$;

-- Admin "Send a test" buttons
create or replace function public.send_test_email(p_which text) returns text
language plpgsql security definer set search_path = public as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_which = 'backup' then return public.fc_weekly_backup(true); end if;
  return public.fc_morning_alert(true);
end $$;

revoke all on function public.fc_send(text, text, jsonb)        from public, anon, authenticated;
revoke all on function public.fc_morning_alert(boolean)          from public, anon, authenticated;
revoke all on function public.fc_weekly_backup(boolean)          from public, anon, authenticated;
revoke all on function public.get_alerts()                       from public, anon;
revoke all on function public.set_alerts(text, boolean, boolean, text) from public, anon;
revoke all on function public.set_resend_key(text)               from public, anon;
revoke all on function public.send_test_email(text)              from public, anon;
grant execute on function public.get_alerts()                       to authenticated;
grant execute on function public.set_alerts(text, boolean, boolean, text) to authenticated;
grant execute on function public.set_resend_key(text)               to authenticated;
grant execute on function public.send_test_email(text)              to authenticated;

-- Every morning at 6:30 (7:30 in summer) Eastern, and Mondays at 7:00 (8:00 in summer) for the backup
do $$ begin
  perform cron.schedule('fc-morning-alert', '30 11 * * *', 'select public.fc_morning_alert(false)');
  perform cron.schedule('fc-weekly-backup', '0 12 * * 1', 'select public.fc_weekly_backup(false)');
exception when others then raise notice 'Could not schedule the emails: %', sqlerrm;
end $$;

-- ===== Version 2.31: punch review queue =====
-- How close the face match was (lower is closer), and who checked a punch in the Review tab.
alter table public.punches add column if not exists match_dist real;
alter table public.punches add column if not exists reviewed_by text;
alter table public.punches add column if not exists reviewed_at timestamptz;

create or replace function public.fc_punch_who() returns trigger language plpgsql as $$
declare who text := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text);
begin
  if tg_op = 'INSERT' then
    new.entered_by := case when new.method = 'admin' then who else null end;
    new.edited_by := null; new.edited_at := null;
    new.reviewed_by := null; new.reviewed_at := null;
    if new.method not in ('face', 'mobile') then new.match_dist := null; end if;
  else
    new.entered_by := old.entered_by;
    new.match_dist := old.match_dist;
    if row(new.kind, new.ts, new.site_id, new.job_id, new.note) is distinct from row(old.kind, old.ts, old.site_id, old.job_id, old.note) then
      new.edited_by := who; new.edited_at := now();
      new.reviewed_by := null; new.reviewed_at := null;        -- a changed punch needs a fresh look
    else
      new.edited_by := old.edited_by; new.edited_at := old.edited_at;
      if coalesce(current_setting('fc.review', true), '') <> '1' then
        new.reviewed_by := old.reviewed_by; new.reviewed_at := old.reviewed_at;   -- only review_punches() can mark a punch reviewed
      end if;
    end if;
  end if;
  return new;
end $$;

-- Admin: mark punches as reviewed (or put them back in the queue).
create or replace function public.review_punches(p_ids uuid[], p_done boolean default true) returns int
language plpgsql security definer set search_path = public as $$
declare n int; who text := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text);
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  perform set_config('fc.review', '1', true);
  update public.punches
     set reviewed_by = case when p_done then who end,
         reviewed_at = case when p_done then now() end
   where id = any(p_ids);
  get diagnostics n = row_count;
  perform set_config('fc.review', '', true);
  return n;
end $$;
revoke all on function public.review_punches(uuid[], boolean) from public, anon;
grant execute on function public.review_punches(uuid[], boolean) to authenticated;

-- ===== Version 2.33: overtime alert emails =====
-- Hours each person has worked since p_start, counted the same way as Timesheets
-- (breaks and the automatic lunch taken out; time still on the clock counted up to now).
create or replace function public.fc_week_hours(p_start timestamptz, p_now timestamptz default now())
returns table (employee_id uuid, hours numeric)
language sql stable security definer set search_path = public as $$
  with st as (
    select coalesce((s.data ->> 'autoLunch')::boolean, true) as auto,
           coalesce((s.data ->> 'autoLunchAfterHours')::numeric, 6) * 60 as after_min,
           coalesce((s.data ->> 'autoLunchMinutes')::numeric, 30) as lunch_min,
           coalesce((s.data ->> 'missedOutHours')::numeric, 16) as missed_h
    from (select 1) x left join public.settings s on s.id = 1),
  p as (
    select pu.employee_id, pu.kind, pu.ts,
           sum(case when pu.kind = 'in' then 1 else 0 end) over w as shift_no,
           lead(pu.kind) over w as nk, lead(pu.ts) over w as nts
    from public.punches pu
    where pu.ts >= p_start and pu.ts <= p_now
    window w as (partition by pu.employee_id order by pu.ts, pu.id)),
  sh as (
    select p.employee_id, p.shift_no,
           min(p.ts) filter (where p.kind = 'in')  as t_in,
           min(p.ts) filter (where p.kind = 'out') as t_out
    from p where p.shift_no > 0 group by p.employee_id, p.shift_no),
  bk as (
    select p.employee_id, p.shift_no,
           sum(extract(epoch from (case when p.nk in ('break_end', 'out') then p.nts when p.nk is null then p_now else p.ts end) - p.ts)) / 60 as brk_min
    from p join sh on sh.employee_id = p.employee_id and sh.shift_no = p.shift_no
    where p.kind = 'break_start' and (sh.t_out is null or p.ts < sh.t_out)
    group by p.employee_id, p.shift_no),
  wk as (
    select sh.employee_id, sh.t_in, coalesce(bk.brk_min, 0) as brk_min,
           greatest(0, case
             when sh.t_out is not null then extract(epoch from sh.t_out - sh.t_in) / 60 - coalesce(bk.brk_min, 0)
             when sh.shift_no = max(sh.shift_no) over (partition by sh.employee_id)
                  and extract(epoch from p_now - sh.t_in) / 3600 < (select missed_h from st)
               then extract(epoch from p_now - sh.t_in) / 60 - coalesce(bk.brk_min, 0)
             else 0 end) as work_min
    from sh left join bk on bk.employee_id = sh.employee_id and bk.shift_no = sh.shift_no),
  dy as (
    select wk.employee_id, (wk.t_in at time zone 'America/New_York')::date as d, sum(wk.work_min) as worked, sum(wk.brk_min) as brk
    from wk group by wk.employee_id, (wk.t_in at time zone 'America/New_York')::date)
  select dy.employee_id,
         round((sum(dy.worked - case when st.auto and dy.worked > st.after_min then least(dy.worked, greatest(0, st.lunch_min - dy.brk)) else 0 end) / 60)::numeric, 2)
  from dy cross join st group by dy.employee_id
$$;
revoke all on function public.fc_week_hours(timestamptz, timestamptz) from public, anon, authenticated;

alter table public.fc_alerts add column if not exists overtime boolean not null default true;
alter table public.fc_alerts add column if not exists ot_near  numeric not null default 38;
alter table public.fc_alerts add column if not exists ot_over  numeric not null default 1;

-- One overtime email per person, per week, per level
create table if not exists public.fc_ot_sent (
  employee_id uuid not null references public.employees(id) on delete cascade,
  week_start  date not null,
  level       text not null check (level in ('near', 'over')),
  hours       numeric,
  sent_at     timestamptz not null default now(),
  primary key (employee_id, week_start, level)
);
alter table public.fc_ot_sent enable row level security;
revoke all on public.fc_ot_sent from anon, authenticated;

create or replace function public.get_alerts() returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  return (select jsonb_build_object(
      'email', a.email, 'morning', a.morning, 'backup', a.backup, 'from_addr', a.from_addr,
      'overtime', a.overtime, 'ot_near', a.ot_near, 'ot_over', a.ot_over,
      'has_key', exists (select 1 from vault.decrypted_secrets where name = 'resend_api_key' and decrypted_secret not like 'PASTE_%'),
      'cron', exists (select 1 from pg_extension where extname = 'pg_cron'))
    from public.fc_alerts a where a.id = 1);
end $$;

drop function if exists public.set_alerts(text, boolean, boolean, text);
create or replace function public.set_alerts(p_email text, p_morning boolean, p_backup boolean, p_from text,
                                             p_overtime boolean, p_ot_near numeric, p_ot_over numeric) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if coalesce(trim(p_email), '') <> '' and trim(p_email) !~ '^[^@\s,]+@[^@\s,]+\.[^@\s,]+(\s*,\s*[^@\s,]+@[^@\s,]+\.[^@\s,]+)*$' then
    raise exception 'Check the email address. Separate more than one with commas.';
  end if;
  if coalesce(p_ot_near, 38) <= 0 or coalesce(p_ot_near, 38) > 100 or coalesce(p_ot_over, 1) < 0 or coalesce(p_ot_over, 1) > 60 then
    raise exception 'Check the overtime hours.';
  end if;
  update public.fc_alerts set email = nullif(trim(p_email), ''), morning = coalesce(p_morning, true),
         backup = coalesce(p_backup, true), from_addr = nullif(trim(p_from), ''),
         overtime = coalesce(p_overtime, true), ot_near = coalesce(p_ot_near, 38), ot_over = coalesce(p_ot_over, 1)
   where id = 1;
end $$;
revoke all on function public.set_alerts(text, boolean, boolean, text, boolean, numeric, numeric) from public, anon;
grant execute on function public.set_alerts(text, boolean, boolean, text, boolean, numeric, numeric) to authenticated;

-- Overtime email: sent as soon as someone gets close to overtime, and again when they are over by more than the allowed amount.
create or replace function public.fc_overtime_alert(p_force boolean default false) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare
  tz constant text := 'America/New_York';
  v_on boolean; v_near numeric; v_over numeric; st jsonb; v_today date; v_ws int; v_week date; v_start timestamptz; v_ot numeric;
  t_near text := ''; t_over text := ''; n_near int := 0; n_over int := 0; ids_near uuid[] := '{}'; ids_over uuid[] := '{}'; r record;
begin
  select overtime, ot_near, ot_over into v_on, v_near, v_over from public.fc_alerts where id = 1;
  if not coalesce(v_on, false) and not p_force then return 'off'; end if;
  select data into st from public.settings where id = 1;
  v_today := (now() at time zone tz)::date;
  v_ws := coalesce((st ->> 'weekStart')::int, 1);
  v_week := v_today - ((extract(dow from v_today)::int - v_ws + 7) % 7);
  v_start := v_week::timestamp at time zone tz;
  v_ot := coalesce((st ->> 'otWeekly')::numeric, 40);

  for r in
    select e.id, e.name, h.hours,
           coalesce((select p.kind <> 'out' from public.punches p where p.employee_id = e.id and p.ts > now() - interval '16 hours' order by p.ts desc limit 1), false) as on_clock,
           exists (select 1 from public.fc_ot_sent s where s.employee_id = e.id and s.week_start = v_week and s.level = 'near') as sent_near,
           exists (select 1 from public.fc_ot_sent s where s.employee_id = e.id and s.week_start = v_week and s.level = 'over') as sent_over
    from public.fc_week_hours(v_start) h join public.employees e on e.id = h.employee_id
    where e.active and h.hours >= least(v_near, v_ot + v_over)
    order by h.hours desc
  loop
    if r.hours > v_ot + v_over then
      if p_force or not r.sent_over then
        n_over := n_over + 1; ids_over := ids_over || r.id;
        t_over := t_over || '<li><b>' || fc_html(r.name) || '</b>: ' || round(r.hours, 1) || ' hours, <b style="color:#b91c1c">' || round(r.hours - v_ot, 1) || ' overtime</b>' ||
                  case when r.on_clock then ' (on the clock now)' else '' end || '</li>';
      end if;
    elsif r.hours >= v_near then
      if p_force or not (r.sent_near or r.sent_over) then
        n_near := n_near + 1; ids_near := ids_near || r.id;
        t_near := t_near || '<li><b>' || fc_html(r.name) || '</b>: ' || round(r.hours, 1) || ' hours' ||
                  case when r.hours > v_ot then ', ' || round(r.hours - v_ot, 1) || ' overtime' else ', ' || round(v_ot - r.hours, 1) || ' to go before overtime' end ||
                  case when r.on_clock then ' (on the clock now)' else '' end || '</li>';
      end if;
    end if;
  end loop;

  if n_near = 0 and n_over = 0 and not p_force then return 'nothing new'; end if;
  if not public.fc_send(
      'Time clock overtime: ' ||
        case when n_over > 0 then n_over || ' over by more than ' || v_over || ' hr' else '' end ||
        case when n_over > 0 and n_near > 0 then ', ' else '' end ||
        case when n_near > 0 then n_near || ' about to hit overtime' else '' end ||
        case when n_over = 0 and n_near = 0 then 'nobody close right now' else '' end,
      '<div style="font-family:Arial,sans-serif;font-size:14px">' ||
      '<h3 style="margin:0 0 6px">More than ' || v_over || ' hour' || case when v_over = 1 then '' else 's' end || ' of overtime this week</h3>' ||
      case when n_over > 0 then '<ul>' || t_over || '</ul>' else '<p>Nobody.</p>' end ||
      '<h3 style="margin:16px 0 6px">About to hit overtime (' || v_near || '+ hours, overtime starts at ' || v_ot || ')</h3>' ||
      case when n_near > 0 then '<ul>' || t_near || '</ul>' else '<p>Nobody.</p>' end ||
      '<p style="color:#64748b;font-size:12px">Hours count time still on the clock, with breaks and the automatic lunch taken out. You get one email per person for each level each week.</p>' ||
      '<p><a href="https://clock.watersmechanical.net/">Open the time clock</a></p></div>') then
    return 'email not set up';
  end if;
  if not p_force then
    insert into public.fc_ot_sent (employee_id, week_start, level, hours)
      select x, v_week, 'near', null from unnest(ids_near || ids_over) x on conflict do nothing;
    insert into public.fc_ot_sent (employee_id, week_start, level, hours)
      select x, v_week, 'over', null from unnest(ids_over) x on conflict do nothing;
  end if;
  return 'sent';
end $$;
revoke all on function public.fc_overtime_alert(boolean) from public, anon, authenticated;

-- The morning email now uses the same hours as Timesheets
create or replace function public.fc_morning_alert(p_force boolean default false) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare
  tz constant text := 'America/New_York';
  v_on boolean; st jsonb; v_today date; v_ws int; v_week date; v_start timestamptz; v_warn numeric; v_ot numeric;
  v_missed text := ''; v_close text := ''; n_missed int := 0; n_close int := 0; r record;
begin
  select morning into v_on from public.fc_alerts where id = 1;
  if not coalesce(v_on, false) and not p_force then return 'off'; end if;
  select data into st from public.settings where id = 1;
  v_today := (now() at time zone tz)::date;
  v_ws := coalesce((st ->> 'weekStart')::int, 1);
  v_week := v_today - ((extract(dow from v_today)::int - v_ws + 7) % 7);
  v_start := v_week::timestamp at time zone tz;
  v_ot := coalesce((st ->> 'otWeekly')::numeric, 40);
  v_warn := coalesce((st ->> 'otWarn')::numeric, v_ot - 8);

  for r in
    select e.name, l.kind, l.ts from (
      select distinct on (employee_id) employee_id, kind, ts from public.punches
      where ts > now() - interval '4 days' order by employee_id, ts desc) l
    join public.employees e on e.id = l.employee_id
    where e.active and l.kind <> 'out' and l.ts < (v_today::timestamp at time zone tz)
    order by e.name
  loop
    n_missed := n_missed + 1;
    v_missed := v_missed || '<li><b>' || fc_html(r.name) || '</b>: last punch ' ||
      case r.kind when 'in' then 'clock in' when 'break_start' then 'start break' else 'end break' end || ' ' ||
      to_char(r.ts at time zone tz, 'Dy Mon DD "at" HH12:MI AM') || '</li>';
  end loop;

  for r in
    select e.name, round(h.hours, 1) as h from public.fc_week_hours(v_start) h join public.employees e on e.id = h.employee_id
    where e.active and h.hours >= v_warn order by h.hours desc
  loop
    n_close := n_close + 1;
    v_close := v_close || '<li><b>' || fc_html(r.name) || '</b>: ' || r.h || ' hours' ||
      case when r.h >= v_ot then ' <b style="color:#b91c1c">(over ' || v_ot || ')</b>' else '' end || '</li>';
  end loop;

  if n_missed = 0 and n_close = 0 and not p_force then return 'nothing to report'; end if;
  if not public.fc_send(
      'Time clock: ' || case when n_missed > 0 then n_missed || ' missed clock-out' || case when n_missed > 1 then 's' else '' end else 'morning check' end ||
        case when n_close > 0 then ', ' || n_close || ' near overtime' else '' end,
      '<div style="font-family:Arial,sans-serif;font-size:14px">' ||
      '<h3 style="margin:0 0 6px">Still clocked in from before today</h3>' ||
      case when n_missed > 0 then '<ul>' || v_missed || '</ul><p>Fix these in Timesheets (click the person) or in Clock in/out → Edit times.</p>' else '<p>None. Everyone clocked out.</p>' end ||
      '<h3 style="margin:16px 0 6px">Close to overtime this week (' || v_warn || '+ hours)</h3>' ||
      case when n_close > 0 then '<ul>' || v_close || '</ul>' else '<p>Nobody yet.</p>' end ||
      '<p><a href="https://clock.watersmechanical.net/">Open the time clock</a></p></div>') then
    return 'email not set up';
  end if;
  return 'sent';
end $$;

create or replace function public.send_test_email(p_which text) returns text
language plpgsql security definer set search_path = public as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_which = 'backup' then return public.fc_weekly_backup(true); end if;
  if p_which = 'overtime' then return public.fc_overtime_alert(true); end if;
  return public.fc_morning_alert(true);
end $$;

-- Checks for overtime every 30 minutes
do $$ begin
  perform cron.schedule('fc-overtime-alert', '*/30 * * * *', 'select public.fc_overtime_alert(false)');
exception when others then raise notice 'Could not schedule the overtime email: %', sqlerrm;
end $$;

-- ===== Version 2.34: clock-in problem log =====
-- The iPads and phones write a line here when someone tries to clock in and can't, so the office can see why.
create table if not exists public.clock_issues (
  id          uuid primary key default gen_random_uuid(),
  at          timestamptz not null default now(),
  site_id     uuid references public.sites(id) on delete set null,
  employee_id uuid references public.employees(id) on delete cascade,
  device      text not null default 'ipad' check (device in ('ipad', 'phone')),
  code        text not null check (char_length(code) between 1 and 40),
  message     text not null check (char_length(message) <= 400),
  detail      jsonb check (detail is null or pg_column_size(detail) <= 2000),
  created_by  uuid,
  emailed_at  timestamptz
);
create index if not exists clock_issues_at on public.clock_issues (at desc);
alter table public.clock_issues add column if not exists reviewed_at timestamptz;   -- the office has looked at it (version 2.75)
alter table public.clock_issues add column if not exists reviewed_by text;
alter table public.clock_issues enable row level security;
revoke all on public.clock_issues from anon, authenticated;
grant select, insert, delete on public.clock_issues to authenticated;
drop policy if exists fc_issue_insert on public.clock_issues;
create policy fc_issue_insert on public.clock_issues for insert to authenticated
  with check (public.fc_role() = 'site' or public.fc_is_admin()
              or (public.fc_role() = 'mobile' and device = 'phone' and (employee_id is null or employee_id = public.fc_employee())));
drop policy if exists fc_issue_read on public.clock_issues;
create policy fc_issue_read on public.clock_issues for select to authenticated using (public.fc_is_admin());
drop policy if exists fc_issue_delete on public.clock_issues;
create policy fc_issue_delete on public.clock_issues for delete to authenticated using (public.fc_is_admin());
create or replace function public.fc_issue_stamp() returns trigger language plpgsql as $$
begin
  new.created_by := auth.uid(); new.emailed_at := null; new.reviewed_at := null; new.reviewed_by := null;
  if new.at is null or new.at > now() + interval '5 minutes' or new.at < now() - interval '7 days' then new.at := now(); end if;
  return new;
end $$;
drop trigger if exists fc_issue_stamp on public.clock_issues;
create trigger fc_issue_stamp before insert on public.clock_issues for each row execute function public.fc_issue_stamp();

alter table public.fc_alerts add column if not exists problems boolean not null default true;
alter table public.fc_alerts add column if not exists leave_mail boolean not null default true;
alter table public.fc_alerts add column if not exists writeup_mail boolean not null default true;

create or replace function public.get_alerts() returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  return (select jsonb_build_object(
      'email', a.email, 'morning', a.morning, 'backup', a.backup, 'from_addr', a.from_addr,
      'overtime', a.overtime, 'ot_near', a.ot_near, 'ot_over', a.ot_over, 'problems', a.problems, 'leave', a.leave_mail, 'writeup', a.writeup_mail, 'forms', to_jsonb(a) -> 'forms_mail',
      'has_key', exists (select 1 from vault.decrypted_secrets where name = 'resend_api_key' and decrypted_secret not like 'PASTE_%'),
      'cron', exists (select 1 from pg_extension where extname = 'pg_cron'))
    from public.fc_alerts a where a.id = 1);
end $$;
create or replace function public.set_alert_flag(p_name text, p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_name = 'problems' then update public.fc_alerts set problems = coalesce(p_on, true) where id = 1;
  elsif p_name = 'leave' then update public.fc_alerts set leave_mail = coalesce(p_on, true) where id = 1;
  elsif p_name = 'writeup' then update public.fc_alerts set writeup_mail = coalesce(p_on, true) where id = 1;
  elsif p_name = 'forms' then update public.fc_alerts set forms_mail = coalesce(p_on, true) where id = 1;
  else raise exception 'Unknown setting.'; end if;
end $$;
revoke all on function public.set_alert_flag(text, boolean) from public, anon;
grant execute on function public.set_alert_flag(text, boolean) to authenticated;

-- Email: new problems since the last email (checked every 10 minutes). A missed box or a wrong PIN on a web page is only in the log, not the email.
create or replace function public.fc_issue_alert(p_force boolean default false) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare
  tz constant text := 'America/New_York';
  v_on boolean; v_list text := ''; n int := 0; v_total int; r record;
begin
  select problems into v_on from public.fc_alerts where id = 1;
  if not coalesce(v_on, false) and not p_force then return 'off'; end if;
  delete from public.clock_issues where at < now() - interval '45 days';
  select count(*) into v_total from public.clock_issues i
   where i.at > now() - interval '24 hours' and (p_force or i.emailed_at is null) and i.code not in ('web_form', 'web_pin');
  if v_total = 0 and not p_force then return 'nothing new'; end if;
  for r in
    select i.at, i.device, i.message, e.name as emp, s.name as site, i.detail ->> 'closest' as closest, i.detail ->> 'typed' as typed, i.detail ->> 'guess' as guess, i.detail ->> 'maybe' as maybe,
      case i.detail ->> 'page' when 'timeoff' then 'Sick leave' when 'ticket' then 'Delivery ticket' when 'writeup' then 'Write-up' when 'sign' then 'Signing a write-up' when 'submittals' then 'Submittals (foremen)' when 'paystubs' then 'Pay stubs' when 'mytime' then 'Approve my hours' when 'newhire' then 'New hire sign-up' when 'forms' then 'Onboarding and update my info' end as page
    from public.clock_issues i
    left join public.employees e on e.id = i.employee_id
    left join public.sites s on s.id = i.site_id
    where i.at > now() - interval '24 hours' and (p_force or i.emailed_at is null) and i.code not in ('web_form', 'web_pin')
    order by i.at desc limit 40
  loop
    n := n + 1;
    v_list := v_list || '<li><b>' || to_char(r.at at time zone tz, 'Dy HH12:MI AM') || '</b> · ' ||
      fc_html(case when r.device = 'web' then coalesce(r.page, 'Website') when r.device = 'phone' then 'Phone' else coalesce(r.site, 'iPad') end) || ' · <b>' ||
      fc_html(coalesce(r.emp, case when r.closest is not null then case when r.maybe = 'true' then 'Maybe ' when r.guess = 'true' then 'Probably ' when r.device = 'web' then '' else 'Maybe ' end || r.closest when r.typed is not null then r.typed || ' (name they typed)' else 'Unknown person' end)) || '</b><br>' ||
      fc_html(r.message) || '</li>';
  end loop;
  if not public.fc_send(
      'Time clock: ' || case when v_total = 0 then 'no problems' else v_total || ' problem' || case when v_total = 1 then '' else 's' end end,
      '<div style="font-family:Arial,sans-serif;font-size:14px"><h3 style="margin:0 0 6px">Someone had trouble with the time clock or an employee page</h3>' ||
      case when n > 0 then '<ul>' || v_list || '</ul>' || case when v_total > n then '<p>…and ' || (v_total - n) || ' more.</p>' else '' end else '<p>Nothing in the last 24 hours.</p>' end ||
      '<p>Open the <b>Problems</b> tab in the time clock for what to do about each one. If someone still needs to be clocked in, use Clock in/out.</p>' ||
      '<p><a href="https://clock.watersmechanical.net/">Open the time clock</a></p></div>') then
    return 'email not set up';
  end if;
  if not p_force then update public.clock_issues set emailed_at = now() where emailed_at is null and at > now() - interval '24 hours'; end if;
  return 'sent';
end $$;
revoke all on function public.fc_issue_alert(boolean) from public, anon, authenticated;

create or replace function public.send_test_email(p_which text) returns text
language plpgsql security definer set search_path = public as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_which = 'backup' then return public.fc_weekly_backup(true); end if;
  if p_which = 'overtime' then return public.fc_overtime_alert(true); end if;
  if p_which = 'problems' then return public.fc_issue_alert(true); end if;
  if p_which = 'leave' then return public.fc_leave_alert(true); end if;
  if p_which = 'writeup' then return public.fc_writeup_alert(true); end if;
  if p_which = 'forms' then return public.fc_forms_alert(true); end if;
  return public.fc_morning_alert(true);
end $$;

do $$ begin
  perform cron.schedule('fc-issue-alert', '*/10 * * * *', 'select public.fc_issue_alert(false)');
exception when others then raise notice 'Could not schedule the problems email: %', sqlerrm;
end $$;

-- ===== Version 2.35: purchase orders and change orders (the po.html office page) =====
create table if not exists public.po_vendors (
  id         uuid primary key default gen_random_uuid(),
  vendor_no  text not null check (char_length(vendor_no) between 1 and 30),
  name       text not null,
  address1   text, address2 text, city text, state text, zip text,
  contact    text, phone text, email text, terms text,
  active     boolean not null default true,
  created_at timestamptz not null default now()
);
create unique index if not exists po_vendors_no on public.po_vendors (lower(vendor_no));

create table if not exists public.po_settings (
  id      int primary key default 1 check (id = 1),
  next_no bigint not null default 1001,
  data    jsonb not null default '{}'::jsonb
);
insert into public.po_settings (id) values (1) on conflict (id) do nothing;

create table if not exists public.pos (
  id            uuid primary key default gen_random_uuid(),
  po_no         text not null unique,
  kind          text not null default 'po' check (kind in ('po', 'sub')),
  vendor_id     uuid not null references public.po_vendors(id),
  job_id        uuid references public.jobs(id) on delete set null,
  po_date       date not null default current_date,
  delivery_date date,
  description   text,
  ship_to       text,
  instructions  text,
  terms         text,
  retainage_pct numeric not null default 0 check (retainage_pct between 0 and 100),
  tax_pct       numeric not null default 0 check (tax_pct between 0 and 30),
  status        text not null default 'draft' check (status in ('draft', 'issued', 'closed', 'void')),
  created_by    text,
  created_at    timestamptz not null default now(),
  updated_by    text,
  updated_at    timestamptz not null default now(),
  exported_at   timestamptz,
  exported_by   text
);
-- Change orders to a PO or subcontract (CO 1, 2, 3...). The original PO is "CO 0".
create table if not exists public.po_changes (
  id          uuid primary key default gen_random_uuid(),
  po_id       uuid not null references public.pos(id) on delete cascade,
  co_no       int not null check (co_no > 0),
  co_date     date not null default current_date,
  description text,
  status      text not null default 'pending' check (status in ('pending', 'approved', 'void')),
  created_by  text,
  created_at  timestamptz not null default now(),
  exported_at timestamptz,
  exported_by text,
  unique (po_id, co_no)
);
create table if not exists public.po_lines (
  id          uuid primary key default gen_random_uuid(),
  po_id       uuid not null references public.pos(id) on delete cascade,
  co_no       int not null default 0 check (co_no >= 0),
  line_no     int not null,
  item_no     text,
  description text not null,
  qty         numeric not null default 1,
  um          text,
  unit_cost   numeric not null default 0,
  amount      numeric not null default 0,
  job_id      uuid references public.jobs(id) on delete set null,
  phase       text,
  cost_code   text,
  cost_class  text,
  taxable     boolean not null default false
);
create index if not exists po_lines_po on public.po_lines (po_id, co_no, line_no);

-- Documents attached to a PO or change order (quotes, drawings, signed copies). The files are in a private storage bucket.
create table if not exists public.po_files (
  id          uuid primary key default gen_random_uuid(),
  po_id       uuid not null references public.pos(id) on delete cascade,
  co_no       int not null default 0,
  name        text not null check (char_length(name) <= 200),
  path        text not null unique,
  size        bigint,
  mime        text,
  uploaded_by text,
  uploaded_at timestamptz not null default now()
);
create index if not exists po_files_po on public.po_files (po_id, co_no);

-- Office (admin) logins only
do $$ declare t text; begin
  foreach t in array array['po_vendors', 'po_settings', 'pos', 'po_changes', 'po_lines', 'po_files'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('grant select, insert, update, delete on public.%I to authenticated', t);
    execute format('drop policy if exists fc_admin_all on public.%I', t);
    execute format('create policy fc_admin_all on public.%I for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin())', t);
  end loop;
end $$;

-- Who created and last changed each PO and change order
create or replace function public.po_stamp() returns trigger language plpgsql as $$
declare who text := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text);
begin
  if tg_op = 'INSERT' then
    new.created_by := who; new.created_at := now();
    if tg_table_name = 'pos' then new.updated_by := who; new.updated_at := now(); end if;
  else
    new.created_by := old.created_by; new.created_at := old.created_at;
    if tg_table_name = 'pos' then new.updated_by := who; new.updated_at := now(); end if;
  end if;
  if new.exported_at is distinct from (case when tg_op = 'UPDATE' then old.exported_at end) then
    new.exported_by := case when new.exported_at is null then null else who end;
  end if;
  return new;
end $$;
drop trigger if exists po_stamp on public.pos;
create trigger po_stamp before insert or update on public.pos for each row execute function public.po_stamp();
drop trigger if exists po_stamp on public.po_changes;
create trigger po_stamp before insert or update on public.po_changes for each row execute function public.po_stamp();

-- The next PO number in the running sequence (skips any number already used)
create or replace function public.po_next_no() returns text
language plpgsql security definer set search_path = public as $$
declare n bigint;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  loop
    update public.po_settings set next_no = next_no + 1 where id = 1 returning next_no - 1 into n;
    exit when not exists (select 1 from public.pos where po_no = n::text);
  end loop;
  return n::text;
end $$;

-- Replaces all the lines of one PO (p_co = 0) or one change order in a single step
create or replace function public.po_save_lines(p_po uuid, p_co int, p_lines jsonb) returns int
language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if not exists (select 1 from public.pos where id = p_po) then raise exception 'That PO was not found.'; end if;
  if p_co > 0 and not exists (select 1 from public.po_changes where po_id = p_po and co_no = p_co) then raise exception 'That change order was not found.'; end if;
  if p_co = 0 and exists (select 1 from public.pos where id = p_po and exported_at is not null) then
    raise exception 'This PO has already been sent to Foundation. Use a change order to change it.';
  end if;
  if p_co > 0 and exists (select 1 from public.po_changes where po_id = p_po and co_no = p_co and exported_at is not null) then
    raise exception 'This change order has already been sent to Foundation. Add another change order instead.';
  end if;
  delete from public.po_lines where po_id = p_po and co_no = p_co;
  insert into public.po_lines (po_id, co_no, line_no, item_no, description, qty, um, unit_cost, amount, job_id, phase, cost_code, cost_class, taxable)
  select p_po, p_co, row_number() over (order by a.ord), nullif(trim(x.item_no), ''), x.description, coalesce(x.qty, 1), nullif(trim(x.um), ''),
         coalesce(x.unit_cost, 0), round(coalesce(x.amount, coalesce(x.qty, 1) * coalesce(x.unit_cost, 0)), 2),
         x.job_id, nullif(trim(x.phase), ''), nullif(trim(x.cost_code), ''), nullif(trim(x.cost_class), ''), coalesce(x.taxable, false)
  from jsonb_array_elements(coalesce(p_lines, '[]'::jsonb)) with ordinality as a(el, ord)
       cross join lateral jsonb_to_record(a.el)
         as x(item_no text, description text, qty numeric, um text, unit_cost numeric, amount numeric, job_id uuid, phase text, cost_code text, cost_class text, taxable boolean)
  where coalesce(trim(x.description), '') <> ''
  order by a.ord;
  get diagnostics n = row_count;
  return n;
end $$;
revoke all on function public.po_next_no() from public, anon;
revoke all on function public.po_save_lines(uuid, int, jsonb) from public, anon;
grant execute on function public.po_next_no() to authenticated;
grant execute on function public.po_save_lines(uuid, int, jsonb) to authenticated;

create or replace function public.po_file_stamp() returns trigger language plpgsql as $$
begin
  new.uploaded_by := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text); new.uploaded_at := now();
  return new;
end $$;
drop trigger if exists po_file_stamp on public.po_files;
create trigger po_file_stamp before insert on public.po_files for each row execute function public.po_file_stamp();
do $$ begin
  insert into storage.buckets (id, name, public, file_size_limit) values ('po-docs', 'po-docs', false, 26214400) on conflict (id) do nothing;
  drop policy if exists po_docs_admin on storage.objects;
  create policy po_docs_admin on storage.objects for all to authenticated
    using (bucket_id = 'po-docs' and public.fc_is_admin()) with check (bucket_id = 'po-docs' and public.fc_is_admin());
exception when others then raise notice 'Could not set up document storage: %', sqlerrm;
end $$;

-- ===== Version 2.36: vendor defaults (G/L account, cost code, cost class) and a G/L account on each PO line =====
alter table public.po_vendors add column if not exists gl_account text;
alter table public.po_vendors add column if not exists cost_code  text;
alter table public.po_vendors add column if not exists cost_class text;
alter table public.po_lines   add column if not exists gl_account text;

-- Replaces all the lines of one PO (p_co = 0) or one change order in a single step
create or replace function public.po_save_lines(p_po uuid, p_co int, p_lines jsonb) returns int
language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if not exists (select 1 from public.pos where id = p_po) then raise exception 'That PO was not found.'; end if;
  if p_co > 0 and not exists (select 1 from public.po_changes where po_id = p_po and co_no = p_co) then raise exception 'That change order was not found.'; end if;
  if p_co = 0 and exists (select 1 from public.pos where id = p_po and exported_at is not null) then
    raise exception 'This PO has already been sent to Foundation. Use a change order to change it.';
  end if;
  if p_co > 0 and exists (select 1 from public.po_changes where po_id = p_po and co_no = p_co and exported_at is not null) then
    raise exception 'This change order has already been sent to Foundation. Add another change order instead.';
  end if;
  delete from public.po_lines where po_id = p_po and co_no = p_co;
  insert into public.po_lines (po_id, co_no, line_no, item_no, description, qty, um, unit_cost, amount, job_id, phase, cost_code, cost_class, taxable, gl_account)
  select p_po, p_co, row_number() over (order by a.ord), nullif(trim(x.item_no), ''), x.description, coalesce(x.qty, 1), nullif(trim(x.um), ''),
         coalesce(x.unit_cost, 0), round(coalesce(x.amount, coalesce(x.qty, 1) * coalesce(x.unit_cost, 0)), 2),
         x.job_id, nullif(trim(x.phase), ''), nullif(trim(x.cost_code), ''), nullif(trim(x.cost_class), ''), coalesce(x.taxable, false), nullif(trim(x.gl_account), '')
  from jsonb_array_elements(coalesce(p_lines, '[]'::jsonb)) with ordinality as a(el, ord)
       cross join lateral jsonb_to_record(a.el)
         as x(item_no text, description text, qty numeric, um text, unit_cost numeric, amount numeric, job_id uuid, phase text, cost_code text, cost_class text, taxable boolean, gl_account text)
  where coalesce(trim(x.description), '') <> ''
  order by a.ord;
  get diagnostics n = row_count;
  return n;
end $$;

-- ----- Quote reader: reads an uploaded quote with Claude and hands back the fields for a PO -----
-- The Claude API key is kept in the Vault (like the email key). It is never sent back to the browser.
create table if not exists public.po_reads (
  id          uuid primary key default gen_random_uuid(),
  request_id  bigint,
  file_name   text,
  model       text,
  created_at  timestamptz not null default now(),
  created_by  text
);
alter table public.po_reads enable row level security;
revoke all on public.po_reads from anon, authenticated;   -- no policies: only the functions below use it

create or replace function public.po_ai_status() returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  return jsonb_build_object(
    'has_key', exists (select 1 from vault.decrypted_secrets where name = 'anthropic_api_key' and decrypted_secret like 'sk-ant-%'),
    'net', exists (select 1 from pg_extension where extname = 'pg_net'),
    'month', (select count(*) from public.po_reads where created_at >= date_trunc('month', now())));
end $$;

create or replace function public.po_ai_set_key(p_key text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if coalesce(trim(p_key), '') = '' then
    delete from vault.secrets where name = 'anthropic_api_key';
    return;
  end if;
  if trim(p_key) !~ '^sk-ant-[A-Za-z0-9_-]{20,}$' then raise exception 'That does not look like a Claude API key (it starts with sk-ant-).'; end if;
  if exists (select 1 from vault.secrets where name = 'anthropic_api_key') then
    perform vault.update_secret((select id from vault.secrets where name = 'anthropic_api_key'), trim(p_key));
  else
    perform vault.create_secret(trim(p_key), 'anthropic_api_key', 'Reads quotes into purchase orders');
  end if;
end $$;

-- Sends one document (PDF or picture, base64) to Claude. The answer is picked up with po_read_result.
create or replace function public.po_read_start(p_name text, p_media text, p_data text, p_prompt text, p_model text default null) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare v_key text; v_model text; v_doc jsonb; v_req bigint; v_id uuid;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if p_media not in ('application/pdf', 'image/jpeg', 'image/png', 'image/webp', 'image/gif') then raise exception 'Only PDFs and pictures can be read.'; end if;
  if coalesce(length(p_data), 0) < 100 then raise exception 'That file is empty.'; end if;
  if length(p_data) > 12000000 then raise exception 'That file is too big to read. It can still be attached.'; end if;
  if coalesce(trim(p_prompt), '') = '' then raise exception 'Nothing to ask.'; end if;
  select decrypted_secret into v_key from vault.decrypted_secrets where name = 'anthropic_api_key';
  if v_key is null or v_key not like 'sk-ant-%' then raise exception 'The quote reader is not set up yet. Add the Claude API key in Settings.'; end if;
  if not exists (select 1 from pg_extension where extname = 'pg_net') then raise exception 'The quote reader needs the pg_net extension turned on in Supabase.'; end if;
  if (select count(*) from public.po_reads where created_at > now() - interval '1 hour') >= 200 then raise exception 'Too many documents have been read in the last hour. Try again later.'; end if;
  v_model := coalesce(nullif(trim(p_model), ''), 'claude-sonnet-5-6');
  if v_model !~ '^claude-[a-z0-9.-]{3,60}$' then raise exception 'Check the model name in Settings.'; end if;
  v_doc := jsonb_build_object('type', case when p_media = 'application/pdf' then 'document' else 'image' end,
                              'source', jsonb_build_object('type', 'base64', 'media_type', p_media, 'data', p_data));
  select net.http_post(
    url := 'https://api.anthropic.com/v1/messages',
    headers := jsonb_build_object('x-api-key', v_key, 'anthropic-version', '2023-06-01', 'content-type', 'application/json'),
    body := jsonb_build_object('model', v_model, 'max_tokens', 8000, 'messages', jsonb_build_array(
              jsonb_build_object('role', 'user', 'content', jsonb_build_array(v_doc, jsonb_build_object('type', 'text', 'text', left(p_prompt, 20000)))))),
    timeout_milliseconds := 150000) into v_req;
  insert into public.po_reads (request_id, file_name, model, created_by)
    values (v_req, left(p_name, 200), v_model, coalesce(auth.jwt() ->> 'email', ''))
    returning id into v_id;
  delete from public.po_reads where created_at < now() - interval '400 days';
  return v_id;
end $$;

create or replace function public.po_read_result(p_id uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare r public.po_reads; v_status int; v_content text; v_timed boolean; v_err text; v_found boolean := false; j jsonb; v_text text; v_msg text;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  select * into r from public.po_reads where id = p_id;
  if r.id is null then raise exception 'That read was not found.'; end if;
  select true, status_code, content, timed_out, error_msg into v_found, v_status, v_content, v_timed, v_err from net._http_response where id = r.request_id;
  if not coalesce(v_found, false) then
    if r.created_at < now() - interval '4 minutes' then return jsonb_build_object('status', 'error', 'message', 'Reading took too long. Try again.'); end if;
    return jsonb_build_object('status', 'pending');
  end if;
  if coalesce(v_timed, false) or v_status is null then
    return jsonb_build_object('status', 'error', 'message', 'Could not reach Claude to read the document. Try again.', 'detail', v_err);
  end if;
  begin j := v_content::jsonb; exception when others then j := null; end;
  if v_status <> 200 then
    v_msg := coalesce(j -> 'error' ->> 'message', left(v_content, 300), 'no details');
    return jsonb_build_object('status', 'error', 'code', v_status, 'message', case
      when v_status = 401 then 'Claude did not accept the API key. Check it in Settings.'
      when v_status = 404 then 'Claude does not know the model name in Settings.'
      when v_status = 429 then 'Claude is busy or the account is over its limit. Try again in a minute.'
      when v_status in (500, 529) then 'Claude is having trouble right now. Try again in a minute.'
      when v_msg ilike '%credit balance%' then 'The Claude API account is out of credits.'
      else 'Claude could not read it: ' || v_msg end, 'detail', v_msg);
  end if;
  select string_agg(b ->> 'text', '') into v_text from jsonb_array_elements(coalesce(j -> 'content', '[]'::jsonb)) b where b ->> 'type' = 'text';
  return jsonb_build_object('status', 'done', 'text', coalesce(v_text, ''), 'stop', j ->> 'stop_reason', 'usage', j -> 'usage');
end $$;

revoke all on function public.po_ai_status() from public, anon;
revoke all on function public.po_ai_set_key(text) from public, anon;
revoke all on function public.po_read_start(text, text, text, text, text) from public, anon;
revoke all on function public.po_read_result(uuid) from public, anon;
grant execute on function public.po_ai_status() to authenticated;
grant execute on function public.po_ai_set_key(text) to authenticated;
grant execute on function public.po_read_start(text, text, text, text, text) to authenticated;
grant execute on function public.po_read_result(uuid) to authenticated;

-- ----- Delivery tickets sent in by foremen from the field (ticket.html) -----
alter table public.employees add column if not exists foreman boolean not null default false;

create table if not exists public.po_tickets (
  id            uuid primary key default gen_random_uuid(),
  created_at    timestamptz not null default now(),
  employee_id   uuid references public.employees(id) on delete set null,
  employee_name text,
  job_id        uuid references public.jobs(id) on delete set null,
  po_hint       text,                      -- PO number the foreman typed, if any
  note          text,
  problem       boolean not null default false,
  request_id    bigint,                    -- the reader's request, if one was sent
  read          jsonb,                     -- what the reader found on the ticket
  read_at       timestamptz,
  po_id         uuid references public.pos(id) on delete set null,
  matched_by    text check (matched_by in ('reader', 'foreman', 'office')),
  filed_at      timestamptz                -- when the photos were moved into the PO's documents
);
create index if not exists po_tickets_po on public.po_tickets (po_id);
create table if not exists public.po_ticket_pages (
  id         uuid primary key default gen_random_uuid(),
  ticket_id  uuid not null references public.po_tickets(id) on delete cascade,
  page_no    int not null,
  mime       text not null,
  data       text,                         -- base64 photo, cleared once it is filed with the PO's documents
  file_id    uuid references public.po_files(id) on delete set null
);
create index if not exists po_ticket_pages_ticket on public.po_ticket_pages (ticket_id);
alter table public.po_tickets enable row level security;
alter table public.po_ticket_pages enable row level security;
revoke all on public.po_tickets from anon, authenticated;
revoke all on public.po_ticket_pages from anon, authenticated;
grant select, insert, update, delete on public.po_tickets to authenticated;
grant select, insert, update, delete on public.po_ticket_pages to authenticated;
drop policy if exists fc_admin_all on public.po_tickets;
create policy fc_admin_all on public.po_tickets for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());
drop policy if exists fc_admin_all on public.po_ticket_pages;
create policy fc_admin_all on public.po_ticket_pages for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());

-- Finds the one PO that the numbers point to. Tries each number as written, without the printed prefix (WM), and digits only.
create or replace function public.po_ticket_find(p_cands text[]) returns uuid
language plpgsql stable security definer set search_path = public as $$
declare v_pfx text; v_ids uuid[];
begin
  select upper(regexp_replace(coalesce(data ->> 'printPrefix', 'WM'), '[^A-Za-z0-9]', '', 'g')) into v_pfx from public.po_settings where id = 1;
  v_pfx := coalesce(v_pfx, 'WM');
  with c as (select distinct upper(regexp_replace(x, '[^A-Za-z0-9]', '', 'g')) as v from unnest(coalesce(p_cands, '{}')) x),
       c2 as (select v from c where v <> ''
              union select substr(v, length(v_pfx) + 1) from c where v_pfx <> '' and v like v_pfx || '%' and length(v) > length(v_pfx)
              union select regexp_replace(v, '[^0-9]', '', 'g') from c where length(regexp_replace(v, '[^0-9]', '', 'g')) >= 3)
  select array_agg(distinct p.id) into v_ids from public.pos p join c2 on upper(regexp_replace(p.po_no, '[^A-Za-z0-9]', '', 'g')) = c2.v where p.status <> 'void';
  if coalesce(array_length(v_ids, 1), 0) = 1 then return v_ids[1]; end if;
  return null;
end $$;
revoke all on function public.po_ticket_find(text[]) from public, anon, authenticated;

-- Picks up the reader's answer for one ticket, if it has arrived, and matches the ticket to its PO.
create or replace function public.po_ticket_process(p_id uuid) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare t public.po_tickets; v_found boolean; v_status int; v_content text; v_timed boolean; j jsonb; v_text text; q jsonb; v_po uuid;
begin
  select * into t from public.po_tickets where id = p_id for update;
  if t.id is null or t.request_id is null or t.read_at is not null then return; end if;
  select true, status_code, content, timed_out into v_found, v_status, v_content, v_timed from net._http_response where id = t.request_id;
  if not coalesce(v_found, false) then
    if t.created_at < now() - interval '5 minutes' then update public.po_tickets set read_at = now(), read = jsonb_build_object('error', 'The reader did not answer.') where id = p_id; end if;
    return;
  end if;
  begin j := v_content::jsonb; exception when others then j := null; end;
  if coalesce(v_timed, false) or v_status is distinct from 200 or j is null then
    update public.po_tickets set read_at = now(), read = jsonb_build_object('error', coalesce(j -> 'error' ->> 'message', 'The reader could not be reached.')) where id = p_id;
    return;
  end if;
  select string_agg(b ->> 'text', '') into v_text from jsonb_array_elements(coalesce(j -> 'content', '[]'::jsonb)) b where b ->> 'type' = 'text';
  begin q := substring(v_text from '\{.*\}')::jsonb; exception when others then q := null; end;
  if q is null or jsonb_typeof(q) <> 'object' then
    update public.po_tickets set read_at = now(), read = jsonb_build_object('error', 'The reader gave an answer that could not be used.') where id = p_id;
    return;
  end if;
  if t.po_id is null and jsonb_typeof(q -> 'po_numbers') = 'array' then
    v_po := public.po_ticket_find(array(select jsonb_array_elements_text(q -> 'po_numbers')));
  end if;
  update public.po_tickets set read_at = now(), read = q, po_id = coalesce(t.po_id, v_po),
         matched_by = case when t.po_id is null and v_po is not null then 'reader' else t.matched_by end where id = p_id;
end $$;
revoke all on function public.po_ticket_process(uuid) from public, anon, authenticated;

-- The office page calls this when it opens, to pick up any answers that have come in.
create or replace function public.po_tickets_sync() returns int
language plpgsql security definer set search_path = public as $$
declare r record; n int := 0;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  for r in select id from public.po_tickets where request_id is not null and read_at is null loop
    perform public.po_ticket_process(r.id); n := n + 1;
  end loop;
  return n;
end $$;
revoke all on function public.po_tickets_sync() from public, anon;
grant execute on function public.po_tickets_sync() to authenticated;

-- Field page sign-in: last 4 of SSN + PIN, foremen only. Returns the job list to pick from.
create or replace function public.web_ticket_open(p_emp_code text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record; e public.employees;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  select * into e from public.employees where id = c.emp;
  if not coalesce(e.foreman, false) then return jsonb_build_object('error', 'Delivery tickets are sent in by foremen. Call the office if you need to send one.'); end if;
  return jsonb_build_object('name', e.name, 'jobs', coalesce((select jsonb_agg(jsonb_build_object('id', j.id, 'code', j.code, 'name', j.name) order by j.code) from public.jobs j where j.active), '[]'::jsonb));
end $$;

-- A foreman sends a delivery ticket: one to four photos, the job, and whether everything arrived.
create or replace function public.web_add_ticket(p_emp_code text, p_pin text, p_job uuid, p_po text, p_note text, p_problem boolean, p_pages jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare c record; e public.employees; v_id uuid; v_po uuid; v_key text; v_model text; v_req bigint; v_content jsonb := '[]'::jsonb; v_n int; i int; v_page text;
        v_pfx constant text := 'data:image/jpeg;base64,'; v_out jsonb;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  select * into e from public.employees where id = c.emp;
  if not coalesce(e.foreman, false) then return jsonb_build_object('error', 'Delivery tickets are sent in by foremen. Call the office if you need to send one.'); end if;
  if p_job is null or not exists (select 1 from public.jobs where id = p_job and active) then return jsonb_build_object('error', 'Choose the job.'); end if;
  if jsonb_typeof(p_pages) is distinct from 'array' then return jsonb_build_object('error', 'Take a photo of the ticket.'); end if;
  v_n := jsonb_array_length(p_pages);
  if v_n < 1 then return jsonb_build_object('error', 'Take a photo of the ticket.'); end if;
  if v_n > 4 then return jsonb_build_object('error', 'Send up to 4 photos at a time.'); end if;
  if coalesce(p_problem, false) and coalesce(trim(p_note), '') = '' then return jsonb_build_object('error', 'Say what is missing or damaged.'); end if;
  if (select count(*) from public.po_tickets where employee_id = e.id and created_at > now() - interval '1 day') >= 40 then
    return jsonb_build_object('error', 'That is a lot of tickets for one day. Call the office.');
  end if;
  for i in 0 .. v_n - 1 loop
    v_page := p_pages ->> i;
    if v_page is null or left(v_page, length(v_pfx)) <> v_pfx or length(v_page) < 500 then return jsonb_build_object('error', 'One of the photos did not come through. Take it again.'); end if;
    if length(v_page) > 2000000 then return jsonb_build_object('error', 'One of the photos is too big. Take it again.'); end if;
  end loop;
  if coalesce(trim(p_po), '') <> '' then v_po := public.po_ticket_find(array[trim(p_po)]); end if;
  insert into public.po_tickets (employee_id, employee_name, job_id, po_hint, note, problem, po_id, matched_by)
    values (e.id, e.name, p_job, nullif(left(trim(coalesce(p_po, '')), 40), ''), nullif(left(trim(coalesce(p_note, '')), 500), ''), coalesce(p_problem, false), v_po, case when v_po is not null then 'foreman' end)
    returning id into v_id;
  for i in 0 .. v_n - 1 loop
    v_page := substr(p_pages ->> i, length(v_pfx) + 1);
    insert into public.po_ticket_pages (ticket_id, page_no, mime, data) values (v_id, i + 1, 'image/jpeg', v_page);
    v_content := v_content || jsonb_build_object('type', 'image', 'source', jsonb_build_object('type', 'base64', 'media_type', 'image/jpeg', 'data', v_page));
  end loop;
  -- If the foreman's PO number did not settle it, ask the reader to find the PO number on the ticket
  if v_po is null then
    select decrypted_secret into v_key from vault.decrypted_secrets where name = 'anthropic_api_key';
    if v_key like 'sk-ant-%' and exists (select 1 from pg_extension where extname = 'pg_net')
       and (select count(*) from public.po_reads where created_at > now() - interval '1 hour') < 60 then
      select coalesce(nullif(data ->> 'aiModel', ''), 'claude-sonnet-5-6') into v_model from public.po_settings where id = 1;
      if v_model is null or v_model !~ '^claude-[a-z0-9.-]{3,60}$' then v_model := 'claude-sonnet-5-6'; end if;
      v_content := v_content || jsonb_build_object('type', 'text', 'text', $p$These are photos of one delivery ticket, packing slip or bill of lading for material delivered to Waters Mechanical, Inc. (the customer).

Reply with ONE JSON object and nothing else (no code fences), in exactly this shape:
{"readable":true,"po_numbers":[],"vendor":null,"ticket_no":null,"date":null,"items":[{"description":"","qty":null}],"notes":null}

Rules:
- po_numbers: every value printed or handwritten as the CUSTOMER'S purchase order number (labels such as PO, P.O. No, Cust PO, Customer PO, Purchase Order, Your Order). Waters Mechanical PO numbers usually start with WM. Copy each one exactly as written. Do not include the vendor's own order, invoice, ticket, tracking or job numbers. Use an empty list if there is none or you are not sure.
- vendor: the company that sold or shipped the material. ticket_no: the vendor's ticket or packing slip number. date: YYYY-MM-DD.
- items: up to 30 lines of what was delivered, with the quantity as printed.
- notes: anything written about shortages, backorders or damage, otherwise null.
- If something is not on the ticket use null. Never guess. If you cannot read the photos, set readable to false.$p$);
      select net.http_post(
        url := 'https://api.anthropic.com/v1/messages',
        headers := jsonb_build_object('x-api-key', v_key, 'anthropic-version', '2023-06-01', 'content-type', 'application/json'),
        body := jsonb_build_object('model', v_model, 'max_tokens', 3000, 'messages', jsonb_build_array(jsonb_build_object('role', 'user', 'content', v_content))),
        timeout_milliseconds := 120000) into v_req;
      update public.po_tickets set request_id = v_req where id = v_id;
      insert into public.po_reads (request_id, file_name, model, created_by) values (v_req, 'Delivery ticket', v_model, e.name);
    end if;
  end if;
  v_out := jsonb_build_object('ok', true, 'id', v_id, 'reading', v_req is not null);
  if v_po is not null then
    v_out := v_out || (select jsonb_build_object('po', coalesce((select data ->> 'printPrefix' from public.po_settings where id = 1), 'WM') || p.po_no, 'vendor', v.name)
                       from public.pos p left join public.po_vendors v on v.id = p.vendor_id where p.id = v_po);
  end if;
  return v_out;
end $$;

-- The field page asks whether the ticket found its PO yet.
create or replace function public.web_ticket_status(p_emp_code text, p_pin text, p_id uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record; t public.po_tickets; v_out jsonb;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  if not exists (select 1 from public.po_tickets where id = p_id and employee_id = c.emp) then return jsonb_build_object('error', 'Ticket not found.'); end if;
  perform public.po_ticket_process(p_id);
  select * into t from public.po_tickets where id = p_id;
  v_out := jsonb_build_object('done', t.request_id is null or t.read_at is not null or t.po_id is not null);
  if t.po_id is not null then
    v_out := v_out || (select jsonb_build_object('po', coalesce((select data ->> 'printPrefix' from public.po_settings where id = 1), 'WM') || p.po_no, 'vendor', v.name)
                       from public.pos p left join public.po_vendors v on v.id = p.vendor_id where p.id = t.po_id);
  end if;
  return v_out;
end $$;
revoke all on function public.web_ticket_open(text, text) from public;
revoke all on function public.web_add_ticket(text, text, uuid, text, text, boolean, jsonb) from public;
revoke all on function public.web_ticket_status(text, text, uuid) from public;
grant execute on function public.web_ticket_open(text, text) to anon, authenticated;
grant execute on function public.web_add_ticket(text, text, uuid, text, text, boolean, jsonb) to anon, authenticated;
grant execute on function public.web_ticket_status(text, text, uuid) to anon, authenticated;

-- ===== Version 2.38: Verizon Connect truck check =====
-- Reads truck start and stop times from Verizon Connect (Reveal) so they can be compared with punches.
-- The Client ID and secret are kept in the Vault. Web requests use the http extension.
do $$ begin
  create extension if not exists http with schema extensions;
exception when others then raise notice 'The http extension could not be turned on here (%). Turn it on under Database > Extensions.', sqlerrm;
end $$;

alter table public.employees add column if not exists vz_vehicle text;   -- the truck's Vehicle Number in Verizon Connect

create table if not exists public.vz_vehicles (
  number      text primary key,
  name        text,
  reg         text,
  updated_at  timestamptz not null default now()
);
create table if not exists public.vz_days (
  vehicle     text not null,
  day         date not null,
  data        jsonb,
  fetched_at  timestamptz not null default now(),
  primary key (vehicle, day)
);
create table if not exists public.vz_token (
  id          int primary key default 1 check (id = 1),
  token       text,
  expires_at  timestamptz
);
alter table public.vz_vehicles enable row level security;
alter table public.vz_days enable row level security;
alter table public.vz_token enable row level security;
revoke all on public.vz_vehicles from anon, authenticated;
revoke all on public.vz_days from anon, authenticated;
revoke all on public.vz_token from anon, authenticated;   -- no policies: only the functions below use it
grant select on public.vz_vehicles to authenticated;
drop policy if exists fc_admin_read on public.vz_vehicles;
create policy fc_admin_read on public.vz_vehicles for select to authenticated using (public.fc_is_admin());

create or replace function public.vz_status() returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  return jsonb_build_object(
    'has_keys', (select count(*) from vault.decrypted_secrets where name in ('vz_client_id', 'vz_client_secret') and length(decrypted_secret) > 5) = 2,
    'http', exists (select 1 from pg_extension where extname = 'http'),
    'vehicles', (select count(*) from public.vz_vehicles),
    'synced', (select max(updated_at) from public.vz_vehicles));
end $$;

create or replace function public.vz_set_keys(p_id text, p_secret text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare v record;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  delete from public.vz_token where id = 1;   -- the database refuses a delete with no filter
  if coalesce(trim(p_id), '') = '' and coalesce(trim(p_secret), '') = '' then
    delete from vault.secrets where name in ('vz_client_id', 'vz_client_secret');
    return;
  end if;
  if length(coalesce(trim(p_id), '')) < 8 or length(coalesce(trim(p_secret), '')) < 8 or trim(p_id) ~ '\s' or trim(p_secret) ~ '\s' then
    raise exception 'Paste both the Client ID and the Client secret from Verizon Connect.';
  end if;
  for v in select * from (values ('vz_client_id', trim(p_id)), ('vz_client_secret', trim(p_secret))) as t(n, s) loop
    if exists (select 1 from vault.secrets where name = v.n) then
      perform vault.update_secret((select id from vault.secrets where name = v.n), v.s);
    else
      perform vault.create_secret(v.s, v.n, 'Verizon Connect truck check');
    end if;
  end loop;
end $$;

-- Gets a sign-in token from Verizon (good for about 20 minutes) and keeps it until it is about to run out.
create or replace function public.vz_token_get(p_fresh boolean default false) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare v_tok text; v_id text; v_secret text; v_status int; v_content text; j jsonb;
begin
  if not p_fresh then
    select token into v_tok from public.vz_token where id = 1 and expires_at > now() + interval '1 minute';
    if v_tok is not null then return v_tok; end if;
  end if;
  if not exists (select 1 from pg_extension where extname = 'http') then raise exception 'The http extension is turned off in Supabase. Turn it on under Database > Extensions, then try again.'; end if;
  select decrypted_secret into v_id from vault.decrypted_secrets where name = 'vz_client_id';
  select decrypted_secret into v_secret from vault.decrypted_secrets where name = 'vz_client_secret';
  if v_id is null or v_secret is null then raise exception 'Verizon Connect is not set up yet. Add the Client ID and secret in Settings.'; end if;
  perform extensions.http_set_curlopt('CURLOPT_TIMEOUT_MS', '6000');
  select status, content into v_status, v_content from extensions.http_post('https://login.us.vzconnect.com/oauth/token',
    'grant_type=client_credentials&client_id=' || extensions.urlencode(v_id) || '&client_secret=' || extensions.urlencode(v_secret)
      || '&audience=' || extensions.urlencode('https://api.us.vzconnect.com/integration'),
    'application/x-www-form-urlencoded');
  begin j := v_content::jsonb; exception when others then j := null; end;
  if v_status is distinct from 200 or j ->> 'access_token' is null then
    raise exception 'Verizon did not accept the Client ID and secret (%). Check them in Settings.', coalesce(j ->> 'error_description', j ->> 'error', 'status ' || coalesce(v_status::text, 'none'));
  end if;
  v_tok := j ->> 'access_token';
  insert into public.vz_token (id, token, expires_at) values (1, v_tok, now() + make_interval(secs => greatest(coalesce((j ->> 'expires_in')::int, 600), 120)))
    on conflict (id) do update set token = excluded.token, expires_at = excluded.expires_at;
  return v_tok;
end $$;
revoke all on function public.vz_token_get(boolean) from public, anon, authenticated;

-- One read-only request to the Verizon API. Tries once more with a new token if the old one was refused.
create or replace function public.vz_get(p_path text, out status int, out content text)
language plpgsql security definer set search_path = public, extensions as $$
declare v_tok text; i int;
begin
  for i in 1 .. 2 loop
    v_tok := public.vz_token_get(i = 2);
    perform extensions.http_set_curlopt('CURLOPT_TIMEOUT_MS', '6500');
    select h.status, h.content into status, content from extensions.http(('GET', 'https://api.us.vzconnect.com' || p_path,
      array[extensions.http_header('Authorization', 'Bearer ' || v_tok), extensions.http_header('Accept', 'application/json')], null, null)::extensions.http_request) h;
    exit when status is distinct from 401;
  end loop;
end $$;
revoke all on function public.vz_get(text) from public, anon, authenticated;

-- Loads the list of trucks from Verizon so each employee can be matched to one.
create or replace function public.vz_sync_vehicles() returns int
language plpgsql security definer set search_path = public, extensions as $$
declare r record; j jsonb; n int;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  select * into r from public.vz_get('/cmd/v1/vehicles');
  begin j := r.content::jsonb; exception when others then j := null; end;
  if r.status is distinct from 200 or jsonb_typeof(j) is distinct from 'array' then
    raise exception 'Verizon would not give the truck list (%).', case when r.status = 403 then 'this integration is not allowed to read vehicles' else 'status ' || coalesce(r.status::text, 'none') || ' ' || left(coalesce(r.content, ''), 160) end;
  end if;
  insert into public.vz_vehicles (number, name, reg, updated_at)
    select x ->> 'VehicleNumber', nullif(x ->> 'Name', ''), nullif(x ->> 'RegistrationNumber', ''), now() from jsonb_array_elements(j) x where coalesce(x ->> 'VehicleNumber', '') <> ''
    on conflict (number) do update set name = excluded.name, reg = excluded.reg, updated_at = excluded.updated_at;
  delete from public.vz_vehicles where updated_at < now() - interval '1 minute';
  select count(*) into n from public.vz_vehicles;
  return n;
end $$;

-- One truck's trips for one day. p_start is local midnight of that day. Past days are kept; today is read again after 10 minutes.
create or replace function public.vz_day(p_vehicle text, p_day date, p_start timestamptz, p_force boolean default false) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare c public.vz_days; r record; j jsonb;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if not exists (select 1 from public.vz_vehicles where number = p_vehicle) then raise exception 'That truck is not on the Verizon list. Load the trucks again in Settings.'; end if;
  if p_day is null or p_start is null or p_day > current_date + 1 or p_day < current_date - 365 then raise exception 'Pick a day in the last year.'; end if;
  select * into c from public.vz_days where vehicle = p_vehicle and day = p_day;
  if c.vehicle is not null and not coalesce(p_force, false) and (c.fetched_at > p_start + interval '30 hours' or c.fetched_at > now() - interval '10 minutes') then
    return jsonb_build_object('data', c.data, 'fetched_at', c.fetched_at);
  end if;
  select * into r from public.vz_get('/rad/v1/vehicles/' || extensions.urlencode(p_vehicle) || '/segments?startdateutc=' || to_char(p_start at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'));
  if r.status in (204, 404) or coalesce(trim(r.content), '') = '' then j := '[]'::jsonb;
  else
    begin j := r.content::jsonb; exception when others then j := null; end;
    if r.status is distinct from 200 or j is null then
      raise exception 'Verizon would not give that truck''s trips (%).', case when r.status = 403 then 'this integration is not allowed to read trips' when r.status = 429 then 'too many requests, wait a minute' else 'status ' || coalesce(r.status::text, 'none') || ' ' || left(coalesce(r.content, ''), 160) end;
    end if;
  end if;
  insert into public.vz_days (vehicle, day, data, fetched_at) values (p_vehicle, p_day, j, now())
    on conflict (vehicle, day) do update set data = excluded.data, fetched_at = excluded.fetched_at;
  delete from public.vz_days where day < current_date - 400;
  return jsonb_build_object('data', j, 'fetched_at', now());
end $$;

revoke all on function public.vz_status() from public, anon;
revoke all on function public.vz_set_keys(text, text) from public, anon;
revoke all on function public.vz_sync_vehicles() from public, anon;
revoke all on function public.vz_day(text, date, timestamptz, boolean) from public, anon;
grant execute on function public.vz_status() to authenticated;
grant execute on function public.vz_set_keys(text, text) to authenticated;
grant execute on function public.vz_sync_vehicles() to authenticated;
grant execute on function public.vz_day(text, date, timestamptz, boolean) to authenticated;

-- ===== Version 2.39: change orders issued to the general contractor =====
-- Numbered by job. Priced with line items, an optional markup on each line, then overhead on the subtotal.
create table if not exists public.gc_changes (
  id            uuid primary key default gen_random_uuid(),
  job_id        uuid not null references public.jobs(id) on delete restrict,
  co_no         int not null check (co_no > 0),
  title         text not null,
  status        text not null default 'estimate' check (status in ('estimate', 'pending', 'approved', 'rejected', 'void')),
  reason        text,
  co_date       date not null default current_date,
  due_date      date,
  gc_name       text,
  sent_to       text,
  gc_ref        text,                      -- the contractor's own number for it, once they give one
  description   text,
  note          text,
  sched_days    int,
  sched_notes   text,
  overhead_pct  numeric not null default 20,
  decided_on    date,                      -- when it was approved or rejected
  exported_at   timestamptz,
  exported_by   text,
  created_by    text,
  created_at    timestamptz not null default now(),
  updated_by    text,
  updated_at    timestamptz not null default now(),
  unique (job_id, co_no)
);
create table if not exists public.gc_change_lines (
  id          uuid primary key default gen_random_uuid(),
  change_id   uuid not null references public.gc_changes(id) on delete cascade,
  line_no     int not null,
  description text not null,
  qty         numeric not null default 1,
  um          text,
  unit_cost   numeric not null default 0,
  markup_pct  numeric not null default 0,
  hours       numeric,                     -- field labor hours on the line, if any
  cost_code   text,
  cost_class  text
);
create index if not exists gc_change_lines_change on public.gc_change_lines (change_id);
create table if not exists public.gc_change_files (
  id          uuid primary key default gen_random_uuid(),
  change_id   uuid not null references public.gc_changes(id) on delete cascade,
  name        text not null,
  path        text not null,
  size        bigint,
  mime        text,
  uploaded_by text,
  uploaded_at timestamptz not null default now()
);
create index if not exists gc_change_files_change on public.gc_change_files (change_id);
do $$ declare t text; begin
  foreach t in array array['gc_changes', 'gc_change_lines', 'gc_change_files'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('grant select, insert, update, delete on public.%I to authenticated', t);
    execute format('drop policy if exists fc_admin_all on public.%I', t);
    execute format('create policy fc_admin_all on public.%I for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin())', t);
  end loop;
end $$;
alter table public.gc_changes enable row level security;
alter table public.gc_change_lines enable row level security;
alter table public.gc_change_files enable row level security;

create or replace function public.gc_stamp() returns trigger language plpgsql as $$
declare who text := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text);
begin
  if tg_op = 'INSERT' then new.created_by := who; new.created_at := now();
  else new.created_by := old.created_by; new.created_at := old.created_at; new.job_id := old.job_id; new.co_no := old.co_no; end if;
  new.updated_by := who; new.updated_at := now();
  if new.exported_at is distinct from (case when tg_op = 'UPDATE' then old.exported_at end) then
    new.exported_by := case when new.exported_at is null then null else who end;
  end if;
  return new;
end $$;
drop trigger if exists gc_stamp on public.gc_changes;
create trigger gc_stamp before insert or update on public.gc_changes for each row execute function public.gc_stamp();
create or replace function public.gc_file_stamp() returns trigger language plpgsql as $$
begin new.uploaded_by := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text); new.uploaded_at := now(); return new; end $$;
drop trigger if exists gc_file_stamp on public.gc_change_files;
create trigger gc_file_stamp before insert on public.gc_change_files for each row execute function public.gc_file_stamp();

-- Makes a new change order with the next number for that job.
create or replace function public.gc_new(p_job uuid, p_title text) returns uuid
language plpgsql security definer set search_path = public as $$
declare v_id uuid; v_no int;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if not exists (select 1 from public.jobs where id = p_job) then raise exception 'Choose the job.'; end if;
  if coalesce(trim(p_title), '') = '' then raise exception 'Give the change order a title.'; end if;
  perform pg_advisory_xact_lock(hashtext('gc_new:' || p_job::text));
  select coalesce(max(co_no), 0) + 1 into v_no from public.gc_changes where job_id = p_job;
  insert into public.gc_changes (job_id, co_no, title) values (p_job, v_no, left(trim(p_title), 200)) returning id into v_id;
  return v_id;
end $$;

-- Replaces all the priced lines of one change order in a single step.
create or replace function public.gc_save_lines(p_change uuid, p_lines jsonb) returns int
language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if not exists (select 1 from public.gc_changes where id = p_change) then raise exception 'That change order was not found.'; end if;
  if exists (select 1 from public.gc_changes where id = p_change and exported_at is not null) then raise exception 'This change order has already been sent to Foundation, so its prices are locked.'; end if;
  delete from public.gc_change_lines where change_id = p_change;
  insert into public.gc_change_lines (change_id, line_no, description, qty, um, unit_cost, markup_pct, hours, cost_code, cost_class)
  select p_change, row_number() over (order by a.ord), left(trim(x.description), 500), coalesce(x.qty, 1), nullif(left(trim(x.um), 12), ''), round(coalesce(x.unit_cost, 0), 4),
         coalesce(x.markup_pct, 0), x.hours, nullif(left(trim(x.cost_code), 30), ''), nullif(left(trim(x.cost_class), 30), '')
  from jsonb_array_elements(coalesce(p_lines, '[]'::jsonb)) with ordinality as a(el, ord)
  cross join lateral jsonb_to_record(a.el) as x(description text, qty numeric, um text, unit_cost numeric, markup_pct numeric, hours numeric, cost_code text, cost_class text)
  where coalesce(trim(x.description), '') <> '';
  get diagnostics n = row_count;
  return n;
end $$;
revoke all on function public.gc_new(uuid, text) from public, anon;
revoke all on function public.gc_save_lines(uuid, jsonb) from public, anon;
grant execute on function public.gc_new(uuid, text) to authenticated;
grant execute on function public.gc_save_lines(uuid, jsonb) to authenticated;

-- Each job's contract date and contract end date, set on the time clock's Jobs list.
-- Change order requests print the contract end date in the equitable adjustment line.
alter table public.jobs add column if not exists contract_date date;
alter table public.jobs add column if not exists contract_end_date date;

-- Whether the equitable adjustment line prints on a change order request. New ones start with it on.
-- The first time this runs, ones already approved, rejected or void are set to off, so a reprint matches what was signed.
do $$ begin
  if not exists (select 1 from information_schema.columns where table_schema = 'public' and table_name = 'gc_changes' and column_name = 'eq_clause') then
    alter table public.gc_changes add column eq_clause boolean not null default true;
    update public.gc_changes set eq_clause = false where status in ('approved', 'rejected', 'void');
  end if;
end $$;

-- ---------- RFIs (requests for information sent to the GC) ----------
create table if not exists public.rfis (
  id            uuid primary key default gen_random_uuid(),
  job_id        uuid not null references public.jobs(id),
  rfi_no        int not null,
  title         text not null,
  status        text not null default 'draft' check (status in ('draft','submitted','in_review','answered','void')),
  priority      text,
  reason        text,
  rfi_date      date not null default current_date,
  due_date      date,
  sent_date     date,
  sent_from     text,
  gc_name       text,
  sent_to       text,
  cc            text,
  gc_ref        text,
  disciplines   text,
  ref_drawings  text,
  ref_specs     text,
  location      text,
  originated_by text,
  question      text,
  solution      text,
  cost_impact   text,
  sched_impact  text,
  answer        text,
  answered_by   text,
  answered_on   date,
  note          text,
  created_by    text,
  created_at    timestamptz not null default now(),
  updated_by    text,
  updated_at    timestamptz not null default now(),
  unique (job_id, rfi_no)
);
create table if not exists public.rfi_files (
  id          uuid primary key default gen_random_uuid(),
  rfi_id      uuid not null references public.rfis(id) on delete cascade,
  name        text not null,
  path        text not null,
  size        bigint,
  mime        text,
  uploaded_by text,
  uploaded_at timestamptz not null default now()
);
create index if not exists rfi_files_rfi on public.rfi_files (rfi_id);
do $$ declare t text; begin
  foreach t in array array['rfis', 'rfi_files'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('grant select, insert, update, delete on public.%I to authenticated', t);
    execute format('drop policy if exists fc_admin_all on public.%I', t);
    execute format('create policy fc_admin_all on public.%I for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin())', t);
  end loop;
end $$;
alter table public.rfis enable row level security;
alter table public.rfi_files enable row level security;

-- Who made and last changed an RFI. The job and the number cannot change once it exists.
create or replace function public.rfi_stamp() returns trigger language plpgsql as $$
declare who text := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text);
begin
  if tg_op = 'INSERT' then new.created_by := who; new.created_at := now();
  else new.created_by := old.created_by; new.created_at := old.created_at; new.job_id := old.job_id; new.rfi_no := old.rfi_no; end if;
  new.updated_by := who; new.updated_at := now();
  return new;
end $$;
drop trigger if exists rfi_stamp on public.rfis;
create trigger rfi_stamp before insert or update on public.rfis for each row execute function public.rfi_stamp();
create or replace function public.rfi_file_stamp() returns trigger language plpgsql as $$
begin new.uploaded_by := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text); new.uploaded_at := now(); return new; end $$;
drop trigger if exists rfi_file_stamp on public.rfi_files;
create trigger rfi_file_stamp before insert on public.rfi_files for each row execute function public.rfi_file_stamp();

-- Makes a new RFI with the next number for that job.
create or replace function public.rfi_new(p_job uuid, p_title text) returns uuid
language plpgsql security definer set search_path = public as $$
declare v_id uuid; v_no int;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if not exists (select 1 from public.jobs where id = p_job) then raise exception 'Choose the job.'; end if;
  if coalesce(trim(p_title), '') = '' then raise exception 'Give the RFI a title.'; end if;
  perform pg_advisory_xact_lock(hashtext('rfi_new:' || p_job::text));
  select coalesce(max(rfi_no), 0) + 1 into v_no from public.rfis where job_id = p_job;
  insert into public.rfis (job_id, rfi_no, title) values (p_job, v_no, left(trim(p_title), 200)) returning id into v_id;
  return v_id;
end $$;
revoke all on function public.rfi_new(uuid, text) from public, anon;
grant execute on function public.rfi_new(uuid, text) to authenticated;

-- Holiday and SMWDP (version 2.64) are kinds of time off the office adds (employees cannot ask for them themselves).
alter table public.leave_requests drop constraint if exists leave_requests_kind_check;
alter table public.leave_requests add constraint leave_requests_kind_check check (kind in ('sick','vacation','personal','other','holiday','smwdp'));

-- ===== Version 2.56: how fast each truck was driven =====
-- Verizon's GPS history gives a speed (km/h) with every GPS point. Only points of 88 km/h (55 mph) or more are kept, one row per truck per day.
create table if not exists public.vz_speed (
  vehicle    text not null,
  day        date not null,
  points     int not null default 0,       -- GPS points Verizon sent for the day
  has_speed  boolean not null default false, -- false when Verizon left the speed out
  fast       jsonb not null default '[]',
  fetched_at timestamptz not null default now(),
  primary key (vehicle, day)
);
alter table public.vz_speed enable row level security;
revoke all on public.vz_speed from anon, authenticated;

create or replace function public.vz_speed_day(p_vehicle text, p_day date, p_start timestamptz, p_end timestamptz, p_force boolean default false) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare c public.vz_speed; r record; j jsonb; v_end timestamptz := least(p_end, now() - interval '1 minute'); v_n int; v_has boolean; v_fast jsonb;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if not exists (select 1 from public.vz_vehicles where number = p_vehicle) then raise exception 'That truck is not on the Verizon list. Load the trucks again in Settings.'; end if;
  if p_day is null or p_start is null or p_end is null or p_end <= p_start or p_end > p_start + interval '26 hours' or p_day > current_date + 1 or p_day < current_date - 365 then raise exception 'Pick a day in the last year.'; end if;
  select * into c from public.vz_speed where vehicle = p_vehicle and day = p_day;
  if c.vehicle is null or coalesce(p_force, false) or not (c.fetched_at > p_start + interval '30 hours' or c.fetched_at > now() - interval '10 minutes') then
    if v_end <= p_start then return jsonb_build_object('points', 0, 'has_speed', false, 'fast', '[]'::jsonb); end if;
    select * into r from public.vz_get('/rad/v1/vehicles/' || extensions.urlencode(p_vehicle) || '/status/history?startdatetimeutc=' || to_char(p_start at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
      || '&enddatetimeutc=' || to_char(v_end at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'));
    if r.status in (204, 404) or (r.status = 200 and coalesce(trim(r.content), '') = '') then j := '[]'::jsonb;
    else
      begin j := r.content::jsonb; exception when others then j := null; end;
      if r.status is distinct from 200 or jsonb_typeof(j) is distinct from 'array' then
        raise exception 'Verizon would not give that truck''s speeds (%).', case when r.status = 403 then 'this integration is not allowed to read GPS history' when r.status = 429 then 'too many requests, wait a minute' else 'status ' || coalesce(r.status::text, 'none') end;
      end if;
    end if;
    select count(*), coalesce(bool_or(jsonb_typeof(x -> 'Speed') = 'number'), false),
      coalesce(jsonb_agg(jsonb_build_object('t', x ->> 'UpdateUtc', 's', x -> 'Speed', 'lat', x -> 'Latitude', 'lng', x -> 'Longitude',
        'a', nullif(concat_ws(', ', nullif(x #>> '{Address,AddressLine1}', ''), nullif(x #>> '{Address,Locality}', '')), '')) order by x ->> 'UpdateUtc')
        filter (where jsonb_typeof(x -> 'Speed') = 'number' and (x ->> 'Speed')::numeric >= 88), '[]'::jsonb)
      into v_n, v_has, v_fast from jsonb_array_elements(j) x;
    insert into public.vz_speed (vehicle, day, points, has_speed, fast, fetched_at) values (p_vehicle, p_day, v_n, v_has, v_fast, now())
      on conflict (vehicle, day) do update set points = excluded.points, has_speed = excluded.has_speed, fast = excluded.fast, fetched_at = excluded.fetched_at
      returning * into c;
    delete from public.vz_speed where day < current_date - 400;
  end if;
  return jsonb_build_object('points', c.points, 'has_speed', c.has_speed, 'fast', c.fast);
end $$;
revoke all on function public.vz_speed_day(text, date, timestamptz, timestamptz, boolean) from public, anon;
grant execute on function public.vz_speed_day(text, date, timestamptz, timestamptz, boolean) to authenticated;

-- New hires can sign the face consent and scan their face on their own phone when they sign up online (added in version 2.59).
-- Only while they are waiting for approval. The time clock does not use the face until the office approves them.
alter table public.employee_consents drop constraint if exists employee_consents_method_check;
alter table public.employee_consents add constraint employee_consents_method_check check (method in ('manager','kiosk','online'));

create or replace function public.web_face_notice() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('company', nullif(trim(data->>'company'), ''), 'consent', nullif(trim(data->>'consentText'), '')) from public.settings where id = 1
$$;
revoke all on function public.web_face_notice() from public;
grant execute on function public.web_face_notice() to anon, authenticated;

create or replace function public.web_save_face(p_emp_code text, p_pin text, p_descriptors jsonb, p_signed_name text, p_signature text, p_consent_text text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare c record; e record; d jsonb;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  select name, pending, face_descriptors into e from public.employees where id = c.emp for update;
  if not e.pending then return jsonb_build_object('error', 'Your setup is already finished. Set up your face at the job site iPad with your PIN.'); end if;
  if jsonb_array_length(coalesce(e.face_descriptors, '[]'::jsonb)) > 0 then return jsonb_build_object('error', 'Your face is already saved. Ask the office if it needs to be redone.'); end if;
  if coalesce(length(trim(p_signed_name)), 0) not between 2 and 80 then return jsonb_build_object('error', 'Type your full name.'); end if;
  if p_signature is null or p_signature not like 'data:image/png;base64,%' or length(p_signature) > 300000 then return jsonb_build_object('error', 'Please sign with your finger.'); end if;
  if coalesce(length(p_consent_text), 0) not between 200 and 20000 then return jsonb_build_object('error', 'The consent notice did not load. Refresh the page and try again.'); end if;
  if p_descriptors is null or jsonb_typeof(p_descriptors) <> 'array' or jsonb_array_length(p_descriptors) not between 3 and 10 then
    return jsonb_build_object('error', 'Face scan incomplete. Try again.');
  end if;
  for d in select * from jsonb_array_elements(p_descriptors) loop
    if jsonb_typeof(d) <> 'array' or jsonb_array_length(d) <> 128 or exists (select 1 from jsonb_array_elements(d) x where jsonb_typeof(x) <> 'number') then
      return jsonb_build_object('error', 'Face scan incomplete. Try again.');
    end if;
  end loop;
  insert into public.employee_consents (employee_id, signed_name, signature, consent_text, method)
  values (c.emp, trim(p_signed_name), p_signature, p_consent_text, 'online');
  update public.employees set face_descriptors = p_descriptors, face_consent_at = now() where id = c.emp;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.web_save_face(text, text, jsonb, text, text, text) from public;
grant execute on function public.web_save_face(text, text, jsonb, text, text, text) to anon, authenticated;

-- The job that sick time, vacation and other time off is charged to (added in version 2.63). Empty = the job the person has been clocking in at.
alter table public.leave_requests add column if not exists job_id uuid references public.jobs(id) on delete set null;

-- ===== Version 2.65: problems on the employee web pages =====
-- Sick leave, delivery tickets, hours approval, new hire sign-up and employee forms write a line in the same problem log.
-- Anyone can reach those pages, so this only takes known pages and problem types, trims the text, and stops at a limit.
alter table public.clock_issues drop constraint if exists clock_issues_device_check;
alter table public.clock_issues add constraint clock_issues_device_check check (device in ('ipad', 'phone', 'web'));
create or replace function public.web_log_issue(p_page text, p_code text, p_message text, p_name text, p_detail jsonb, p_at timestamptz) returns void
language plpgsql security definer set search_path = public as $$
declare v_msg text := left(trim(regexp_replace(coalesce(p_message, ''), '[[:space:][:cntrl:]]+', ' ', 'g')), 300);
        v_name text := nullif(left(trim(regexp_replace(coalesce(p_name, ''), '[[:space:][:cntrl:]]+', ' ', 'g')), 80), '');
        v_emp uuid; v_try uuid; v_full text; n int; d jsonb;
begin
  if p_page is null or p_page not in ('timeoff', 'ticket', 'mytime', 'newhire', 'forms', 'writeup', 'sign', 'submittals', 'paystubs') then return; end if;
  if p_code is null or p_code not in ('web_refused', 'web_server', 'web_offline', 'web_left', 'web_crash', 'web_form', 'web_pin') then return; end if;
  if v_msg = '' then return; end if;
  if (select count(*) from public.clock_issues where device = 'web' and at > now() - interval '1 minute') >= 40
     or (select count(*) from public.clock_issues where device = 'web' and at > now() - interval '1 day') >= 600 then return; end if;
  -- a wrong sign-in is already logged by the database itself, with who it probably was
  if p_code = 'web_pin' and exists (select 1 from public.clock_issues where device = 'web' and code = 'web_pin' and detail ? 'signin' and coalesce(detail ->> 'page', p_page) = p_page and at > now() - interval '20 seconds') then return; end if;
  if v_name is not null then
    select count(*), (array_agg(id))[1], min(name) into n, v_emp, v_full from public.employees where active and lower(trim(name)) = lower(v_name);
    if n <> 1 then v_emp := null; end if;
  end if;
  if p_code = 'web_refused' and (v_emp is null or p_detail ->> 'guess' = 'true') then   -- their sign-in was right, but the page wasn't told the name
    select count(distinct emp_id), (array_agg(emp_id))[1] into n, v_try from public.web_attempts where ok and emp_id is not null and fn = p_detail ->> 'fn' and at > now() - interval '15 seconds';
    if n = 1 then select id, name into v_emp, v_full from public.employees where id = v_try; end if;
  end if;
  d := jsonb_strip_nulls(jsonb_build_object('page', p_page,
    'closest', case when v_emp is not null then v_full end, 'closest_id', v_emp, 'typed', case when v_emp is null then v_name end, 'guess', case when v_emp is not null and p_detail ->> 'guess' = 'true' then true end,
    'form', case when p_detail ->> 'form' in ('w4', 'g4', 'i9', 'documents', 'direct_deposit', 'info_change', 'handbook') then p_detail ->> 'form' end,
    'fn', left(p_detail ->> 'fn', 40), 'status', left(p_detail ->> 'status', 5), 'server', left(p_detail ->> 'server', 160), 'secs', left(p_detail ->> 'secs', 6), 'line', left(p_detail ->> 'line', 6)));
  insert into public.clock_issues (at, device, code, message, detail) values (coalesce(p_at, now()), 'web', p_code, v_msg, d);
end $$;
revoke all on function public.web_log_issue(text, text, text, text, jsonb, timestamptz) from public;
grant execute on function public.web_log_issue(text, text, text, text, jsonb, timestamptz) to anon, authenticated;

-- ===== Version 2.66: who a wrong sign-in probably was =====
-- When the last 4 or the PIN is wrong, the office log says whose PIN or whose last 4 it was. The person signing in only ever
-- sees "wrong", and the digits themselves are never written down.
alter table public.web_attempts add column if not exists emp_id uuid;
alter table public.web_attempts add column if not exists fn text;
create or replace function public.fc_web_fn() returns text language sql stable set search_path = public as $$
  select left(nullif(regexp_replace(coalesce(current_setting('request.path', true), ''), '^.*/', ''), ''), 40)
$$;
revoke all on function public.fc_web_fn() from public, anon, authenticated;

create or replace function public.fc_log_wrong_pin(p_code text, p_pin text, p_pin_emp uuid, p_locked boolean) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare v_cut boolean := false; v_fn text := public.fc_web_fn(); v_page text; v_msg text; v_who text; v_ids uuid[] := '{}'; r record; v_ssn boolean;
begin
  if (select count(*) from public.clock_issues where device = 'web' and at > now() - interval '1 minute') >= 40
     or (select count(*) from public.clock_issues where device = 'web' and at > now() - interval '1 day') >= 600 then return; end if;
  v_page := case when v_fn in ('web_request_leave', 'web_my_requests', 'web_add_doc') then 'timeoff' when v_fn in ('web_ticket_open', 'web_add_ticket') then 'ticket' when v_fn in ('web_writeup_open', 'web_add_writeup') then 'writeup' when v_fn in ('web_writeup_mine', 'web_writeup_sign', 'web_writeup_refuse') then 'sign'
                 when v_fn in ('web_subs_open', 'web_subs_job', 'web_subs_para', 'web_subs_file') then 'submittals' when v_fn in ('web_stubs_open', 'web_stubs_file') then 'paystubs' when v_fn in ('web_my_week', 'web_approve_week') then 'mytime' when v_fn = 'web_save_face' then 'newhire'
                 when v_fn in ('web_forms_login', 'web_submit_form') then 'forms' end;
  if p_locked then
    v_msg := 'Too many wrong tries. They have to wait an hour.';
    select array_agg(distinct emp_id) into v_ids from public.web_attempts where emp_code = p_code and not ok and emp_id is not null and at > now() - interval '1 hour';
  elsif p_pin_emp is not null then
    v_ids := array[p_pin_emp];
    select exists (select 1 from public.employee_ssn4 where employee_id = p_pin_emp) into v_ssn;
    v_msg := case when v_ssn then 'The PIN is theirs, but the last 4 of the SSN did not match.' else 'The PIN is theirs, but no last 4 of their SSN is on file.' end;
  else
    if p_code ~ '^[0-9]{4}$' then
      for r in select x.employee_id, x.ssn4_hash from public.employee_ssn4 x join public.employees e on e.id = x.employee_id where e.active order by random() loop
        if clock_timestamp() - statement_timestamp() > interval '2 seconds' then v_cut := true; exit; end if;   -- never hold up the sign-in page
        if r.ssn4_hash = crypt(p_code, r.ssn4_hash) then v_ids := v_ids || r.employee_id; end if;
      end loop;
    end if;
    v_msg := case when cardinality(v_ids) > 0 then 'The last 4 of the SSN is theirs, but the PIN was wrong.' when v_cut then 'The PIN was wrong. There was not time to look up the last 4 of the SSN.' else 'The PIN and the last 4 of the SSN did not match anyone.' end;
  end if;
  select string_agg(name, ' or ' order by name) into v_who from (select name from public.employees where id = any(v_ids) order by name limit 4) q;
  insert into public.clock_issues (device, code, message, detail) values ('web', 'web_pin', v_msg, jsonb_strip_nulls(jsonb_build_object('page', v_page, 'fn', v_fn, 'closest', left(v_who, 200),
    'closest_id', case when cardinality(v_ids) = 1 then v_ids[1] end, 'ids', case when cardinality(v_ids) > 1 then to_jsonb(v_ids[1:4]) end, 'maybe', case when v_who is not null then true end, 'signin', true)));
exception when others then null;   -- the log must never stop someone from signing in
end $$;
revoke all on function public.fc_log_wrong_pin(text, text, uuid, boolean) from public, anon, authenticated;

create or replace function public.web_check_employee(p_emp_code text, p_pin text, out emp uuid, out err text)
language plpgsql security definer set search_path = public, extensions as $$
declare v_code text := regexp_replace(coalesce(p_emp_code, ''), '[^0-9]', '', 'g'); v_pin_emp uuid; v_maybe uuid;
begin
  delete from public.web_attempts where at < now() - interval '1 day';
  if (select count(*) from public.web_attempts where not ok and at > now() - interval '1 minute') > 30 then
    err := 'The system is busy. Try again in a minute.'; return;
  end if;
  if (select count(*) from public.web_attempts where emp_code = v_code and not ok and at > now() - interval '1 hour') >= 5 then
    err := 'Too many wrong tries. Wait an hour, or ask the office.';
    perform public.fc_log_wrong_pin(v_code, p_pin, null, true); return;
  end if;
  if p_pin ~ '^[0-9]{4,6}$' then
    select e.id into v_pin_emp from public.employees e join public.employee_pins p on p.employee_id = e.id
     where e.active and p.pin_hash = crypt(p_pin, p.pin_hash) limit 1;   -- PINs are unique
    if v_pin_emp is not null and v_code ~ '^[0-9]{4}$' then
      select s.employee_id into emp from public.employee_ssn4 s where s.employee_id = v_pin_emp and s.ssn4_hash = crypt(v_code, s.ssn4_hash);
    end if;
  end if;
  if emp is null then
    err := 'Last 4 of SSN or PIN is wrong.';
    perform public.fc_log_wrong_pin(v_code, p_pin, v_pin_emp, false);
    v_maybe := v_pin_emp;
    if v_maybe is null then select (detail ->> 'closest_id')::uuid into v_maybe from public.clock_issues where device = 'web' and code = 'web_pin' and at = now() and detail ? 'signin' limit 1; end if;
  end if;
  insert into public.web_attempts (emp_code, ok, emp_id, fn) values (v_code, emp is not null, coalesce(emp, v_maybe), public.fc_web_fn());
  if emp is not null then
    begin
      insert into public.web_seen (employee_id, ip) select emp, k from (select public.fc_ip_key(public.fc_req_ip()) k) q where k is not null on conflict (employee_id, ip) do update set last_at = now();
      delete from public.web_seen where last_at < now() - interval '45 days';
    exception when others then null; end;   -- never stops anyone from signing in
  end if;
end $$;
revoke all on function public.web_check_employee(text, text) from public, anon, authenticated;

-- ===== Version 2.67: email when someone asks for time off =====
alter table public.leave_requests add column if not exists emailed_at timestamptz;
create or replace function public.fc_leave_alert(p_force boolean default false) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare v_on boolean; v_list text := ''; n int := 0; v_ids uuid[] := '{}'; r record;
begin
  select leave_mail into v_on from public.fc_alerts where id = 1;
  if not coalesce(v_on, false) and not p_force then return 'off'; end if;
  for r in
    select l.id, l.kind, l.start_date, l.end_date, l.hours_per_day, l.note, e.name, exists (select 1 from public.leave_docs d where d.request_id = l.id) as doc
    from public.leave_requests l join public.employees e on e.id = l.employee_id
    where l.status = 'pending' and (p_force or (l.emailed_at is null and l.created_at > now() - interval '24 hours'))
    order by l.created_at limit 40
  loop
    n := n + 1; v_ids := v_ids || r.id;
    v_list := v_list || '<li><b>' || fc_html(r.name) || '</b>: ' || fc_html(r.kind) || ', ' || to_char(r.start_date, 'Dy Mon FMDD') ||
      case when r.end_date <> r.start_date then ' to ' || to_char(r.end_date, 'Dy Mon FMDD') else '' end || ', ' || trim(to_char(r.hours_per_day, 'FM90.##'), '.') || ' hours a day' ||
      case when coalesce(r.note, '') <> '' then '<br>' || fc_html(r.note) else '' end || case when r.doc then '<br>Doctor''s note attached to the request' else '' end || '</li>';
  end loop;
  if n = 0 and not p_force then return 'nothing new'; end if;
  if not public.fc_send('Time clock: ' || case when n = 0 then 'no sick time requests waiting' when n = 1 then 'a sick time request is waiting' else n || ' sick time requests are waiting' end,
      '<div style="font-family:Arial,sans-serif;font-size:14px"><h3 style="margin:0 0 6px">Waiting for you to approve</h3>' || case when n > 0 then '<ul>' || v_list || '</ul>' else '<p>Nothing is waiting.</p>' end ||
      '<p>Approve or deny it under <b>Employees</b>, then <b>Time off</b>.</p><p><a href="https://clock.watersmechanical.net/">Open the time clock</a></p></div>') then return 'email not set up'; end if;
  if not p_force then update public.leave_requests set emailed_at = now() where id = any(v_ids); end if;
  return 'sent';
end $$;
revoke all on function public.fc_leave_alert(boolean) from public, anon, authenticated;
do $$ begin
  perform cron.schedule('fc-leave-alert', '*/5 * * * *', 'select public.fc_leave_alert(false)');
exception when others then raise notice 'Could not schedule the time off email: %', sqlerrm;
end $$;

-- ===== Version 2.68: employee write-ups (the Employee Warning Notice) =====
-- Written by the office, or by a foreman on his phone. Only office logins can read them. Once anyone has signed, the words can't be
-- changed: a mistake is voided with a reason and written again.
create table if not exists public.writeups (
  id            uuid primary key default gen_random_uuid(),
  client_id     uuid unique,
  employee_id   uuid references public.employees(id) on delete set null,
  employee_name text not null,
  emp_code      text,
  wdate         date not null,
  job_title     text check (char_length(job_title) <= 80),
  department    text check (char_length(department) <= 120),
  manager       text not null check (char_length(manager) between 2 and 80),
  level         text not null check (level in ('verbal', 'written', 'final')),
  offenses      text[] not null default '{}' check (offenses <@ array['tardy', 'absent', 'policy', 'work', 'safety', 'rude', 'other']),
  other         text check (char_length(other) <= 120),
  description   text not null check (char_length(description) between 3 and 2000),
  plan          text check (char_length(plan) <= 2000),
  consequences  text check (char_length(consequences) <= 1000),
  ack_text      text,
  emp_sig       text check (emp_sig is null or (emp_sig like 'data:image/png;base64,%' and length(emp_sig) <= 300000)),
  emp_signed_at timestamptz,
  refused       boolean not null default false,
  mgr_sig       text check (mgr_sig is null or (mgr_sig like 'data:image/png;base64,%' and length(mgr_sig) <= 300000)),
  mgr_signed_at timestamptz,
  wit_name      text check (char_length(wit_name) <= 80),
  wit_sig       text check (wit_sig is null or (wit_sig like 'data:image/png;base64,%' and length(wit_sig) <= 300000)),
  wit_signed_at timestamptz,
  source        text not null default 'office' check (source in ('office', 'foreman')),
  status        text not null default 'draft' check (status in ('draft', 'review', 'filed', 'void')),
  void_reason   text,
  created_by    text,
  created_at    timestamptz not null default now(),
  updated_by    text,
  updated_at    timestamptz not null default now(),
  emailed_at    timestamptz
);
create index if not exists writeups_emp on public.writeups (employee_id, wdate desc);
alter table public.writeups add column if not exists sign_request_at timestamptz;   -- asked to sign on their own phone (version 2.69)
alter table public.writeups add column if not exists emp_viewed_at   timestamptz;
alter table public.writeups add column if not exists emp_signed_how  text;
alter table public.writeups add column if not exists sign_emailed_at timestamptz;
alter table public.writeups add column if not exists refused_at      timestamptz;   -- they refused on their own phone
alter table public.writeups enable row level security;
revoke all on public.writeups from anon, authenticated;
grant select, insert, update, delete on public.writeups to authenticated;
drop policy if exists fc_admin_all on public.writeups;
create policy fc_admin_all on public.writeups for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());

create or replace function public.fc_writeup_guard() returns trigger language plpgsql set search_path = public as $$
declare who text := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text); signed boolean;
begin
  if tg_op = 'DELETE' then
    if old.emp_sig is not null or old.mgr_sig is not null or old.wit_sig is not null or old.status in ('filed', 'void') then raise exception 'This write-up is signed or filed, so it can''t be deleted. Void it instead.'; end if;
    return old;
  end if;
  if tg_op = 'INSERT' then
    if new.source = 'office' then new.created_by := who; end if;
    new.created_at := now(); new.updated_at := now(); new.updated_by := null; new.emailed_at := null; return new;
  end if;
  -- deleting an employee only clears the link; the write-up stays
  if new.employee_id is null and old.employee_id is not null and to_jsonb(new) - 'employee_id' = to_jsonb(old) - 'employee_id' then return new; end if;
  if to_jsonb(new) - 'emailed_at' - 'sign_emailed_at' = to_jsonb(old) - 'emailed_at' - 'sign_emailed_at' then return new; end if;
  if old.status = 'void' then raise exception 'This write-up was voided and can''t be changed.'; end if;
  signed := old.emp_sig is not null or old.mgr_sig is not null or old.wit_sig is not null or old.status = 'filed';
  if signed and row(new.employee_id, new.employee_name, new.emp_code, new.wdate, new.job_title, new.department, new.manager, new.level, new.offenses, new.other, new.description, new.plan, new.consequences, new.ack_text)
     is distinct from row(old.employee_id, old.employee_name, old.emp_code, old.wdate, old.job_title, old.department, old.manager, old.level, old.offenses, old.other, old.description, old.plan, old.consequences, old.ack_text) then
    raise exception 'This write-up is already signed, so its words can''t be changed. Void it and write a new one.';
  end if;
  if (old.emp_sig is not null and new.emp_sig is distinct from old.emp_sig) or (old.mgr_sig is not null and new.mgr_sig is distinct from old.mgr_sig) or (old.wit_sig is not null and new.wit_sig is distinct from old.wit_sig) then
    raise exception 'A signature can''t be changed.';
  end if;
  if old.status = 'filed' and new.status not in ('filed', 'void') then raise exception 'A filed write-up can only be voided.'; end if;
  if new.status = 'void' and coalesce(trim(new.void_reason), '') = '' then raise exception 'Say why it is being voided.'; end if;
  new.source := old.source; new.created_by := old.created_by; new.created_at := old.created_at; new.client_id := old.client_id;
  if new.emp_sig is not null and old.emp_sig is null then new.emp_signed_at := now(); else new.emp_signed_at := old.emp_signed_at; end if;
  if new.mgr_sig is not null and old.mgr_sig is null then new.mgr_signed_at := now(); else new.mgr_signed_at := old.mgr_signed_at; end if;
  if new.wit_sig is not null and old.wit_sig is null then new.wit_signed_at := now(); else new.wit_signed_at := old.wit_signed_at; end if;
  new.updated_by := who; new.updated_at := now();
  return new;
end $$;
drop trigger if exists fc_writeup_guard on public.writeups;
create trigger fc_writeup_guard before insert or update or delete on public.writeups for each row execute function public.fc_writeup_guard();

-- Foreman's phone: sign in and get the crew list (names only, never anyone's past write-ups).
create or replace function public.web_writeup_open(p_emp_code text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record; e public.employees;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  select * into e from public.employees where id = c.emp;
  if not coalesce(e.foreman, false) then return jsonb_build_object('error', 'Only foremen can write someone up here. Call the office.'); end if;
  return jsonb_build_object('name', e.name,
    'crew', coalesce((select jsonb_agg(jsonb_build_object('id', x.id, 'name', x.name, 'trade', x.trade) order by x.name) from public.employees x where x.active and not coalesce(x.pending, false) and x.id <> e.id), '[]'::jsonb),
    'jobs', coalesce((select jsonb_agg(jsonb_build_object('code', j.code, 'name', j.name) order by j.code) from public.jobs j where j.active), '[]'::jsonb));
end $$;

create or replace function public.web_add_writeup(p_emp_code text, p_pin text, p_data jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record; e public.employees; x public.employees; v_level text := p_data ->> 'level'; v_off text[]; v_cid uuid; v_date date; v_ref boolean := coalesce((p_data ->> 'refused')::boolean, false); v_later boolean := coalesce((p_data ->> 'later')::boolean, false);
        v_esig text := nullif(p_data ->> 'emp_sig', ''); v_msig text := nullif(p_data ->> 'mgr_sig', ''); v_wsig text := nullif(p_data ->> 'wit_sig', ''); v_sig text;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  select * into e from public.employees where id = c.emp;
  if not coalesce(e.foreman, false) then return jsonb_build_object('error', 'Only foremen can write someone up here. Call the office.'); end if;
  begin v_cid := (p_data ->> 'client_id')::uuid; v_date := (p_data ->> 'wdate')::date; select * into x from public.employees where id = (p_data ->> 'employee_id')::uuid and active;
  exception when others then return jsonb_build_object('error', 'Check the date and the employee.'); end;
  if v_cid is not null and exists (select 1 from public.writeups where client_id = v_cid) then return jsonb_build_object('ok', true, 'name', e.name); end if;   -- the same one sent twice
  if x.id is null then return jsonb_build_object('error', 'Choose the employee.'); end if;
  if x.id = e.id then return jsonb_build_object('error', 'You can''t write yourself up.'); end if;
  if v_date is null or v_date > current_date + 1 or v_date < current_date - 60 then return jsonb_build_object('error', 'Check the date.'); end if;
  if v_level = 'final' then return jsonb_build_object('error', 'A final warning or termination has to come from the office. Call them.'); end if;
  if v_level is null or v_level not in ('verbal', 'written') then return jsonb_build_object('error', 'Choose the type of warning.'); end if;
  select coalesce(array_agg(distinct o), '{}') into v_off from jsonb_array_elements_text(case when jsonb_typeof(p_data -> 'offenses') = 'array' then p_data -> 'offenses' else '[]'::jsonb end) o where o in ('tardy', 'absent', 'policy', 'work', 'safety', 'rude', 'other');
  if cardinality(v_off) = 0 then return jsonb_build_object('error', 'Choose the type of offense.'); end if;
  if 'other' = any(v_off) and coalesce(trim(p_data ->> 'other'), '') = '' then return jsonb_build_object('error', 'Say what the other offense was.'); end if;
  if char_length(trim(coalesce(p_data ->> 'description', ''))) < 3 then return jsonb_build_object('error', 'Describe what happened.'); end if;
  foreach v_sig in array array[v_esig, v_msig, v_wsig] loop
    if v_sig is not null and (v_sig not like 'data:image/png;base64,%' or length(v_sig) > 300000) then return jsonb_build_object('error', 'A signature did not come through. Sign again.'); end if;
  end loop;
  if v_msig is null then return jsonb_build_object('error', 'Sign as the manager.'); end if;
  if v_ref then v_esig := null; v_later := false; else v_wsig := null; end if;
  if v_later then v_esig := null; end if;
  if v_ref and (v_wsig is null or coalesce(trim(p_data ->> 'wit_name'), '') = '') then return jsonb_build_object('error', 'If they won''t sign, a witness has to put their name and sign.'); end if;
  if v_level = 'written' and v_esig is null and not v_ref and not v_later then return jsonb_build_object('error', 'The employee has to sign a written warning. If they refuse, check that box and have a witness sign.'); end if;
  if (select count(*) from public.writeups where source = 'foreman' and created_by = e.name and created_at > now() - interval '1 day') >= 15 then return jsonb_build_object('error', 'That is a lot of write-ups for one day. Call the office.'); end if;
  insert into public.writeups (client_id, employee_id, employee_name, emp_code, wdate, job_title, department, manager, level, offenses, other, description, plan, consequences, ack_text,
      emp_sig, emp_signed_at, refused, mgr_sig, mgr_signed_at, wit_name, wit_sig, wit_signed_at, source, status, created_by, sign_request_at)
    values (v_cid, x.id, x.name, x.emp_code, v_date, nullif(left(trim(coalesce(p_data ->> 'job_title', '')), 80), ''), nullif(left(trim(coalesce(p_data ->> 'department', '')), 120), ''), e.name, v_level, v_off,
      case when 'other' = any(v_off) then left(trim(p_data ->> 'other'), 120) end, left(trim(p_data ->> 'description'), 2000), nullif(left(trim(coalesce(p_data ->> 'plan', '')), 2000), ''), nullif(left(trim(coalesce(p_data ->> 'consequences', '')), 1000), ''),
      left(p_data ->> 'ack_text', 1000), v_esig, case when v_esig is not null then now() end, v_ref, v_msig, now(), case when v_ref then left(trim(p_data ->> 'wit_name'), 80) end, v_wsig, case when v_wsig is not null then now() end, 'foreman', 'review', e.name, case when v_later then now() end);
  return jsonb_build_object('ok', true, 'name', e.name);
end $$;
revoke all on function public.web_writeup_open(text, text) from public;
revoke all on function public.web_add_writeup(text, text, jsonb) from public;
grant execute on function public.web_writeup_open(text, text) to anon, authenticated;
grant execute on function public.web_add_writeup(text, text, jsonb) to anon, authenticated;

-- Email when a foreman sends one in. It says who and what kind only; the details stay in the time clock.
create or replace function public.fc_writeup_alert(p_force boolean default false) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare v_on boolean; v_list text := ''; n int := 0; v_ids uuid[] := '{}'; v_signed text := ''; v_sids uuid[] := '{}'; r record;
begin
  select writeup_mail into v_on from public.fc_alerts where id = 1;
  if not coalesce(v_on, false) and not p_force then return 'off'; end if;
  for r in select id, employee_name, created_by, level from public.writeups where status = 'review' and (p_force or emailed_at is null) order by created_at limit 40 loop
    n := n + 1; v_ids := v_ids || r.id;
    v_list := v_list || '<li><b>' || fc_html(r.employee_name) || '</b>: ' || r.level || ' warning from ' || fc_html(r.created_by) || '</li>';
  end loop;
  for r in select id, employee_name, emp_signed_how from public.writeups where emp_signed_how in ('phone', 'refused') and status <> 'void' and sign_emailed_at is null order by coalesce(emp_signed_at, refused_at) limit 40 loop
    v_sids := v_sids || r.id; v_signed := v_signed || '<li><b>' || fc_html(r.employee_name) || '</b> ' || case when r.emp_signed_how = 'refused' then '<b style="color:#b91c1c">refused to sign</b>' else 'signed on their phone' end || '</li>';
  end loop;
  if n = 0 and v_signed = '' and not p_force then return 'nothing new'; end if;
  if not public.fc_send('Time clock: ' || case when n = 0 and v_signed <> '' then 'an employee answered a write-up' when n = 0 then 'no write-ups waiting' when n = 1 then 'a write-up is waiting' else n || ' write-ups are waiting' end,
      '<div style="font-family:Arial,sans-serif;font-size:14px"><h3 style="margin:0 0 6px">Write-ups from foremen</h3>' || case when n > 0 then '<ul>' || v_list || '</ul>' else '<p>Nothing new from a foreman.</p>' end ||
      case when v_signed <> '' then '<h3 style="margin:0 0 6px">Signatures</h3><ul>' || v_signed || '</ul>' else '' end ||
      '<p>Read and file them under <b>Employees</b>, then <b>Write-ups</b>.</p><p><a href="https://clock.watersmechanical.net/">Open the time clock</a></p></div>') then return 'email not set up'; end if;
  if not p_force then update public.writeups set emailed_at = now() where id = any(v_ids); update public.writeups set sign_emailed_at = now() where id = any(v_sids); end if;
  return 'sent';
end $$;
revoke all on function public.fc_writeup_alert(boolean) from public, anon, authenticated;
do $$ begin
  perform cron.schedule('fc-writeup-alert', '*/5 * * * *', 'select public.fc_writeup_alert(false)');
exception when others then raise notice 'Could not schedule the write-up email: %', sqlerrm;
end $$;

-- ===== Version 2.69: an employee can sign a write-up on their own phone =====
-- Only ones the office or the foreman asked them to sign, only their own, and only after the manager signed.
create or replace function public.web_writeup_mine(p_emp_code text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record; v_name text; v_list jsonb;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  select name into v_name from public.employees where id = c.emp;
  select coalesce(jsonb_agg(jsonb_build_object('id', w.id, 'employee_name', w.employee_name, 'emp_code', w.emp_code, 'wdate', w.wdate, 'job_title', w.job_title, 'department', w.department, 'manager', w.manager, 'level', w.level,
      'offenses', w.offenses, 'other', w.other, 'description', w.description, 'plan', w.plan, 'consequences', w.consequences, 'ack_text', w.ack_text, 'mgr_signed_at', w.mgr_signed_at) order by w.wdate), '[]'::jsonb) into v_list
    from public.writeups w where w.employee_id = c.emp and w.status <> 'void' and w.sign_request_at is not null and w.mgr_sig is not null and w.emp_sig is null and not w.refused;
  update public.writeups w set emp_viewed_at = now() where w.employee_id = c.emp and w.status <> 'void' and w.sign_request_at is not null and w.mgr_sig is not null and w.emp_sig is null and not w.refused and w.emp_viewed_at is null;
  return jsonb_build_object('name', v_name, 'list', v_list);
end $$;
create or replace function public.web_writeup_sign(p_emp_code text, p_pin text, p_id uuid, p_sig text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record; w public.writeups;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  select * into w from public.writeups where id = p_id and employee_id = c.emp for update;
  if w.id is null or w.status = 'void' or w.sign_request_at is null or w.mgr_sig is null or w.refused then return jsonb_build_object('error', 'This write-up is not waiting for you to sign. Call the office.'); end if;
  if w.emp_sig is not null then return jsonb_build_object('ok', true); end if;   -- sent twice
  if p_sig is null or p_sig not like 'data:image/png;base64,%' or length(p_sig) > 300000 then return jsonb_build_object('error', 'Your signature did not come through. Sign again.'); end if;
  update public.writeups set emp_sig = p_sig, emp_signed_how = 'phone' where id = w.id;
  return jsonb_build_object('ok', true);
end $$;
-- They can also say they refuse to sign. A witness can still sign for it in the office.
create or replace function public.web_writeup_refuse(p_emp_code text, p_pin text, p_id uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record; w public.writeups;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  select * into w from public.writeups where id = p_id and employee_id = c.emp for update;
  if w.id is not null and w.refused then return jsonb_build_object('ok', true); end if;
  if w.id is null or w.status = 'void' or w.sign_request_at is null or w.mgr_sig is null or w.emp_sig is not null then return jsonb_build_object('error', 'This write-up is not waiting for you to sign. Call the office.'); end if;
  update public.writeups set refused = true, refused_at = now(), emp_signed_how = 'refused' where id = w.id;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.web_writeup_refuse(text, text, uuid) from public;
grant execute on function public.web_writeup_refuse(text, text, uuid) to anon, authenticated;
revoke all on function public.web_writeup_mine(text, text) from public;
revoke all on function public.web_writeup_sign(text, text, uuid, text) from public;
grant execute on function public.web_writeup_mine(text, text) to anon, authenticated;
grant execute on function public.web_writeup_sign(text, text, uuid, text) to anon, authenticated;

-- ===== Version 2.71: excused late/no-show days, and the employee page =====
create table if not exists public.attendance_marks (
  employee_id uuid not null references public.employees(id) on delete cascade,
  day         date not null,
  note        text check (char_length(note) <= 300),
  marked_by   text,
  marked_at   timestamptz not null default now(),
  primary key (employee_id, day)
);
alter table public.attendance_marks enable row level security;
revoke all on public.attendance_marks from anon, authenticated;
grant select, insert, update, delete on public.attendance_marks to authenticated;
drop policy if exists fc_admin_all on public.attendance_marks;
create policy fc_admin_all on public.attendance_marks for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());
create or replace function public.fc_mark_who() returns trigger language plpgsql as $$
begin new.marked_by := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text); new.marked_at := now(); return new; end $$;
drop trigger if exists fc_mark_who on public.attendance_marks;
create trigger fc_mark_who before insert or update on public.attendance_marks for each row execute function public.fc_mark_who();

-- Which onboarding forms someone has signed and when. Never what is in them: that stays behind the sign-in code on the forms page.
create or replace function public.emp_forms_list(p_emp uuid) returns table (kind text, signed_at timestamptz, status text)
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if to_regclass('public.employee_forms') is null then return; end if;
  return query execute 'select f.kind, max(f.signed_at), (array_agg(f.status order by f.signed_at desc))[1] from public.employee_forms f where f.employee_id = $1 group by f.kind' using p_emp;
end $$;
revoke all on function public.emp_forms_list(uuid) from public, anon;
grant execute on function public.emp_forms_list(uuid) to authenticated;

-- ===== Version 2.75: mark problems as reviewed =====
create or replace function public.review_issues(p_ids uuid[], p_done boolean) returns int
language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  update public.clock_issues set reviewed_at = case when p_done then now() end, reviewed_by = case when p_done then coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text) end where id = any(p_ids);
  get diagnostics n = row_count; return n;
end $$;
revoke all on function public.review_issues(uuid[], boolean) from public, anon;
grant execute on function public.review_issues(uuid[], boolean) to authenticated;

-- ===== Version 2.77: the internet address behind a problem on a web page =====
-- Each good sign-in remembers the person's internet address for 45 days. When a problem comes in with no name, the address is
-- compared with those. Only the office can see any of it.
create table if not exists public.web_seen (
  employee_id uuid not null references public.employees(id) on delete cascade,
  ip          text not null,
  last_at     timestamptz not null default now(),
  primary key (employee_id, ip)
);
create index if not exists web_seen_ip on public.web_seen (ip);
alter table public.web_seen enable row level security;   -- no policies: nobody reads it directly
revoke all on public.web_seen from anon, authenticated;
create or replace function public.fc_req_ip() returns text language plpgsql stable set search_path = public as $$
declare hd jsonb; a inet;
begin
  hd := nullif(current_setting('request.headers', true), '')::jsonb;
  a := trim(coalesce(nullif(hd ->> 'cf-connecting-ip', ''), nullif(split_part(hd ->> 'x-forwarded-for', ',', 1), ''), nullif(hd ->> 'x-real-ip', '')))::inet;
  return host(a);
exception when others then return null; end $$;
-- Newer addresses change their last half all the time, so only the first half is compared.
create or replace function public.fc_ip_key(p_ip text) returns text language plpgsql immutable set search_path = public as $$
begin return case when family(p_ip::inet) = 6 then host(network(set_masklen(p_ip::inet, 64))) else host(p_ip::inet) end; exception when others then return null; end $$;
create or replace function public.fc_req_phone() returns text language plpgsql stable set search_path = public as $$
declare ua text;
begin
  ua := nullif(current_setting('request.headers', true), '')::jsonb ->> 'user-agent';
  return case when ua ilike '%iphone%' then 'iPhone' when ua ilike '%ipad%' then 'iPad' when ua ilike '%android%' then 'Android' when ua ilike '%windows%' then 'Windows computer' when ua ilike '%macintosh%' then 'Mac or iPad' end;
exception when others then return null; end $$;
create or replace function public.fc_issue_ip() returns trigger language plpgsql security definer set search_path = public as $$
declare v_ip text; v_who text; v_ids uuid[];
begin
  if new.device <> 'web' then return new; end if;
  v_ip := public.fc_req_ip();
  new.detail := coalesce(new.detail, '{}'::jsonb) || jsonb_strip_nulls(jsonb_build_object('ip', v_ip, 'phone', public.fc_req_phone()));
  if v_ip is not null and not (new.detail ? 'closest') and not (new.detail ? 'typed') then
    select array_agg(id), string_agg(name, ' or ' order by name) into v_ids, v_who from
      (select e.id, e.name from public.web_seen w join public.employees e on e.id = w.employee_id where w.ip = public.fc_ip_key(v_ip) and e.active and w.last_at > now() - interval '45 days' order by w.last_at desc limit 4) q;
    if cardinality(v_ids) between 1 and 3 then   -- more than three is a shared connection, like the job site Wi-Fi
      new.detail := new.detail || jsonb_strip_nulls(jsonb_build_object('closest', left(v_who, 200), 'closest_id', case when cardinality(v_ids) = 1 then v_ids[1] end, 'ids', case when cardinality(v_ids) > 1 then to_jsonb(v_ids) end, 'maybe', true, 'by_ip', true));
    elsif cardinality(v_ids) > 3 then new.detail := new.detail || '{"shared": true}'; end if;
  end if;
  return new;
exception when others then return new; end $$;
revoke all on function public.fc_req_ip(), public.fc_ip_key(text), public.fc_req_phone(), public.fc_issue_ip() from public, anon, authenticated;
drop trigger if exists fc_issue_ip on public.clock_issues;
create trigger fc_issue_ip before insert on public.clock_issues for each row execute function public.fc_issue_ip();

-- Who gets per diem, how much a day, and on which jobs. Kept away from the iPads and phones: office only.
create table if not exists public.per_diem (
  employee_id uuid primary key references public.employees(id) on delete cascade,
  rate        numeric(8,2) not null check (rate > 0 and rate <= 1000),
  job_ids     uuid[] not null default '{}',
  earn_code   text not null default 'PRDM' check (char_length(earn_code) between 1 and 5),
  updated_at  timestamptz not null default now()
);
alter table public.per_diem enable row level security;
revoke all on public.per_diem from anon, authenticated;
grant select, insert, update, delete on public.per_diem to authenticated;
drop policy if exists fc_admin_all on public.per_diem;
create policy fc_admin_all on public.per_diem for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());

-- ===== Version 2.82: older POs brought in from Project HQ =====
alter table public.pos add column if not exists imported boolean not null default false;
create index if not exists pos_imported on public.pos (imported, updated_at);
-- Same as before, plus: an imported PO that is put back in the "Ready to send" list becomes an ordinary PO again
create or replace function public.po_stamp() returns trigger language plpgsql as $$
declare who text := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text);
begin
  if tg_op = 'INSERT' then
    new.created_by := who; new.created_at := now();
    if tg_table_name = 'pos' then new.updated_by := who; new.updated_at := now(); end if;
  else
    new.created_by := old.created_by; new.created_at := old.created_at;
    if tg_table_name = 'pos' then
      new.updated_by := who; new.updated_at := now();
      if old.imported and old.exported_at is not null and new.exported_at is null then new.imported := false; end if;
    end if;
  end if;
  if new.exported_at is distinct from (case when tg_op = 'UPDATE' then old.exported_at end) then
    new.exported_by := case when new.exported_at is null then null else who end;
  end if;
  return new;
end $$;
-- Brings in a batch of POs. A number that is already here is left alone.
create or replace function public.po_import(p_rows jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r jsonb; v uuid; n_in int := 0; n_skip int := 0;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if jsonb_typeof(p_rows) is distinct from 'array' or jsonb_array_length(p_rows) > 500 then raise exception 'Send 500 POs or fewer at a time.'; end if;
  for r in select x from jsonb_array_elements(p_rows) x loop
    v := null;
    insert into public.pos (po_no, kind, vendor_id, job_id, po_date, description, status, imported, exported_at)
    values (trim(r ->> 'po_no'), 'po', (r ->> 'vendor_id')::uuid, (r ->> 'job_id')::uuid, (r ->> 'po_date')::date, nullif(trim(r ->> 'description'), ''), r ->> 'status',
            r ->> 'status' <> 'draft', case when r ->> 'status' in ('issued', 'closed') then ((r ->> 'po_date')::date + time '12:00') at time zone 'America/New_York' end)
    on conflict (po_no) do nothing returning id into v;
    if v is null then n_skip := n_skip + 1; continue; end if;
    insert into public.po_lines (po_id, co_no, line_no, item_no, description, qty, um, unit_cost, amount, cost_code, cost_class)
    select v, 0, a.ord, nullif(trim(l.item_no), ''), coalesce(nullif(trim(l.description), ''), 'No description'), coalesce(l.qty, 1), nullif(trim(l.um), ''), coalesce(l.unit_cost, 0), round(coalesce(l.amount, 0), 2), nullif(trim(l.cost_code), ''), nullif(trim(l.cost_class), '')
    from jsonb_array_elements(coalesce(r -> 'lines', '[]'::jsonb)) with ordinality as a(el, ord)
      cross join lateral jsonb_to_record(a.el) as l(item_no text, description text, qty numeric, um text, unit_cost numeric, amount numeric, cost_code text, cost_class text);
    n_in := n_in + 1;
  end loop;
  return jsonb_build_object('added', n_in, 'skipped', n_skip);
end $$;
revoke all on function public.po_import(jsonb) from public, anon;
grant execute on function public.po_import(jsonb) to authenticated;

-- ===== Version 2.83: email when someone signs up as a new hire or sends in a form =====
alter table public.fc_alerts add column if not exists forms_mail boolean not null default true;
-- New hires the office was already told about
do $$ begin
  if to_regclass('public.fc_signup_mailed') is null then
    create table public.fc_signup_mailed (employee_id uuid primary key references public.employees(id) on delete cascade, at timestamptz not null default now());
    insert into public.fc_signup_mailed (employee_id) select id from public.employees where pending;
  end if;
end $$;
alter table public.fc_signup_mailed enable row level security;
revoke all on public.fc_signup_mailed from anon, authenticated;
-- The forms table comes from its own script, so it may not be here. Forms already in it are not emailed.
do $$ begin
  if to_regclass('public.employee_forms') is not null then
    if not exists (select 1 from information_schema.columns where table_schema = 'public' and table_name = 'employee_forms' and column_name = 'emailed_at') then
      alter table public.employee_forms add column emailed_at timestamptz;
      update public.employee_forms set emailed_at = now() where emailed_at is null;
    end if;
    drop trigger if exists fc_form_submitted_email on public.employee_forms;   -- the older one-email-per-form script
  end if;
end $$;
-- One email per person, sent once they have stopped sending forms for 10 minutes (or after an hour). It never has SSNs, bank numbers or what is on the form.
create or replace function public.fc_forms_alert(p_force boolean default false) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare
  tz constant text := 'America/New_York';
  v_on boolean; r record; v_list text; v_kinds text[]; v_all text[]; v_miss text; v_bank boolean; n int := 0;
  v_names constant jsonb := '{"w4":"W-4 (federal tax)","g4":"G-4 (Georgia tax)","i9":"I-9","direct_deposit":"Direct deposit","info_change":"Address or info change","documents":"ID and document photos","handbook":"Employee handbook"}';
begin
  if p_force then
    return case when public.fc_send('Time clock: test of the forms email', '<div style="font-family:Arial,sans-serif;font-size:14px"><p>This is a test. When someone signs up as a new hire or sends in a form, you get an email like this with their name and which forms. It never has SSNs, bank numbers or what is on the form.</p><p><a href="https://clock.watersmechanical.net/forms-admin.html">Open employee forms</a></p></div>') then 'sent' else 'email not set up' end;
  end if;
  select forms_mail into v_on from public.fc_alerts where id = 1;
  if not coalesce(v_on, false) then return 'off'; end if;
  if to_regclass('public.employee_forms') is null then return 'forms not set up'; end if;
  for r in
    select e.id, e.name, e.pending, (e.pending and m.employee_id is null) as signup, f.ids
    from public.employees e
    left join public.fc_signup_mailed m on m.employee_id = e.id
    left join lateral (select array_agg(x.id) as ids, min(x.signed_at) as first_at, max(x.signed_at) as last_at from public.employee_forms x where x.employee_id = e.id and x.emailed_at is null) f on true
    where ((e.pending and m.employee_id is null) or f.ids is not null)
      and (greatest(case when e.pending and m.employee_id is null then e.created_at end, f.last_at) < now() - interval '10 minutes'
        or least(case when e.pending and m.employee_id is null then e.created_at end, f.first_at) < now() - interval '60 minutes')
    order by e.name limit 20
  loop
    select string_agg('<li>' || fc_html(coalesce(v_names ->> x.kind, x.kind)) || ', ' || to_char(x.signed_at at time zone tz, 'Mon FMDD FMHH12:MI AM') || '</li>', '' order by x.signed_at), array_agg(distinct x.kind)
      into v_list, v_kinds from public.employee_forms x where x.id = any(r.ids);
    v_bank := coalesce('direct_deposit' = any(v_kinds), false); v_miss := null;
    if r.pending then
      select coalesce(array_agg(distinct x.kind), '{}') into v_all from public.employee_forms x where x.employee_id = r.id;
      select string_agg(v_names ->> k, ', ') into v_miss from unnest(array['w4', 'g4', 'i9', 'direct_deposit', 'documents', 'handbook']) k where k <> all(v_all);
    end if;
    if not public.fc_send(
        case when r.signup then 'New hire: ' || r.name || case when v_list is not null then ' signed up and sent forms' else ' signed up' end else 'Forms: ' || r.name || ' sent ' || case when cardinality(r.ids) = 1 then coalesce(v_names ->> v_kinds[1], v_kinds[1]) else cardinality(r.ids) || ' forms' end end,
        '<div style="font-family:Arial,sans-serif;font-size:14px"><h3 style="margin:0 0 6px">' || fc_html(r.name) || case when r.signup then ' signed up as a new hire' else ' sent in ' || case when cardinality(r.ids) = 1 then 'a form' else 'forms' end end || '</h3>' ||
        case when v_list is not null then '<ul>' || v_list || '</ul>' else '' end ||
        case when v_bank then '<p><b>Direct deposit:</b> before you change their bank account, call them at the number you already have to make sure it was them.</p>' else '' end ||
        case when v_miss is not null then '<p><b>Not sent yet:</b> ' || fc_html(v_miss) || '</p>' else '' end ||
        case when r.pending then '<p>They can''t clock in until you approve them under Employee list.</p>' else '' end ||
        '<p><a href="https://clock.watersmechanical.net/forms-admin.html">Open employee forms</a> · <a href="https://clock.watersmechanical.net/">Open the time clock</a></p></div>') then return 'email not set up'; end if;
    update public.employee_forms set emailed_at = now() where id = any(r.ids);
    if r.signup then insert into public.fc_signup_mailed (employee_id) values (r.id) on conflict do nothing; end if;
    n := n + 1;
  end loop;
  return case when n = 0 then 'nothing new' else 'sent' end;
end $$;
revoke all on function public.fc_forms_alert(boolean) from public, anon, authenticated;
do $$ begin
  perform cron.schedule('fc-forms-alert', '*/5 * * * *', 'select public.fc_forms_alert(false)');
exception when others then raise notice 'Could not schedule the forms email: %', sqlerrm;
end $$;

-- ===== Version 2.85: RFIs the GC wrote, which have only the GC's number =====
alter table public.rfis alter column rfi_no drop not null;
alter table public.rfis drop constraint if exists rfis_has_a_number;
alter table public.rfis add constraint rfis_has_a_number check (rfi_no is not null or coalesce(trim(gc_ref), '') <> '');
create unique index if not exists rfis_gc_only on public.rfis (job_id, lower(trim(gc_ref))) where rfi_no is null;

-- ===== Version 2.86: submittals, one line per required item on each job's submittal register =====
create table if not exists public.submittals (
  id          uuid primary key default gen_random_uuid(),
  job_id      uuid not null references public.jobs(id),
  spec        text not null,
  spec_title  text,
  item        text not null,
  title       text not null,
  para        text,
  kind        text,
  review      text,
  status      text not null default 'todo' check (status in ('todo','with_gc','submitted','approved','resubmit','disapproved','after_install','na','not_ours')),
  code        text,
  gc_no       text,
  vendor      text,
  sent_on     date,
  due_on      date,
  returned_on date,
  needed_on   date,
  comments    text,
  note        text,
  link        text,
  revs        jsonb not null default '[]'::jsonb,
  want_files  jsonb not null default '[]'::jsonb,
  sort        int not null default 0,
  created_by  text,
  created_at  timestamptz not null default now(),
  updated_by  text,
  updated_at  timestamptz not null default now()
);
create unique index if not exists submittals_item on public.submittals (job_id, lower(trim(spec)), lower(trim(item)));
-- One stored file can belong to several submittals (an O&M package that covers items 16 to 22), so the same path may appear more than once.
-- Files too big for one upload are stored in parts: path.1, path.2 and so on.
create table if not exists public.submittal_files (
  id           uuid primary key default gen_random_uuid(),
  submittal_id uuid not null references public.submittals(id) on delete cascade,
  name         text not null,
  path         text not null,
  parts        int not null default 1,
  size         bigint,
  mime         text,
  uploaded_by  text,
  uploaded_at  timestamptz not null default now()
);
create index if not exists submittal_files_sub on public.submittal_files (submittal_id);
do $$ declare t text; begin
  foreach t in array array['submittals', 'submittal_files'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('grant select, insert, update, delete on public.%I to authenticated', t);
    execute format('drop policy if exists fc_admin_all on public.%I', t);
    execute format('create policy fc_admin_all on public.%I for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin())', t);
  end loop;
end $$;
alter table public.submittals enable row level security;
alter table public.submittal_files enable row level security;
create or replace function public.submittal_stamp() returns trigger language plpgsql as $$
declare who text := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text);
begin
  if tg_op = 'INSERT' then new.created_by := who; new.created_at := now();
  else new.created_by := old.created_by; new.created_at := old.created_at; new.job_id := old.job_id; end if;
  new.updated_by := who; new.updated_at := now();
  return new;
end $$;
drop trigger if exists submittal_stamp on public.submittals;
create trigger submittal_stamp before insert or update on public.submittals for each row execute function public.submittal_stamp();
drop trigger if exists submittal_file_stamp on public.submittal_files;
create trigger submittal_file_stamp before insert on public.submittal_files for each row execute function public.rfi_file_stamp();
-- Submittal packages run bigger than quotes and photos.
do $$ begin
  update storage.buckets set file_size_limit = 52428800 where id = 'po-docs';
exception when others then raise notice 'Could not raise the file size limit: %', sqlerrm;
end $$;
-- How much room the stored documents take up, in bytes.
create or replace function public.po_storage_used() returns bigint
language plpgsql security definer set search_path = public as $$
declare v bigint;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  begin select coalesce(sum((metadata ->> 'size')::bigint), 0) into v from storage.objects;
  exception when others then v := null; end;
  return v;
end $$;
revoke all on function public.po_storage_used() from public, anon;
grant execute on function public.po_storage_used() to authenticated;

-- ===== Version 2.87: vendor invoices on each PO, as links to the shared drive =====
create table if not exists public.po_invoices (
  id         uuid primary key default gen_random_uuid(),
  po_id      uuid not null references public.pos(id) on delete cascade,
  invoice_no text not null,
  inv_date   date,
  amount     numeric(14,2),
  vendor     text,
  pages      int,
  page_no    int,
  url        text not null check (url ~* '^https://'),
  how        text,
  created_by text,
  created_at timestamptz not null default now()
);
create unique index if not exists po_invoices_once on public.po_invoices (po_id, lower(trim(invoice_no)), coalesce(inv_date, date '1900-01-01'), coalesce(amount, 0));
alter table public.po_invoices enable row level security;
revoke all on public.po_invoices from anon, authenticated;
grant select, insert, update, delete on public.po_invoices to authenticated;
drop policy if exists fc_admin_all on public.po_invoices;
create policy fc_admin_all on public.po_invoices for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());
create or replace function public.po_invoice_stamp() returns trigger language plpgsql as $$
begin new.created_by := coalesce(nullif(auth.jwt() ->> 'email', ''), auth.uid()::text); new.created_at := now(); return new; end $$;
drop trigger if exists po_invoice_stamp on public.po_invoices;
create trigger po_invoice_stamp before insert on public.po_invoices for each row execute function public.po_invoice_stamp();

-- Submittals: the government's own number (the Transmittal No. on the Corps form).
alter table public.submittals add column if not exists gov_no text;
alter table public.submittals drop constraint if exists submittals_gov_no_check;
alter table public.submittals add constraint submittals_gov_no_check check (gov_no is null or length(gov_no) <= 60);
-- Submittals: a link to the spec section itself, so it opens from the section heading.
alter table public.submittals add column if not exists spec_url text;
alter table public.submittals drop constraint if exists submittals_spec_url_check;
alter table public.submittals add constraint submittals_spec_url_check check (spec_url is null or (spec_url ~* '^https://' and length(spec_url) <= 1500));

-- ===== Version 2.89: the wording of each spec paragraph a submittal points to =====
create table if not exists public.spec_paras (
  id      uuid primary key default gen_random_uuid(),
  job_id  uuid not null references public.jobs(id),
  spec    text not null check (length(spec) <= 30),
  para    text not null check (length(para) <= 60),
  body    text not null check (length(body) <= 60000),
  unique (job_id, spec, para)
);
alter table public.spec_paras enable row level security;
revoke all on public.spec_paras from anon, authenticated;
grant select, insert, update, delete on public.spec_paras to authenticated;
drop policy if exists fc_admin_all on public.spec_paras;
create policy fc_admin_all on public.spec_paras for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());

-- ===== Version 2.97: foremen can look at the submittals on their phone (submittals.html). Looking only: nothing here changes anything. =====
create or replace function public.fc_foreman_view(p_emp_code text, p_pin text, out who text, out err text)
language plpgsql security definer set search_path = public as $$
declare c record; e public.employees;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then err := c.err; return; end if;
  select * into e from public.employees where id = c.emp;
  if not coalesce(e.foreman, false) then err := 'Only foremen can see the submittals here. Call the office.'; return; end if;
  who := e.name;
end $$;
revoke all on function public.fc_foreman_view(text, text) from public, anon, authenticated;
-- The active jobs that have submittals, with how many are approved.
create or replace function public.web_subs_open(p_emp_code text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record;
begin
  select * into c from public.fc_foreman_view(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  return jsonb_build_object('name', c.who, 'jobs', coalesce((select jsonb_agg(jsonb_build_object('id', x.id, 'code', x.code, 'name', x.name, 'total', x.total, 'approved', x.approved) order by x.code)
    from (select j.id, j.code, j.name, count(*) as total, count(*) filter (where s.status = 'approved') as approved
          from public.jobs j join public.submittals s on s.job_id = j.id where j.active and s.status not in ('not_ours', 'na') group by j.id, j.code, j.name) x), '[]'::jsonb));
end $$;
-- One job's list. The office's own notes are left out.
create or replace function public.web_subs_job(p_emp_code text, p_pin text, p_job uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record;
begin
  select * into c from public.fc_foreman_view(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  if not exists (select 1 from public.jobs j where j.id = p_job and j.active) then return jsonb_build_object('error', 'That job is not open. Pick another one.'); end if;
  return jsonb_build_object('list', coalesce((select jsonb_agg(jsonb_build_object('id', s.id, 'spec', s.spec, 'spec_title', s.spec_title, 'item', s.item, 'title', s.title, 'para', s.para, 'kind', s.kind, 'status', s.status, 'code', s.code,
      'gc_no', s.gc_no, 'gov_no', s.gov_no, 'vendor', s.vendor, 'sent_on', s.sent_on, 'due_on', s.due_on, 'returned_on', s.returned_on, 'comments', s.comments, 'spec_url', s.spec_url,
      'links', (select coalesce(jsonb_agg(w), '[]'::jsonb) from jsonb_array_elements_text(case when jsonb_typeof(s.want_files) = 'array' then s.want_files else '[]'::jsonb end) w where w ~* '^https://'),
      'files', (select coalesce(jsonb_agg(f.name order by f.name), '[]'::jsonb) from public.submittal_files f where f.submittal_id = s.id)) order by s.sort, s.spec, s.id)
    from public.submittals s where s.job_id = p_job and s.status not in ('not_ours', 'na')), '[]'::jsonb));
end $$;
-- What the spec says for one item.
create or replace function public.web_subs_para(p_emp_code text, p_pin text, p_id uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record;
begin
  select * into c from public.fc_foreman_view(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  return jsonb_build_object('body', (select p.body from public.submittals s join public.jobs j on j.id = s.job_id and j.active join public.spec_paras p on p.job_id = s.job_id and p.spec = s.spec and p.para = trim(s.para)
    where s.id = p_id and s.status not in ('not_ours', 'na') limit 1));
end $$;
revoke all on function public.web_subs_open(text, text), public.web_subs_job(text, text, uuid), public.web_subs_para(text, text, uuid) from public;
grant execute on function public.web_subs_open(text, text), public.web_subs_job(text, text, uuid), public.web_subs_para(text, text, uuid) to anon, authenticated;

-- ===== Version 2.98: foremen open the spec sections and approved submittals with their PIN, from copies kept here =====
alter table public.submittal_files add column if not exists src_url text;   -- the shared drive link this is a copy of, from an Approved folder
create table if not exists public.spec_files (
  id          uuid primary key default gen_random_uuid(),
  job_id      uuid not null references public.jobs(id),
  spec        text not null check (length(spec) <= 30),
  name        text not null,
  path        text not null,
  size        bigint,
  src_url     text not null,
  uploaded_by text,
  uploaded_at timestamptz not null default now(),
  unique (job_id, spec)
);
alter table public.spec_files enable row level security;
revoke all on public.spec_files from anon, authenticated;
grant select, insert, update, delete on public.spec_files to authenticated;
drop policy if exists fc_admin_all on public.spec_files;
create policy fc_admin_all on public.spec_files for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());
drop trigger if exists spec_file_stamp on public.spec_files;
create trigger spec_file_stamp before insert on public.spec_files for each row execute function public.rfi_file_stamp();
-- When a foreman taps a file, that one file can be opened from a phone for the next two minutes. Nothing else can.
create table if not exists public.file_passes (path text primary key, until timestamptz not null);
alter table public.file_passes enable row level security;
revoke all on public.file_passes from anon, authenticated;
create or replace function public.fc_file_pass(p_path text) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(current_setting('storage.operation', true), '') not like '%list%' and exists (select 1 from public.file_passes where path = p_path and until > now());
$$;
revoke all on function public.fc_file_pass(text) from public;
grant execute on function public.fc_file_pass(text) to anon, authenticated;
do $$ begin
  drop policy if exists po_docs_pass on storage.objects;
  create policy po_docs_pass on storage.objects for select to anon using (bucket_id = 'po-docs' and public.fc_file_pass(name));
exception when others then raise notice 'Could not set up foreman files: %', sqlerrm;
end $$;
-- One job's list, now with the copies. Files show only while the submittal is approved, and only the copy that came from an Approved folder.
create or replace function public.web_subs_job(p_emp_code text, p_pin text, p_job uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record;
begin
  select * into c from public.fc_foreman_view(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  if not exists (select 1 from public.jobs j where j.id = p_job and j.active) then return jsonb_build_object('error', 'That job is not open. Pick another one.'); end if;
  return jsonb_build_object('specs', coalesce((select jsonb_agg(f.spec) from public.spec_files f where f.job_id = p_job), '[]'::jsonb),
    'list', coalesce((select jsonb_agg(jsonb_build_object('id', s.id, 'spec', s.spec, 'spec_title', s.spec_title, 'item', s.item, 'title', s.title, 'para', s.para, 'kind', s.kind, 'status', s.status, 'code', s.code,
      'gc_no', s.gc_no, 'gov_no', s.gov_no, 'vendor', s.vendor, 'sent_on', s.sent_on, 'due_on', s.due_on, 'returned_on', s.returned_on, 'comments', s.comments, 'spec_url', s.spec_url,
      'copies', case when s.status in ('approved', 'resubmit') then (select coalesce(jsonb_agg(jsonb_build_object('id', f.id, 'name', f.name, 'size', f.size) order by f.name), '[]'::jsonb) from public.submittal_files f where f.submittal_id = s.id and f.parts = 1 and l.links ? f.src_url) else '[]'::jsonb end,
      'links', case when s.status in ('approved', 'resubmit') then (select coalesce(jsonb_agg(w), '[]'::jsonb) from jsonb_array_elements_text(l.links) w where w ~* '^https://' and w ~* '/approved[^/]*/' and not exists (select 1 from public.submittal_files f where f.submittal_id = s.id and f.parts = 1 and f.src_url = w)) else '[]'::jsonb end,
      'files', (select coalesce(jsonb_agg(f.name order by f.name), '[]'::jsonb) from public.submittal_files f where f.submittal_id = s.id and f.src_url is null and s.status in ('approved', 'resubmit'))) order by s.sort, s.spec, s.id)
    from public.submittals s cross join lateral (select case when jsonb_typeof(s.want_files) = 'array' then s.want_files else '[]'::jsonb end as links) l where s.job_id = p_job and s.status not in ('not_ours', 'na')), '[]'::jsonb));
end $$;
-- Opens one file: the spec section for a submittal ("spec"), or one approved copy ("copy").
create or replace function public.web_subs_file(p_emp_code text, p_pin text, p_kind text, p_id uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record; v_path text;
begin
  select * into c from public.fc_foreman_view(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  if p_kind = 'spec' then
    select f.path into v_path from public.submittals s join public.jobs j on j.id = s.job_id and j.active join public.spec_files f on f.job_id = s.job_id and f.spec = s.spec where s.id = p_id and s.status not in ('not_ours', 'na');
  elsif p_kind = 'copy' then
    select f.path into v_path from public.submittal_files f join public.submittals s on s.id = f.submittal_id join public.jobs j on j.id = s.job_id and j.active
     where f.id = p_id and f.parts = 1 and s.status in ('approved', 'resubmit') and jsonb_typeof(s.want_files) = 'array' and s.want_files ? f.src_url;
  end if;
  if v_path is null then return jsonb_build_object('error', 'That file is not here anymore. Go back to the jobs and open the list again.'); end if;
  delete from public.file_passes where until < now();
  insert into public.file_passes (path, until) values (v_path, now() + interval '2 minutes') on conflict (path) do update set until = excluded.until;
  return jsonb_build_object('path', v_path);
end $$;
revoke all on function public.web_subs_job(text, text, uuid), public.web_subs_file(text, text, text, uuid) from public;
grant execute on function public.web_subs_job(text, text, uuid), public.web_subs_file(text, text, text, uuid) to anon, authenticated;

-- ===== Version 2.99: each person's job location. The iPad there compares faces with its own crew first. Empty = moves around. =====
alter table public.employees add column if not exists home_site uuid references public.sites(id) on delete set null;

-- ===== Version 3.0: pay stubs. The office loads each payday's stubs behind the authenticator code; each person sees only their own with their PIN (paystubs.html). =====
create table if not exists public.pay_stubs (
  id          uuid primary key default gen_random_uuid(),
  employee_id uuid not null references public.employees(id) on delete cascade,
  pay_date    date not null,
  batch       uuid not null,               -- one payroll loaded at one time
  path        text not null unique,
  size        bigint,
  pages       int not null default 1,
  released_at timestamptz,                 -- empty = the employee can't see it
  opened_at   timestamptz,                 -- first time the employee opened it
  uploaded_by text,
  uploaded_at timestamptz not null default now()
);
create index if not exists pay_stubs_emp on public.pay_stubs (employee_id, pay_date desc);
create index if not exists pay_stubs_batch on public.pay_stubs (batch);
alter table public.pay_stubs enable row level security;
revoke all on public.pay_stubs from anon, authenticated;
grant select, insert, update, delete on public.pay_stubs to authenticated;
drop policy if exists fc_admin_all on public.pay_stubs;
create policy fc_admin_all on public.pay_stubs for all to authenticated
  using (public.fc_is_admin() and coalesce(auth.jwt() ->> 'aal', '') = 'aal2')
  with check (public.fc_is_admin() and coalesce(auth.jwt() ->> 'aal', '') = 'aal2');
drop trigger if exists pay_stub_stamp on public.pay_stubs;
create trigger pay_stub_stamp before insert on public.pay_stubs for each row execute function public.rfi_file_stamp();
do $$ begin
  insert into storage.buckets (id, name, public, file_size_limit) values ('pay-stubs', 'pay-stubs', false, 10485760) on conflict (id) do nothing;
  drop policy if exists pay_stubs_admin on storage.objects;
  create policy pay_stubs_admin on storage.objects for all to authenticated
    using (bucket_id = 'pay-stubs' and public.fc_is_admin() and coalesce(auth.jwt() ->> 'aal', '') = 'aal2')
    with check (bucket_id = 'pay-stubs' and public.fc_is_admin() and coalesce(auth.jwt() ->> 'aal', '') = 'aal2');
  drop policy if exists pay_stubs_pass on storage.objects;
  create policy pay_stubs_pass on storage.objects for select to anon using (bucket_id = 'pay-stubs' and public.fc_file_pass(name));
exception when others then raise notice 'Could not set up pay stub storage: %', sqlerrm;
end $$;
-- The signed-in person's own stubs.
create or replace function public.web_stubs_open(p_emp_code text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  return jsonb_build_object('name', (select name from public.employees where id = c.emp),
    'list', coalesce((select jsonb_agg(jsonb_build_object('id', s.id, 'pay_date', s.pay_date, 'new', s.opened_at is null) order by s.pay_date desc, s.uploaded_at desc)
      from public.pay_stubs s where s.employee_id = c.emp and s.released_at is not null), '[]'::jsonb));
end $$;
-- Opens one of them: that one file can be fetched for two minutes.
create or replace function public.web_stubs_file(p_emp_code text, p_pin text, p_id uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare c record; v_path text;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  update public.pay_stubs s set opened_at = coalesce(s.opened_at, now()) where s.id = p_id and s.employee_id = c.emp and s.released_at is not null returning s.path into v_path;
  if v_path is null then return jsonb_build_object('error', 'That pay stub is not here anymore. Call the office.'); end if;
  delete from public.file_passes where until < now();
  insert into public.file_passes (path, until) values (v_path, now() + interval '2 minutes') on conflict (path) do update set until = excluded.until;
  return jsonb_build_object('path', v_path);
end $$;
revoke all on function public.web_stubs_open(text, text), public.web_stubs_file(text, text, uuid) from public;
grant execute on function public.web_stubs_open(text, text), public.web_stubs_file(text, text, uuid) to anon, authenticated;

-- ===== Version 3.10: vendor invoices dropped in from the computer =====
-- The PDF is kept in the private po-docs storage (office logins only). One with no PO yet waits in the Invoices tab.
alter table public.po_invoices alter column po_id drop not null;
alter table public.po_invoices alter column url drop not null;
alter table public.po_invoices add column if not exists file_path text;
alter table public.po_invoices add column if not exists file_name text;
alter table public.po_invoices add column if not exists file_size bigint;
alter table public.po_invoices add column if not exists mime text;
alter table public.po_invoices add column if not exists note text;
alter table public.po_invoices drop constraint if exists po_invoices_has_file;
alter table public.po_invoices add constraint po_invoices_has_file check (url is not null or file_path is not null);
create unique index if not exists po_invoices_path on public.po_invoices (file_path) where file_path is not null;
-- Deleting a draft PO sends its invoices back to waiting instead of losing them.
alter table public.po_invoices drop constraint if exists po_invoices_po_id_fkey;
alter table public.po_invoices add constraint po_invoices_po_id_fkey foreign key (po_id) references public.pos(id) on delete set null;

-- ===== Version 3.12: search the words and numbers inside PO attachments =====
-- One row per page. Packet pages carry their own PO; the others follow the invoice or document they came from.
create table if not exists public.po_texts (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('packet', 'invoice', 'doc')),
  po_id uuid references public.pos(id) on delete cascade,
  inv_id uuid references public.po_invoices(id) on delete cascade,
  file_id uuid references public.po_files(id) on delete cascade,
  name text not null default '',
  url text,
  page_no int,
  body text not null default '',
  created_at timestamptz not null default now(),
  check (po_id is not null or inv_id is not null or file_id is not null)
);
create index if not exists po_texts_po on public.po_texts (po_id);
create index if not exists po_texts_inv on public.po_texts (inv_id);
create index if not exists po_texts_file on public.po_texts (file_id);
alter table public.po_texts enable row level security;
drop policy if exists fc_admin_all on public.po_texts;
create policy fc_admin_all on public.po_texts for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());
revoke all on public.po_texts from anon;
grant select, insert, update, delete on public.po_texts to authenticated;

-- A number matches with or without the dashes, spaces and commas printed in it. The found part comes back between two marks.
create or replace function public.po_text_find(p_q text) returns table (id uuid, po_id uuid, name text, page_no int, url text, file_path text, snip text)
language plpgsql stable security definer set search_path = public as $$
declare v_flat text; v_re text;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  v_flat := left(regexp_replace(lower(coalesce(p_q, '')), '[^a-z0-9]', '', 'g'), 60);
  if length(v_flat) < 4 then return; end if;
  if v_flat ~ '[0-9]' then v_re := regexp_replace(v_flat, '(.)(?=.)', '\1[^a-zA-Z0-9]{0,2}', 'g');
  else v_re := regexp_replace(regexp_replace(trim(left(lower(p_q), 80)), '[^a-z0-9 ]', '.', 'g'), ' +', '\\s+', 'g'); end if;
  return query
  select h.id, h.po_id, h.name, h.page_no, h.url, h.file_path,
         case when h.m[1] = '' then '' else '…' end || ltrim(h.m[1]) || chr(1) || h.m[2] || chr(2) || rtrim(h.m[3]) || '…'
  from (select t.id, coalesce(t.po_id, i.po_id, f.po_id) as po_id, t.name, t.page_no, t.url, coalesce(i.file_path, f.path) as file_path,
               regexp_match(t.body, '(.{0,40})(' || v_re || ')(.{0,30})', 'i') as m, t.created_at
        from public.po_texts t left join public.po_invoices i on i.id = t.inv_id left join public.po_files f on f.id = t.file_id
        where t.body ~* v_re) h
  where h.po_id is not null
  order by h.po_id, h.page_no nulls last limit 1000;
end $$;
revoke all on function public.po_text_find(text) from public, anon;
grant execute on function public.po_text_find(text) to authenticated;

-- ===== Version 3.13: files copied from Project HQ, as links to the shared drive =====
create table if not exists public.phq_files (
  id uuid primary key default gen_random_uuid(),
  job_id uuid not null references public.jobs(id) on delete cascade,
  po_id uuid references public.pos(id) on delete set null,
  kind text not null,
  sort int not null default 0,
  folder text, title text, doc_date date, who text, notes text, name text,
  url text check (url is null or url ~* '^https://'),
  size bigint
);
create index if not exists phq_files_job on public.phq_files (job_id);
create index if not exists phq_files_po on public.phq_files (po_id) where po_id is not null;
alter table public.phq_files enable row level security;
drop policy if exists fc_admin_all on public.phq_files;
create policy fc_admin_all on public.phq_files for all to authenticated using (public.fc_is_admin()) with check (public.fc_is_admin());
revoke all on public.phq_files from anon;
grant select, insert, update, delete on public.phq_files to authenticated;

create or replace function public.phq_find(p_q text) returns setof public.phq_files
language plpgsql stable security definer set search_path = public as $$
declare v_q text := lower(trim(left(coalesce(p_q, ''), 80))); v_n text := regexp_replace(lower(left(coalesce(p_q, ''), 80)), '[^a-z0-9]', '', 'g');
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  if length(v_q) < 3 then return; end if;
  return query select f.* from public.phq_files f
    where position(v_q in lower(concat_ws(' ', f.name, f.title, f.notes, f.who))) > 0
       or (length(v_n) >= 4 and v_n ~ '[0-9]' and position(v_n in regexp_replace(lower(coalesce(f.name, '')), '[^a-z0-9]', '', 'g')) > 0)
    order by f.sort limit 200;
end $$;
revoke all on function public.phq_find(text) from public, anon;
grant execute on function public.phq_find(text) to authenticated;

-- ===== Version 3.15: change a PO after it is issued or sent, and keep track of what Foundation was sent =====
do $$ begin
  if not exists (select 1 from information_schema.columns where table_schema = 'public' and table_name = 'pos' and column_name = 'sent_amount') then
    alter table public.pos add column sent_amount numeric(14,2);
    -- Until now POs went to Foundation without their sales tax, so that is what Foundation has.
    update public.pos p set sent_amount = (select coalesce(round(sum(l.amount), 2), 0) from public.po_lines l where l.po_id = p.id and l.co_no = 0)
      where p.exported_at is not null and not p.imported;
  end if;
end $$;
alter table public.pos add column if not exists amount_log jsonb not null default '[]'::jsonb;

create or replace function public.po_amount(p_po uuid) returns numeric language sql stable security definer set search_path = public as $$
  select coalesce(round(sum(l.amount), 2), 0) + coalesce(round(sum(l.amount) filter (where l.taxable) * max(p.tax_pct) / 100, 2), 0)
  from public.pos p left join public.po_lines l on l.po_id = p.id and l.co_no = 0 where p.id = p_po
$$;
revoke all on function public.po_amount(uuid) from public, anon;

create or replace function public.po_revise(p_po uuid, p_row jsonb, p_lines jsonb) returns numeric
language plpgsql security definer set search_path = public as $$
declare v public.pos; v_old numeric; v_new numeric;
begin
  if not public.fc_is_admin() then raise exception 'Only admins can do this.'; end if;
  select * into v from public.pos where id = p_po for update;
  if v.id is null then raise exception 'That PO was not found.'; end if;
  if v.status not in ('issued', 'closed') then raise exception 'Only an issued or closed PO can be changed this way.'; end if;
  if not exists (select 1 from jsonb_array_elements(coalesce(p_lines, '[]'::jsonb)) x where coalesce(trim(x ->> 'description'), '') <> '') then raise exception 'Add at least one item with a description.'; end if;
  v_old := public.po_amount(p_po);
  delete from public.po_lines where po_id = p_po and co_no = 0;
  insert into public.po_lines (po_id, co_no, line_no, item_no, description, qty, um, unit_cost, amount, job_id, phase, cost_code, cost_class, taxable, gl_account)
  select p_po, 0, row_number() over (order by a.ord), nullif(trim(x.item_no), ''), x.description, coalesce(x.qty, 1), nullif(trim(x.um), ''),
         coalesce(x.unit_cost, 0), round(coalesce(x.amount, coalesce(x.qty, 1) * coalesce(x.unit_cost, 0)), 2),
         x.job_id, nullif(trim(x.phase), ''), nullif(trim(x.cost_code), ''), nullif(trim(x.cost_class), ''), coalesce(x.taxable, false), nullif(trim(x.gl_account), '')
  from jsonb_array_elements(p_lines) with ordinality as a(el, ord)
       cross join lateral jsonb_to_record(a.el)
         as x(item_no text, description text, qty numeric, um text, unit_cost numeric, amount numeric, job_id uuid, phase text, cost_code text, cost_class text, taxable boolean, gl_account text)
  where coalesce(trim(x.description), '') <> '';
  update public.pos set
    tax_pct = coalesce((p_row ->> 'tax_pct')::numeric, 0), retainage_pct = coalesce((p_row ->> 'retainage_pct')::numeric, 0),
    po_date = coalesce((p_row ->> 'po_date')::date, po_date), delivery_date = (p_row ->> 'delivery_date')::date,
    description = p_row ->> 'description', ship_to = p_row ->> 'ship_to', instructions = p_row ->> 'instructions', terms = p_row ->> 'terms',
    vendor_id = case when v.exported_at is null then coalesce((p_row ->> 'vendor_id')::uuid, vendor_id) else vendor_id end,
    job_id = case when v.exported_at is null then (p_row ->> 'job_id')::uuid else job_id end
  where id = p_po;
  v_new := public.po_amount(p_po);
  update public.pos set
    sent_amount = case when v.exported_at is not null then coalesce(sent_amount, v_old) end,
    amount_log = amount_log || jsonb_build_object('at', now(), 'by', coalesce(auth.jwt() ->> 'email', ''), 'from', v_old, 'to', v_new)
  where id = p_po;
  return v_new;
end $$;
revoke all on function public.po_revise(uuid, jsonb, jsonb) from public, anon;
grant execute on function public.po_revise(uuid, jsonb, jsonb) to authenticated;

-- Lets the app check this script has been run (bump when the script changes)
create or replace function public.fc_schema_version() returns int language sql immutable as $$ select 58 $$;
grant execute on function public.fc_schema_version() to authenticated;

-- Done. Go back to FaceClock and connect.
