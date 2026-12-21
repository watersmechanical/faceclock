-- =====================================================================
-- FaceClock: e-signed employee forms (W-4, G-4, I-9 Section 1, direct deposit, info change,
--           employee handbook acknowledgment) and document uploads (photos of ID and other papers)
-- Run this in Supabase > SQL Editor AFTER faceclock-setup.sql (version 7 or later).
-- Safe to run again: it never deletes your data.
--
-- Security design:
--   * Employees can only SUBMIT forms (through web_submit_form, after the same
--     last-4-of-SSN + PIN check and lockout used by the time-off page).
--     There is no way for an employee, or anyone on the internet, to read forms back.
--   * Only admins (fc_is_admin) who signed in WITH two-step verification (an
--     authenticator app code, Supabase "aal2") can read, mark entered, or delete forms.
--     Your admin password alone is not enough to open them.
--   * Delete forms after they are entered in payroll and printed for the file,
--     so full SSNs and bank numbers don't sit in the database longer than needed.
-- =====================================================================

create table if not exists public.employee_forms (
  id            uuid primary key default gen_random_uuid(),
  employee_id   uuid not null references public.employees(id) on delete cascade,
  kind          text not null check (kind in ('w4','g4','i9','direct_deposit','info_change','documents','handbook')),
  data          jsonb not null,
  signed_name   text not null,
  signature     text not null,            -- PNG data URL of the finger signature
  attachment    text,                     -- optional JPEG data URL (voided check photo)
  signed_at     timestamptz not null default now(),
  user_agent    text,
  status        text not null default 'new' check (status in ('new','entered')),
  entered_at    timestamptz,
  entered_by    uuid references auth.users(id) on delete set null
);
alter table public.employee_forms drop constraint if exists employee_forms_kind_check;
alter table public.employee_forms add constraint employee_forms_kind_check check (kind in ('w4','g4','i9','direct_deposit','info_change','documents','handbook'));
create index if not exists employee_forms_new on public.employee_forms (status, signed_at desc);

alter table public.employee_forms enable row level security;
revoke all on public.employee_forms from anon;
grant select, update, delete on public.employee_forms to authenticated;   -- admins only, via the policy below
drop policy if exists fc_admin_all on public.employee_forms;
create policy fc_admin_all on public.employee_forms for all to authenticated
  using (public.fc_is_admin() and coalesce(auth.jwt() ->> 'aal', '') = 'aal2')
  with check (public.fc_is_admin() and coalesce(auth.jwt() ->> 'aal', '') = 'aal2');
alter table public.employee_forms add column if not exists attachment text;
alter table public.employee_forms add column if not exists attachments jsonb;   -- document photos: array of {label, image}

-- Sign-in check for the forms page. Returns the employee's name only.
create or replace function public.web_forms_login(p_emp_code text, p_pin text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare c record; v_name text;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  select name into v_name from public.employees where id = c.emp;
  return jsonb_build_object('name', v_name);
end $$;

-- Submit a signed form. Never returns stored data.
drop function if exists public.web_submit_form(text, text, text, jsonb, text, text, text);
drop function if exists public.web_submit_form(text, text, text, jsonb, text, text, text, text);
create or replace function public.web_submit_form(p_emp_code text, p_pin text, p_kind text, p_data jsonb,
                                                   p_signed_name text, p_signature text, p_user_agent text,
                                                   p_attachment text default null, p_attachments jsonb default null)
returns jsonb language plpgsql security definer set search_path = public as $$
declare c record; v_name text; v_item jsonb;
begin
  select * into c from public.web_check_employee(p_emp_code, p_pin);
  if c.err is not null then return jsonb_build_object('error', c.err); end if;
  if p_kind is null or p_kind not in ('w4','g4','i9','direct_deposit','info_change','documents','handbook') then
    return jsonb_build_object('error', 'Pick a form.'); end if;
  if p_data is null or jsonb_typeof(p_data) <> 'object' or length(p_data::text) > 20000 then
    return jsonb_build_object('error', 'The form could not be read. Try again.'); end if;
  if length(trim(coalesce(p_signed_name, ''))) < 2 then
    return jsonb_build_object('error', 'Type your full name to sign.'); end if;
  if p_signature is null or p_signature !~ '^data:image/png;base64,' or length(p_signature) > 300000 then
    return jsonb_build_object('error', 'Sign with your finger in the box.'); end if;
  if p_attachment is not null and (p_attachment !~ '^data:image/jpeg;base64,' or length(p_attachment) > 2000000) then
    return jsonb_build_object('error', 'The photo could not be read. Try a different photo.'); end if;
  if p_kind = 'documents' then
    if p_attachments is null or jsonb_typeof(p_attachments) <> 'array' or jsonb_array_length(p_attachments) < 1
       or jsonb_array_length(p_attachments) > 8 or length(p_attachments::text) > 8000000 then
      return jsonb_build_object('error', 'Add 1 to 8 photos, and try smaller photos if it still fails.'); end if;
    for v_item in select * from jsonb_array_elements(p_attachments) loop
      if jsonb_typeof(v_item) <> 'object' or coalesce(v_item ->> 'image', '') !~ '^data:image/jpeg;base64,'
         or length(v_item ->> 'image') > 2000000 or length(coalesce(v_item ->> 'label', '')) > 100 then
        return jsonb_build_object('error', 'A photo could not be read. Try a different photo.'); end if;
    end loop;
  end if;
  if (select count(*) from public.employee_forms where employee_id = c.emp and signed_at > now() - interval '1 day') >= 10 then
    return jsonb_build_object('error', 'Too many forms today. Call the office.'); end if;
  insert into public.employee_forms (employee_id, kind, data, signed_name, signature, user_agent, attachment, attachments)
  values (c.emp, p_kind, p_data, left(trim(p_signed_name), 120), p_signature, left(coalesce(p_user_agent, ''), 300),
          case when p_kind = 'direct_deposit' then p_attachment end,
          case when p_kind = 'documents' then p_attachments end);
  select name into v_name from public.employees where id = c.emp;
  return jsonb_build_object('name', v_name);
end $$;

revoke all on function public.web_forms_login(text, text) from public;
revoke all on function public.web_submit_form(text, text, text, jsonb, text, text, text, text, jsonb) from public;
grant execute on function public.web_forms_login(text, text) to anon, authenticated;
grant execute on function public.web_submit_form(text, text, text, jsonb, text, text, text, text, jsonb) to anon, authenticated;

-- Lets the forms admin page check this script has been run.
create or replace function public.fc_forms_version() returns int language sql immutable as $$ select 3 $$;
grant execute on function public.fc_forms_version() to authenticated;

-- Done.
