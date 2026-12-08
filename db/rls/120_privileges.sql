-- ==========================================================================
-- 120 - Privileges: functions, tables, columns, sequences
-- EXECUTE grants for 030-110; USAGE on schema; table/column grants per app_* role;
-- users/medical/audit revokes; clinic_auditor read-only journal. Order inside matters.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

REVOKE ALL ON FUNCTION public.request_password_reset(text, text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.password_reset_token_status(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.password_reset_account_email(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.consume_password_reset(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.revoke_patient_password_reset(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.request_password_reset(text, text, boolean) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.password_reset_token_status(text) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.password_reset_account_email(text) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.consume_password_reset(text, text, text) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.revoke_patient_password_reset(text) TO clinic_api;
REVOKE ALL ON TABLE public.password_reset_tokens, public.password_reset_attempts
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
REVOKE ALL ON SEQUENCE public.password_reset_tokens_id_seq
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
GRANT EXECUTE ON FUNCTION public.authenticate_user(text, text, text) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.bootstrap_seed_admin(text, text) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.bootstrap_seed_user(text, text, text) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.calendar_patient_email(integer, integer)
  TO app_doctor, app_registrar;
GRANT EXECUTE ON FUNCTION public.calendar_patient_name(integer, integer)
  TO app_doctor, app_registrar;
GRANT EXECUTE ON FUNCTION public.appointment_notice(integer)
  TO app_patient, app_registrar, app_admin;
GRANT EXECUTE ON FUNCTION public.own_email_notifications()
  TO app_patient, app_doctor, app_registrar, app_admin;
GRANT EXECUTE ON FUNCTION public.set_own_email_notifications(boolean)
  TO app_patient, app_doctor, app_registrar, app_admin;
GRANT EXECUTE ON FUNCTION public.change_own_patient_password(text, text, text)
  TO app_patient, app_doctor, app_registrar, app_admin;

GRANT USAGE ON SCHEMA public
  TO app_guest, app_patient, app_doctor, app_registrar, app_admin;

GRANT SELECT ON public.doctors TO app_guest, app_patient, app_doctor, app_registrar, app_admin;
GRANT SELECT ON public.services
  TO app_guest, app_patient, app_doctor, app_registrar, app_admin;
GRANT INSERT, UPDATE, DELETE ON public.services TO app_admin;
GRANT USAGE, SELECT ON SEQUENCE public.services_id_seq TO app_admin;
GRANT SELECT ON public.doctor_services
  TO app_patient, app_doctor, app_registrar, app_admin;
GRANT INSERT, DELETE ON public.doctor_services TO app_admin;
GRANT INSERT (user_id, full_name, specialty, experience_years),
  UPDATE (full_name, specialty, experience_years)
  ON public.doctors TO app_admin;
GRANT USAGE, SELECT ON SEQUENCE public.doctors_id_seq TO app_admin;
GRANT SELECT ON public.clinic_settings
  TO app_guest, app_patient, app_doctor, app_registrar, app_admin;
GRANT UPDATE (address, phone) ON public.clinic_settings TO app_admin;
-- Registration goes only through register_patient (SECURITY DEFINER); the
-- guest role has no INSERT on users and no use of its sequence.
REVOKE INSERT ON public.users FROM app_guest;
REVOKE USAGE, SELECT ON SEQUENCE public.users_id_seq FROM app_guest;
GRANT SELECT ON public.slots, public.work_hours, public.time_off, public.holidays
  TO app_patient, app_registrar;
GRANT SELECT ON public.slots TO app_doctor, app_admin;
GRANT SELECT ON public.work_hours, public.time_off, public.holidays TO app_doctor;

GRANT SELECT, UPDATE (status) ON public.appointments TO app_patient, app_registrar;
GRANT INSERT (
  slot_id, patient_user_id, doctor_id, starts_at, ends_at, reserved_ends_at
)
  ON public.appointments TO app_patient, app_registrar;
GRANT SELECT ON public.appointments TO app_doctor, app_admin;
GRANT UPDATE (status), DELETE ON public.appointments TO app_admin;
GRANT UPDATE (status) ON public.appointments TO app_doctor;
GRANT USAGE, SELECT ON SEQUENCE public.appointments_id_seq TO app_patient, app_registrar;

GRANT SELECT ON public.visit_notes, public.prescriptions TO app_patient;
GRANT SELECT, INSERT, UPDATE ON public.visit_notes, public.prescriptions TO app_doctor;
GRANT USAGE, SELECT ON SEQUENCE public.visit_notes_id_seq, public.prescriptions_id_seq
  TO app_doctor;
GRANT SELECT, INSERT ON public.time_off_requests TO app_doctor;
GRANT USAGE, SELECT ON SEQUENCE public.time_off_requests_id_seq TO app_doctor;

GRANT SELECT (id, email, role, blocked) ON public.users TO app_registrar;
GRANT SELECT (id, email, role, blocked) ON public.users TO app_admin;
REVOKE INSERT ON public.users FROM app_admin;
REVOKE UPDATE (email, password_hash, role) ON public.users
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
GRANT UPDATE (blocked) ON public.users TO app_admin;
REVOKE ALL ON TABLE public.visit_notes, public.prescriptions
  FROM app_admin, app_registrar;
REVOKE ALL ON FUNCTION public.admin_invite_staff(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.admin_invite_doctor(text, text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.discard_undelivered_invite(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.request_email_change(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.confirm_email_change(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.revoke_email_change(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admin_invite_staff(text, text, text) TO app_admin;
GRANT EXECUTE ON FUNCTION public.admin_invite_doctor(text, text, text, integer) TO app_admin;
GRANT EXECUTE ON FUNCTION public.discard_undelivered_invite(text) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.request_email_change(text)
  TO app_patient, app_doctor, app_registrar, app_admin;
GRANT EXECUTE ON FUNCTION public.confirm_email_change(text) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.revoke_email_change(text, text) TO clinic_api;
REVOKE ALL ON TABLE public.email_change_requests, public.email_change_attempts
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
REVOKE ALL ON SEQUENCE public.email_change_attempts_id_seq
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
GRANT USAGE, SELECT ON SEQUENCE public.users_id_seq TO app_admin;
GRANT SELECT ON public.audit_events TO app_admin;
-- The journal and its chain head are written only by the DEFINER functions and
-- the chain trigger (owner clinic); nobody else may write or alter them.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES ON public.audit_events
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
REVOKE ALL ON TABLE public.audit_chain_head
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
REVOKE ALL ON FUNCTION public.audit_chain_before_insert() FROM PUBLIC;
-- clinic_auditor (audit_anchor, verify_audit): SELECT on the journal and the
-- head only; roles.sql has already revoked every other table and sequence.
GRANT SELECT ON public.audit_events, public.audit_chain_head TO clinic_auditor;
GRANT SELECT ON public.time_off_requests TO app_admin;
GRANT UPDATE (status, decided_by, decided_at)
  ON public.time_off_requests TO app_admin;

GRANT SELECT ON public.work_hours, public.time_off, public.holidays TO app_admin;
GRANT INSERT, UPDATE ON public.work_hours TO app_admin;
GRANT INSERT ON public.time_off TO app_admin;
GRANT INSERT, UPDATE ON public.holidays TO app_admin;
GRANT INSERT (
  doctor_id, service_id, starts_at, ends_at,
  duration_minutes, buffer_minutes
), DELETE
  ON public.slots TO app_admin;
GRANT USAGE, SELECT ON SEQUENCE public.slots_id_seq, public.work_hours_id_seq,
  public.time_off_id_seq TO app_admin;
