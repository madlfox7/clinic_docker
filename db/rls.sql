-- ==========================================================================
-- Row-level security, privileges and SECURITY DEFINER functions.
-- migrate runs this file with psql after init.sql and roles.sql on every start;
-- every statement is idempotent. The parts in rls/ run in exactly this order
-- inside ONE transaction: an error in any part rolls back all of them.
-- Do not reorder: later parts replace objects created by earlier ones
-- (e.g. appointments_registrar_update: 140, then the final version in 170).
-- ==========================================================================

BEGIN;

\ir rls/010_access_helpers.sql

\ir rls/020_audit_functions.sql

\ir rls/030_password_reset.sql

\ir rls/040_authenticate_user.sql

\ir rls/050_seed_bootstrap.sql

\ir rls/060_calendar_notifications.sql

\ir rls/070_change_own_password.sql

\ir rls/080_grants_core_and_admin_reset.sql

\ir rls/090_email_change_requests.sql

\ir rls/100_staff_invites.sql

\ir rls/110_email_change.sql

\ir rls/120_privileges.sql

\ir rls/130_email_normalization.sql

\ir rls/140_policies_appointments.sql

\ir rls/150_policies_medical_records.sql

\ir rls/160_policies_schedule_reference.sql

\ir rls/170_enable_rls.sql

\ir rls/180_sessions_settings.sql

\ir rls/190_field_encryption.sql

\ir rls/200_patient_profiles.sql

\ir rls/210_registration.sql

\ir rls/220_email_verification.sql

\ir rls/230_reschedule.sql

COMMIT;

