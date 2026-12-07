-- ==========================================================================
-- 140 - RLS policies: appointments
-- Drops legacy policies; patient_change_cutoff; patient/doctor/registrar/admin policies.
-- NOTE: appointments_registrar_update is replaced again in 170 (final version there).
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

DROP POLICY IF EXISTS patient_appointments ON public.appointments;
DROP POLICY IF EXISTS doctor_appointments ON public.appointments;
-- Patient change cutoff: clinic local time + deadline; no settings row -> fail closed.
CREATE OR REPLACE FUNCTION public.patient_change_cutoff()
RETURNS timestamp
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT (CURRENT_TIMESTAMP AT TIME ZONE 'Asia/Yerevan')
         + make_interval(hours => cs.patient_change_deadline_hours)
  FROM public.clinic_settings AS cs
  WHERE cs.id = 1
$function$;
REVOKE ALL ON FUNCTION public.patient_change_cutoff() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.patient_change_cutoff()
  TO app_patient, app_registrar, app_admin;

DROP POLICY IF EXISTS registrar_appointments ON public.appointments;
DROP POLICY IF EXISTS admin_appointments ON public.appointments;
DROP POLICY IF EXISTS admin_cancel ON public.appointments;
DROP POLICY IF EXISTS appointments_patient ON public.appointments;
DROP POLICY IF EXISTS appointments_doctor ON public.appointments;
DROP POLICY IF EXISTS appointments_registrar ON public.appointments;
DROP POLICY IF EXISTS appointments_admin_cancel ON public.appointments;
DROP POLICY IF EXISTS appointments_admin_update ON public.appointments;
DROP POLICY IF EXISTS appointments_admin_delete ON public.appointments;
DROP POLICY IF EXISTS appointments_patient_select ON public.appointments;
DROP POLICY IF EXISTS appointments_patient_insert ON public.appointments;
DROP POLICY IF EXISTS appointments_patient_update ON public.appointments;
DROP POLICY IF EXISTS appointments_registrar_select ON public.appointments;
DROP POLICY IF EXISTS appointments_registrar_insert ON public.appointments;
DROP POLICY IF EXISTS appointments_registrar_update ON public.appointments;

CREATE POLICY appointments_patient_select ON public.appointments
  FOR SELECT TO app_patient
  USING (
    patient_user_id = current_setting('app.user_id', true)::int
    AND public.current_patient_is_active()
  );

CREATE POLICY appointments_patient_insert ON public.appointments
  FOR INSERT TO app_patient
  WITH CHECK (
    patient_user_id = current_setting('app.user_id', true)::int
    AND status = 'scheduled'
    AND public.current_patient_is_active()
    AND public.is_valid_free_slot(
      slot_id, doctor_id, starts_at, ends_at, reserved_ends_at
    )
  );

CREATE POLICY appointments_patient_update ON public.appointments
  FOR UPDATE TO app_patient
  USING (
    patient_user_id = current_setting('app.user_id', true)::int
    AND status = 'scheduled'
    -- Patients cancel or move only before the deadline (this filters FOR UPDATE too).
    AND starts_at > public.patient_change_cutoff()
    AND public.current_patient_is_active()
  )
  WITH CHECK (
    patient_user_id = current_setting('app.user_id', true)::int
    AND status = 'cancelled'
    AND public.current_patient_is_active()
  );

CREATE POLICY appointments_doctor ON public.appointments
  FOR SELECT TO app_doctor
  USING (
    doctor_id IN (
      SELECT id
      FROM public.doctors
      WHERE user_id = current_setting('app.user_id', true)::int
    )
  );

CREATE POLICY appointments_registrar_select ON public.appointments
  FOR SELECT TO app_registrar
  USING (true);

CREATE POLICY appointments_registrar_insert ON public.appointments
  FOR INSERT TO app_registrar
  WITH CHECK (
    public.doctor_is_active(doctor_id)
    AND public.is_valid_free_slot(
      slot_id, doctor_id, starts_at, ends_at, reserved_ends_at
    )
    AND
    EXISTS (
      SELECT 1
      FROM public.users AS u
      WHERE u.id = patient_user_id
        AND u.role = 'patient'
        AND NOT u.blocked
    )
  );

CREATE POLICY appointments_registrar_update ON public.appointments
  FOR UPDATE TO app_registrar
  USING (true)
  WITH CHECK (true);

CREATE POLICY appointments_admin_cancel ON public.appointments
  FOR SELECT TO app_admin
  USING (true);

CREATE POLICY appointments_admin_update ON public.appointments
  FOR UPDATE TO app_admin
  USING (status = 'scheduled' AND starts_at > CURRENT_TIMESTAMP)
  WITH CHECK (status = 'cancelled');
CREATE POLICY appointments_admin_delete ON public.appointments
  FOR DELETE TO app_admin
  USING (status = 'cancelled');
