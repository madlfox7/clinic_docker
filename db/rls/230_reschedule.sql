-- ==========================================================================
-- 230 - Reschedule
-- appointment_has_medical_records, record_appointment_reschedule (advisory lock),
-- own_reschedules_last_day.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

-- Reschedule: a normal patient/registrar transaction; these two only check records and journal it.

-- Does a visit have notes or prescriptions (text not read); patient: own visits only.
CREATE OR REPLACE FUNCTION public.appointment_has_medical_records(appt_id integer)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  actor_role text;
BEGIN
  SELECT u.role INTO actor_role
  FROM public.users AS u
  WHERE u.id = actor_id AND NOT u.blocked;

  IF actor_role IS NULL
     OR actor_role NOT IN ('patient', 'registrar')
     OR current_setting('role', true) IS DISTINCT FROM ('app_' || actor_role) THEN
    RAISE EXCEPTION 'invalid context' USING ERRCODE = '42501';
  END IF;
  IF actor_role = 'patient' AND NOT EXISTS (
       SELECT 1 FROM public.appointments AS a
       WHERE a.id = appt_id AND a.patient_user_id = actor_id
     ) THEN
    RAISE EXCEPTION 'invalid context' USING ERRCODE = '42501';
  END IF;

  RETURN EXISTS (SELECT 1 FROM public.visit_notes WHERE appointment_id = appt_id)
      OR EXISTS (SELECT 1 FROM public.prescriptions WHERE appointment_id = appt_id);
END;
$function$;

REVOKE ALL ON FUNCTION public.appointment_has_medical_records(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.appointment_has_medical_records(integer)
  TO app_patient, app_registrar;

-- The appointment.reschedule event; re-checks the pair, a wrong one raises 42501.
CREATE OR REPLACE FUNCTION public.record_appointment_reschedule(old_id integer, new_id integer)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  actor_role text;
  old_row record;
  new_row record;
BEGIN
  SELECT u.role INTO actor_role
  FROM public.users AS u
  WHERE u.id = actor_id AND NOT u.blocked;

  IF actor_role IS NULL
     OR actor_role NOT IN ('patient', 'registrar')
     OR current_setting('role', true) IS DISTINCT FROM ('app_' || actor_role)
     OR old_id IS NULL OR new_id IS NULL
     OR new_id <= old_id THEN
    RAISE EXCEPTION 'invalid reschedule context' USING ERRCODE = '42501';
  END IF;

  -- row_xmin: both rows must be written by this very transaction (the
  -- cancel of the old visit and the insert of the new one), so a pair made
  -- by hand in earlier transactions cannot be reported as a move.
  SELECT a.patient_user_id, a.doctor_id, a.slot_id, a.status, s.service_id,
         a.xmin AS row_xmin
  INTO old_row
  FROM public.appointments AS a
  JOIN public.slots AS s ON s.id = a.slot_id
  WHERE a.id = old_id;
  SELECT a.patient_user_id, a.doctor_id, a.slot_id, a.status, s.service_id,
         a.xmin AS row_xmin
  INTO new_row
  FROM public.appointments AS a
  JOIN public.slots AS s ON s.id = a.slot_id
  WHERE a.id = new_id;

  IF old_row.patient_user_id IS NULL
     OR new_row.patient_user_id IS NULL
     OR old_row.status IS DISTINCT FROM 'cancelled'
     OR new_row.status IS DISTINCT FROM 'scheduled'
     OR old_row.patient_user_id <> new_row.patient_user_id
     OR old_row.doctor_id <> new_row.doctor_id
     OR old_row.service_id <> new_row.service_id
     OR old_row.slot_id = new_row.slot_id
     OR old_row.row_xmin IS DISTINCT FROM pg_current_xact_id()::xid
     OR new_row.row_xmin IS DISTINCT FROM pg_current_xact_id()::xid
     OR (actor_role = 'patient' AND (
          old_row.patient_user_id <> actor_id
          OR NOT public.current_patient_is_active()))
     OR (actor_role = 'registrar' AND NOT EXISTS (
          SELECT 1 FROM public.users AS p
          WHERE p.id = new_row.patient_user_id
            AND p.role = 'patient'
            AND NOT p.blocked)) THEN
    RAISE EXCEPTION 'reschedule pair is not allowed' USING ERRCODE = '42501';
  END IF;

  -- Daily patient limit (RESCHEDULE_DAILY_LIMIT in routes_booking.py), counted
  -- under the patient's two-key lock (1, patient id), the same key the app
  -- takes for booking and rescheduling; the lock is re-entrant in a session.
  PERFORM pg_advisory_xact_lock(1::int, old_row.patient_user_id::int);
  IF actor_role = 'patient' AND (
       SELECT count(*) FROM public.audit_events
       WHERE action = 'appointment.reschedule'
         AND actor_user_id = actor_id
         AND created_at > CURRENT_TIMESTAMP - INTERVAL '24 hours'
     ) >= 3 THEN
    RAISE EXCEPTION 'reschedule limit reached' USING ERRCODE = '42501';
  END IF;

  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id, old_value, new_value
  )
  VALUES (
    actor_id, actor_role, 'appointment.reschedule', 'appointment', new_id,
    old_id, new_id
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.record_appointment_reschedule(integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.record_appointment_reschedule(integer, integer)
  TO app_patient, app_registrar;

-- How many moves the signed-in patient made in the last 24 hours.
CREATE OR REPLACE FUNCTION public.own_reschedules_last_day()
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
BEGIN
  IF current_setting('role', true) IS DISTINCT FROM 'app_patient' OR actor_id IS NULL THEN
    RAISE EXCEPTION 'invalid context' USING ERRCODE = '42501';
  END IF;
  RETURN (SELECT count(*) FROM public.audit_events
          WHERE action = 'appointment.reschedule'
            AND actor_user_id = actor_id
            AND created_at > CURRENT_TIMESTAMP - INTERVAL '24 hours');
END;
$function$;
REVOKE ALL ON FUNCTION public.own_reschedules_last_day() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.own_reschedules_last_day() TO app_patient;
