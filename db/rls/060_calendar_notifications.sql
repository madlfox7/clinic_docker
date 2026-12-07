-- ==========================================================================
-- 060 - Calendar names and email notifications
-- calendar_patient_email, calendar_patient_name, appointment_notice,
-- own_email_notifications, set_own_email_notifications. REVOKE in 080, GRANT in 120.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

CREATE OR REPLACE FUNCTION public.calendar_patient_email(
  target_patient_id integer,
  target_doctor_id integer
)
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  actor_role text := current_setting('role', true);
  patient_email text;
BEGIN
  IF target_patient_id IS NULL OR target_doctor_id IS NULL THEN
    RETURN NULL;
  END IF;

  IF actor_role = 'app_registrar' THEN
    SELECT u.email INTO patient_email
    FROM public.users AS u
    WHERE u.id = target_patient_id AND u.role = 'patient';
    RETURN patient_email;
  END IF;

  IF actor_role = 'app_doctor'
     AND EXISTS (
       SELECT 1
       FROM public.doctors AS d
       WHERE d.id = target_doctor_id AND d.user_id = actor_id
     ) THEN
    SELECT dp.email INTO patient_email
    FROM public.doctor_visit_patients(actor_id) AS dp
    WHERE dp.id = target_patient_id;
  END IF;

  RETURN patient_email;
END;
$function$;

-- Same rule as calendar_patient_email, for the patient's name.
CREATE OR REPLACE FUNCTION public.calendar_patient_name(
  target_patient_id integer,
  target_doctor_id integer
)
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  actor_role text := current_setting('role', true);
  patient_name text;
BEGIN
  IF target_patient_id IS NULL OR target_doctor_id IS NULL THEN
    RETURN NULL;
  END IF;

  IF actor_role = 'app_registrar' THEN
    SELECT pp.full_name INTO patient_name
    FROM public.patient_profiles AS pp
    JOIN public.users AS u ON u.id = pp.user_id
    WHERE pp.user_id = target_patient_id AND u.role = 'patient';
    RETURN patient_name;
  END IF;

  IF actor_role = 'app_doctor'
     AND EXISTS (
       SELECT 1
       FROM public.doctors AS d
       WHERE d.id = target_doctor_id AND d.user_id = actor_id
     ) THEN
    SELECT dp.full_name INTO patient_name
    FROM public.doctor_visit_patients(actor_id) AS dp
    WHERE dp.id = target_patient_id;
  END IF;

  RETURN patient_name;
END;
$function$;

DROP FUNCTION IF EXISTS public.appointment_notice(integer);
CREATE OR REPLACE FUNCTION public.appointment_notice(target_appointment_id integer)
RETURNS TABLE (
  patient_email text,
  doctor_email text,
  doctor_name text,
  service_name text,
  starts_at timestamp,
  ends_at timestamp,
  patient_notifications boolean,
  doctor_notifications boolean
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  actor_role text := current_setting('role', true);
BEGIN
  IF target_appointment_id IS NULL OR actor_id IS NULL THEN
    RETURN;
  END IF;
  IF actor_role NOT IN ('app_patient', 'app_registrar', 'app_admin') THEN
    RETURN;
  END IF;

  RETURN QUERY
  SELECT
    patient.email,
    doctor_user.email,
    d.full_name,
    svc.name,
    s.starts_at,
    s.starts_at + make_interval(mins => s.duration_minutes),
    patient.email_notifications,
    COALESCE(doctor_user.email_notifications, FALSE)
  FROM public.appointments AS a
  JOIN public.slots AS s ON s.id = a.slot_id
  JOIN public.users AS patient ON patient.id = a.patient_user_id
  JOIN public.doctors AS d ON d.id = s.doctor_id
  LEFT JOIN public.users AS doctor_user
    ON doctor_user.id = d.user_id AND doctor_user.role = 'doctor'
  JOIN public.services AS svc ON svc.id = s.service_id
  WHERE a.id = target_appointment_id
    AND (
      actor_role IN ('app_registrar', 'app_admin')
      OR (actor_role = 'app_patient' AND a.patient_user_id = actor_id)
    );
END;
$function$;

CREATE OR REPLACE FUNCTION public.own_email_notifications()
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  actor_role text := current_setting('role', true);
  enabled boolean;
BEGIN
  IF actor_id IS NULL
     OR actor_role NOT IN ('app_patient', 'app_doctor', 'app_registrar', 'app_admin') THEN
    RETURN NULL;
  END IF;
  SELECT u.email_notifications INTO enabled
  FROM public.users AS u
  WHERE u.id = actor_id;
  RETURN enabled;
END;
$function$;

CREATE OR REPLACE FUNCTION public.set_own_email_notifications(enabled boolean)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  actor_role text := current_setting('role', true);
  stored boolean;
BEGIN
  IF enabled IS NULL
     OR actor_id IS NULL
     OR actor_role NOT IN ('app_patient', 'app_doctor', 'app_registrar', 'app_admin') THEN
    RETURN NULL;
  END IF;
  UPDATE public.users
  SET email_notifications = enabled
  WHERE id = actor_id
  RETURNING email_notifications INTO stored;
  RETURN stored;
END;
$function$;
