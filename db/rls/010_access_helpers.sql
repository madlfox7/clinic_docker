-- ==========================================================================
-- 010 - Access helpers used by the policies
-- users.email_notifications column; is_own_patient, doctor_can_view/write_medical_record,
-- doctor_patients, doctor_visit_patients, current_patient_is_active, scheduled_slot_is_taken,
-- doctor_is_active, is_valid_free_slot; keep_one_active_admin trigger on users.
-- Grants: inline for the first four, the rest in 080.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS email_notifications BOOLEAN NOT NULL DEFAULT TRUE;

CREATE OR REPLACE FUNCTION public.is_own_patient(doc_id int, pat_id int)
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public
AS $function$
  SELECT EXISTS (
    SELECT 1
    FROM public.appointments AS a
    WHERE a.doctor_id = doc_id
      AND a.patient_user_id = pat_id
      AND a.status IN ('scheduled', 'completed')
      AND a.starts_at > CURRENT_TIMESTAMP - INTERVAL '12 months'
  );
$function$;

REVOKE ALL ON FUNCTION public.is_own_patient(integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_own_patient(integer, integer) TO app_doctor;

CREATE OR REPLACE FUNCTION public.doctor_can_view_medical_record(
  target_appointment_id int,
  target_doctor_id int,
  target_patient_user_id int
)
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public
AS $function$
  SELECT EXISTS (
    SELECT 1
    FROM public.appointments AS a
    WHERE a.id = target_appointment_id
      AND a.doctor_id = target_doctor_id
      AND a.patient_user_id = target_patient_user_id
      AND a.status IN ('scheduled', 'completed', 'cancelled')
      AND a.starts_at > CURRENT_TIMESTAMP - INTERVAL '12 months'
  );
$function$;

REVOKE ALL ON FUNCTION public.doctor_can_view_medical_record(integer, integer, integer)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.doctor_can_view_medical_record(integer, integer, integer)
  TO app_doctor;

CREATE OR REPLACE FUNCTION public.doctor_patients(doc_user_id int)
RETURNS TABLE (id int, email text, blocked boolean)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT u.id, u.email, u.blocked
  FROM public.users AS u 
  JOIN public.doctors AS d ON d.user_id = doc_user_id
  WHERE doc_user_id = NULLIF(current_setting('app.user_id', true), '')::int
    AND EXISTS (
      SELECT 1
      FROM public.appointments AS a
      WHERE a.doctor_id = d.id
        AND a.patient_user_id = u.id
        AND a.status IN ('scheduled', 'completed')
        AND a.starts_at > CURRENT_TIMESTAMP - INTERVAL '12 months'
    );
$function$;

REVOKE ALL ON FUNCTION public.doctor_patients(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.doctor_patients(integer) TO app_doctor;

-- Doctor sees patient names/phones only on own visits (no grant on patient_profiles).
DROP FUNCTION IF EXISTS public.doctor_visit_patients(integer);
CREATE FUNCTION public.doctor_visit_patients(doc_user_id int)
RETURNS TABLE (id int, email text, blocked boolean, full_name text, phone text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT u.id, u.email, u.blocked, pp.full_name, pp.phone
  FROM public.users AS u 
  JOIN public.doctors AS d ON d.user_id = doc_user_id
  LEFT JOIN public.patient_profiles AS pp ON pp.user_id = u.id
  WHERE doc_user_id = NULLIF(current_setting('app.user_id', true), '')::int
    AND EXISTS (
      SELECT 1
      FROM public.appointments AS a
      WHERE a.doctor_id = d.id
        AND a.patient_user_id = u.id
        AND a.status IN ('scheduled', 'completed', 'cancelled')
        AND a.starts_at > CURRENT_TIMESTAMP - INTERVAL '12 months'
    );
$function$;

REVOKE ALL ON FUNCTION public.doctor_visit_patients(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.doctor_visit_patients(integer) TO app_doctor;

CREATE OR REPLACE FUNCTION public.current_patient_is_active()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT EXISTS (
    SELECT 1
    FROM public.users AS u
    WHERE u.id = NULLIF(current_setting('app.user_id', true), '')::int
      AND u.role = 'patient'
      AND NOT u.blocked
  );
$function$;

CREATE OR REPLACE FUNCTION public.scheduled_slot_is_taken(target_slot_id int)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT EXISTS (
    SELECT 1
    FROM public.slots AS s
    JOIN public.appointments AS a
      ON a.doctor_id = s.doctor_id
     AND a.starts_at < s.ends_at
     AND a.reserved_ends_at > s.starts_at
    WHERE s.id = target_slot_id
      AND a.status IN ('scheduled', 'completed')
  );
$function$;

CREATE OR REPLACE FUNCTION public.doctor_is_active(target_doctor_id int)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT EXISTS (
    SELECT 1
    FROM public.doctors AS d
    JOIN public.users AS u ON u.id = d.user_id
    WHERE d.id = target_doctor_id
      AND u.role = 'doctor'
      AND NOT u.blocked
  );
$function$;

CREATE OR REPLACE FUNCTION public.is_valid_free_slot(
  target_slot_id int,
  target_doctor_id int,
  target_starts_at timestamp,
  target_visit_ends_at timestamp,
  target_reserved_ends_at timestamp
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT EXISTS (
    SELECT 1
    FROM public.slots AS s
    WHERE s.id = target_slot_id
      AND s.doctor_id = target_doctor_id
      AND s.starts_at = target_starts_at
      AND s.starts_at + make_interval(mins => s.duration_minutes)
          = target_visit_ends_at
      AND s.ends_at = target_reserved_ends_at
      AND s.starts_at > CURRENT_TIMESTAMP
      AND public.doctor_is_active(target_doctor_id)
      AND EXISTS (
        SELECT 1
        FROM public.doctor_services AS ds
        WHERE ds.doctor_id = s.doctor_id
          AND ds.service_id = s.service_id
      )
      AND EXISTS (
        SELECT 1
        FROM public.services AS svc
        WHERE svc.id = s.service_id
          AND svc.active
      )
      AND NOT EXISTS (
        SELECT 1
        FROM public.appointments AS a
        WHERE a.doctor_id = s.doctor_id
          AND a.starts_at < s.ends_at
          AND a.reserved_ends_at > s.starts_at
          AND a.status IN ('scheduled', 'completed')
      )
      AND NOT EXISTS (
        SELECT 1
        FROM public.time_off AS t
        WHERE t.doctor_id = s.doctor_id
          AND s.starts_at::date BETWEEN t.starts_on AND t.ends_on
      )
      AND NOT EXISTS (
        SELECT 1
        FROM public.holidays AS h
        WHERE h.day = s.starts_at::date
      )
  );
$function$;

CREATE OR REPLACE FUNCTION public.doctor_can_write_medical_record(
  target_appointment_id int,
  target_doctor_id int,
  target_patient_user_id int
)
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public
AS $function$
  SELECT EXISTS (
    SELECT 1
    FROM public.appointments AS a
    JOIN public.doctors AS d ON d.id = a.doctor_id
    WHERE a.id = target_appointment_id
      AND a.doctor_id = target_doctor_id
      AND a.patient_user_id = target_patient_user_id
      AND a.status IN ('scheduled', 'completed')
      AND a.starts_at > CURRENT_TIMESTAMP - INTERVAL '12 months'
      AND d.user_id = NULLIF(current_setting('app.user_id', true), '')::int
  );
$function$;

REVOKE ALL ON FUNCTION public.doctor_can_write_medical_record(integer, integer, integer)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.doctor_can_write_medical_record(integer, integer, integer)
  TO app_doctor;

-- Never 0 active admins: two admins blocking each other at once would both pass the app checks.
CREATE OR REPLACE FUNCTION public.keep_one_active_admin()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
  -- one global lock: concurrent "block an admin" transactions run one after another;
  -- the SELECT below then takes a fresh snapshot (READ COMMITTED) and sees the other commit.
  PERFORM pg_advisory_xact_lock(hashtextextended('clinic:active_admin_guard', 0));
  IF NOT EXISTS (
    SELECT 1 FROM public.users
    WHERE role = 'admin' AND NOT blocked AND email_verified_at IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'at least one active administrator must remain'
      USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$function$;

DROP TRIGGER IF EXISTS users_keep_one_active_admin ON public.users;
CREATE TRIGGER users_keep_one_active_admin
  AFTER UPDATE OF blocked ON public.users
  FOR EACH ROW
  WHEN (NEW.role = 'admin' AND NEW.blocked AND NOT OLD.blocked)
  EXECUTE FUNCTION public.keep_one_active_admin();
