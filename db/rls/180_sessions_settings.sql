-- ==========================================================================
-- 180 - Sessions and clinic settings
-- revoke_own_sessions, record_session_expired, set_session_idle_minutes,
-- set_patient_change_deadline_hours.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

-- logout invalidates every cookie issued for the current account
CREATE OR REPLACE FUNCTION public.revoke_own_sessions()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
BEGIN
  IF actor_id IS NULL OR actor_id < 1 THEN
    RETURN;
  END IF;
  UPDATE public.users
  SET auth_version = auth_version + 1
  WHERE id = actor_id;
  IF FOUND THEN
    PERFORM public.record_auth_event(
      'auth.logout', actor_id,
      (SELECT u.role FROM public.users AS u WHERE u.id = actor_id),
      NULL, NULL
    );
  END IF;
END;
$function$;

REVOKE ALL ON FUNCTION public.revoke_own_sessions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.revoke_own_sessions()
  TO app_patient, app_doctor, app_registrar, app_admin;

-- Idle/absolute timeout event, once per account and reason in 15 minutes.
CREATE OR REPLACE FUNCTION public.record_session_expired(
  event_reason text,
  event_source text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  actor_role text;
BEGIN
  IF actor_id IS NULL OR actor_id < 1
     OR event_reason IS NULL
     OR event_reason NOT IN ('idle_timeout', 'absolute_timeout') THEN
    RETURN;
  END IF;
  SELECT u.role INTO actor_role FROM public.users AS u WHERE u.id = actor_id;
  IF actor_role IS NULL
     OR current_setting('role', true) IS DISTINCT FROM ('app_' || actor_role) THEN
    RETURN;
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.audit_events
    WHERE action = 'auth.session_expired'
      AND actor_user_id = actor_id
      AND reason = event_reason
      AND created_at > CURRENT_TIMESTAMP - INTERVAL '15 minutes'
  ) THEN
    RETURN;
  END IF;
  PERFORM public.record_auth_event(
    'auth.session_expired', actor_id, actor_role, event_reason, event_source
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.record_session_expired(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.record_session_expired(text, text)
  TO app_patient, app_doctor, app_registrar, app_admin;

-- The only way to change the idle timeout: checks, update and journal in one transaction.
CREATE OR REPLACE FUNCTION public.set_session_idle_minutes(new_minutes integer)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  current_minutes integer;
BEGIN
  IF current_setting('role', true) IS DISTINCT FROM 'app_admin'
     OR NOT EXISTS (
       SELECT 1 FROM public.users
       WHERE id = actor_id AND role = 'admin' AND NOT blocked
     ) THEN
    RAISE EXCEPTION 'invalid admin context' USING ERRCODE = '42501';
  END IF;
  IF new_minutes IS NULL OR new_minutes NOT BETWEEN 5 AND 120 THEN
    RAISE EXCEPTION 'session idle minutes must be between 5 and 120'
      USING ERRCODE = '22023';
  END IF;
  SELECT session_idle_minutes INTO current_minutes
  FROM public.clinic_settings
  WHERE id = 1
  FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'clinic settings row is missing';
  END IF;
  IF current_minutes = new_minutes THEN
    RETURN current_minutes;
  END IF;
  UPDATE public.clinic_settings SET session_idle_minutes = new_minutes WHERE id = 1;
  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id, old_value, new_value
  )
  VALUES (
    actor_id, 'admin', 'clinic.session_idle.update', 'clinic', 1,
    current_minutes, new_minutes
  );
  RETURN new_minutes;
END;
$function$;

REVOKE ALL ON FUNCTION public.set_session_idle_minutes(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.set_session_idle_minutes(integer) TO app_admin;

-- Same for the patient change deadline.
CREATE OR REPLACE FUNCTION public.set_patient_change_deadline_hours(new_hours integer)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  current_hours integer;
BEGIN
  IF current_setting('role', true) IS DISTINCT FROM 'app_admin'
     OR NOT EXISTS (
       SELECT 1 FROM public.users
       WHERE id = actor_id AND role = 'admin' AND NOT blocked
     ) THEN
    RAISE EXCEPTION 'invalid admin context' USING ERRCODE = '42501';
  END IF;
  IF new_hours IS NULL OR new_hours NOT BETWEEN 0 AND 48 THEN
    RAISE EXCEPTION 'patient change deadline must be between 0 and 48 hours'
      USING ERRCODE = '22023';
  END IF;
  SELECT patient_change_deadline_hours INTO current_hours
  FROM public.clinic_settings
  WHERE id = 1
  FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'clinic settings row is missing';
  END IF;
  IF current_hours = new_hours THEN
    RETURN current_hours;
  END IF;
  UPDATE public.clinic_settings SET patient_change_deadline_hours = new_hours WHERE id = 1;
  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id, old_value, new_value
  )
  VALUES (
    actor_id, 'admin', 'clinic.change_deadline.update', 'clinic', 1,
    current_hours, new_hours
  );
  RETURN new_hours;
END;
$function$;

REVOKE ALL ON FUNCTION public.set_patient_change_deadline_hours(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.set_patient_change_deadline_hours(integer) TO app_admin;
