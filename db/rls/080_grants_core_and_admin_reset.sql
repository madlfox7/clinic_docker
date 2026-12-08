-- ==========================================================================
-- 080 - EXECUTE grants for 010-070, admin password reset
-- REVOKE FROM PUBLIC / GRANT EXECUTE for the functions above; admin_request_password_reset;
-- revoke_patient_password_reset (its grant is in 120).
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

REVOKE ALL ON FUNCTION public.current_patient_is_active() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.scheduled_slot_is_taken(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.doctor_is_active(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.is_valid_free_slot(integer, integer, timestamp, timestamp, timestamp) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.record_audit_event(text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.record_audit_view(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.audit_view_window() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.keep_one_active_admin() FROM PUBLIC;
DROP FUNCTION IF EXISTS public.admin_request_password_reset(integer);
CREATE OR REPLACE FUNCTION public.admin_request_password_reset(
  target_user_id integer
)
RETURNS TABLE (
  status text,
  recipient text,
  reset_token text,
  target_role text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  found_email text;
  found_role text;
  issued_token text;
  limited boolean;
  request_outcome text;
BEGIN
  IF current_setting('role', true) IS DISTINCT FROM 'app_admin'
     OR NOT EXISTS (
       SELECT 1
       FROM public.users
       WHERE id = actor_id AND role = 'admin' AND NOT blocked
     ) THEN
    RAISE EXCEPTION 'invalid admin password-link context'
      USING ERRCODE = '42501';
  END IF;

  IF target_user_id = actor_id THEN
    RETURN QUERY SELECT 'self'::text, NULL::text, NULL::text, NULL::text;
    RETURN;
  END IF;

  SELECT email, role
  INTO found_email, found_role
  FROM public.users
  WHERE id = target_user_id
    AND NOT blocked;

  IF NOT FOUND THEN
    RETURN QUERY SELECT 'not_allowed'::text, NULL::text, NULL::text, NULL::text;
    RETURN;
  END IF;

  IF found_role = 'admin'
     AND (
       SELECT count(*)
       FROM public.users
       WHERE role = 'admin'
     ) <= 1 THEN
    RETURN QUERY SELECT 'last_admin'::text, NULL::text, NULL::text, NULL::text;
    RETURN;
  END IF;

  SELECT requested.reset_token, requested.rate_limited, requested.outcome
  INTO issued_token, limited, request_outcome
  FROM public.request_password_reset(
    found_email,
    'admin-link:' || actor_id::text,
    FALSE
  ) AS requested;

  IF limited THEN
    RETURN QUERY SELECT 'rate_limited'::text, NULL::text, NULL::text, NULL::text;
    RETURN;
  END IF;
  IF issued_token IS NULL OR request_outcome IS DISTINCT FROM 'issued' THEN
    RETURN QUERY SELECT 'not_allowed'::text, NULL::text, NULL::text, NULL::text;
    RETURN;
  END IF;

  RETURN QUERY SELECT 'issued'::text, found_email, issued_token, found_role;
END;
$function$;

REVOKE ALL ON FUNCTION public.authenticate_user(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.bootstrap_seed_admin(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.bootstrap_seed_user(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.calendar_patient_email(integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.calendar_patient_name(integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.appointment_notice(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.own_email_notifications() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.set_own_email_notifications(boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.change_own_patient_password(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.current_patient_is_active() TO app_patient;
GRANT EXECUTE ON FUNCTION public.scheduled_slot_is_taken(integer)
  TO app_patient, app_registrar, app_admin;
GRANT EXECUTE ON FUNCTION public.doctor_is_active(integer)
  TO app_patient, app_registrar, app_admin;
GRANT EXECUTE ON FUNCTION public.is_valid_free_slot(
  integer, integer, timestamp, timestamp, timestamp
) TO app_patient, app_registrar;
GRANT EXECUTE ON FUNCTION public.record_audit_event(text, text, integer)
  TO app_patient, app_doctor, app_registrar, app_admin;
-- audit.view: admins only; audit_view_window is granted to nobody.
GRANT EXECUTE ON FUNCTION public.record_audit_view(integer) TO app_admin;
REVOKE ALL ON FUNCTION public.admin_request_password_reset(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admin_request_password_reset(integer) TO app_admin;
CREATE OR REPLACE FUNCTION public.revoke_patient_password_reset(raw_token text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
  IF raw_token IS NULL OR raw_token !~ '^[0-9a-f]{64}$' THEN
    RETURN;
  END IF;

  UPDATE public.password_reset_tokens
  SET used_at = CURRENT_TIMESTAMP
  WHERE token_hash = public.digest(raw_token, 'sha256')
    AND used_at IS NULL;
END;
$function$;
