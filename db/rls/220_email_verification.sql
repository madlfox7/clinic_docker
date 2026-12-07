-- ==========================================================================
-- 220 - Email verification
-- email_verification_token_status, confirm_email_verification, request_email_verification.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

-- Email confirmation after registration (tables in init.sql). The api reaches
-- these only as clinic_api; no role has direct rights on the tables.

-- GET /verify-email: only valid / invalid, never the email.
CREATE OR REPLACE FUNCTION public.email_verification_token_status(raw_token text)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT CASE
    WHEN EXISTS (
      SELECT 1
      FROM public.email_verification_tokens AS t
      JOIN public.users AS u ON u.id = t.user_id
      WHERE raw_token ~ '^[0-9a-f]{64}$'
        AND t.token_hash = public.digest(raw_token, 'sha256')
        AND t.used_at IS NULL
        AND t.expires_at > CURRENT_TIMESTAMP
        AND u.email_verified_at IS NULL
        AND NOT u.blocked
    ) THEN 'valid'
    ELSE 'invalid'
  END;
$function$;

-- POST /verify-email: take the token atomically, confirm, burn all tokens; anything else is 'invalid'.
CREATE OR REPLACE FUNCTION public.confirm_email_verification(raw_token text)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  target_id integer;
  consumed_id integer;
  target_role text;
  target_blocked boolean;
  target_verified timestamptz;
BEGIN
  IF raw_token IS NULL OR raw_token !~ '^[0-9a-f]{64}$' THEN
    RETURN 'invalid';
  END IF;

  -- Lock the user row first (same order as request_email_verification), then
  -- take the token with one atomic UPDATE: two parallel confirms cannot both win.
  SELECT t.user_id INTO target_id
  FROM public.email_verification_tokens AS t
  WHERE t.token_hash = public.digest(raw_token, 'sha256');

  IF target_id IS NULL THEN
    RETURN 'invalid';
  END IF;

  SELECT u.role, u.blocked, u.email_verified_at
  INTO target_role, target_blocked, target_verified
  FROM public.users AS u
  WHERE u.id = target_id
  FOR UPDATE;

  UPDATE public.email_verification_tokens
  SET used_at = CURRENT_TIMESTAMP
  WHERE token_hash = public.digest(raw_token, 'sha256')
    AND used_at IS NULL
    AND expires_at > CURRENT_TIMESTAMP
  RETURNING user_id INTO consumed_id;

  IF consumed_id IS NULL OR target_role IS NULL
     OR target_blocked OR target_verified IS NOT NULL THEN
    RETURN 'invalid';
  END IF;

  UPDATE public.users
  SET email_verified_at = CURRENT_TIMESTAMP
  WHERE id = target_id;

  UPDATE public.email_verification_tokens
  SET used_at = CURRENT_TIMESTAMP
  WHERE user_id = target_id AND used_at IS NULL;

  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id
  )
  VALUES (target_id, target_role, 'user.email_verified', 'user', target_id);

  RETURN 'verified';
END;
$function$;

-- POST /resend-verification: own limits; a new token only for an unconfirmed patient.
CREATE OR REPLACE FUNCTION public.request_email_verification(
  candidate_email text,
  candidate_source text
)
RETURNS TABLE (
  verification_token text,
  recipient text,
  recipient_name text,
  rate_limited boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  normalized_email text := lower(btrim(coalesce(candidate_email, '')));
  email_key bytea := public.digest(normalized_email, 'sha256');
  source_key bytea := public.digest(coalesce(candidate_source, ''), 'sha256');
  target_id integer;
  target_email text;
  raw_token text;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('email-verification:' || encode(email_key, 'hex'), 0));

  DELETE FROM public.email_verification_attempts
  WHERE requested_at < CURRENT_TIMESTAMP - INTERVAL '1 day';

  IF (
       SELECT count(*) FROM public.email_verification_attempts
       WHERE email_fingerprint = email_key AND source_fingerprint = source_key
         AND requested_at > CURRENT_TIMESTAMP - INTERVAL '15 minutes'
     ) >= 5
     OR (
       SELECT count(*) FROM public.email_verification_attempts
       WHERE source_fingerprint = source_key
         AND requested_at > CURRENT_TIMESTAMP - INTERVAL '15 minutes'
     ) >= 100
     OR (
       SELECT count(*) FROM public.email_verification_attempts
       WHERE email_fingerprint = email_key
         AND requested_at > CURRENT_TIMESTAMP - INTERVAL '1 day'
     ) >= 10 THEN
    PERFORM public.record_auth_event(
      'auth.rate_limited', NULL, NULL, 'email_verification', candidate_source
    );
    RETURN QUERY SELECT NULL::text, NULL::text, NULL::text, TRUE;
    RETURN;
  END IF;

  INSERT INTO public.email_verification_attempts (email_fingerprint, source_fingerprint)
  VALUES (email_key, source_key);

  IF length(normalized_email) NOT BETWEEN 3 AND 254
     OR position('@' IN normalized_email) = 0 THEN
    RETURN QUERY SELECT NULL::text, NULL::text, NULL::text, FALSE;
    RETURN;
  END IF;

  SELECT u.id, u.email INTO target_id, target_email
  FROM public.users AS u
  WHERE lower(u.email) = normalized_email
    AND u.role = 'patient'
    AND NOT u.blocked
    AND u.email_verified_at IS NULL
  FOR UPDATE;

  IF target_id IS NULL THEN
    RETURN QUERY SELECT NULL::text, NULL::text, NULL::text, FALSE;
    RETURN;
  END IF;

  UPDATE public.email_verification_tokens
  SET used_at = CURRENT_TIMESTAMP
  WHERE user_id = target_id AND used_at IS NULL;

  raw_token := encode(public.gen_random_bytes(32), 'hex');
  INSERT INTO public.email_verification_tokens (user_id, token_hash, expires_at)
  VALUES (target_id, public.digest(raw_token, 'sha256'), CURRENT_TIMESTAMP + INTERVAL '24 hours');

  RETURN QUERY
  SELECT raw_token, target_email,
         (SELECT pp.full_name FROM public.patient_profiles AS pp WHERE pp.user_id = target_id),
         FALSE;
END;
$function$;

REVOKE ALL ON TABLE public.email_verification_tokens, public.email_verification_attempts
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
REVOKE ALL ON SEQUENCE public.email_verification_tokens_id_seq, public.email_verification_attempts_id_seq
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
REVOKE ALL ON FUNCTION public.email_verification_token_status(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.confirm_email_verification(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.request_email_verification(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.email_verification_token_status(text) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.confirm_email_verification(text) TO clinic_api;
GRANT EXECUTE ON FUNCTION public.request_email_verification(text, text) TO clinic_api;
