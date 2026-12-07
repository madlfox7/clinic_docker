-- ==========================================================================
-- 040 - Sign-in: authenticate_user
-- SECURITY DEFINER password check with login_attempts rate limit and advisory lock.
-- Re-created (DROP + CREATE) on every migrate; its REVOKE/GRANT are in 080 and 120.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

DROP FUNCTION IF EXISTS public.authenticate_user(text, text);
DROP FUNCTION IF EXISTS public.authenticate_user(text, text, text);
CREATE FUNCTION public.authenticate_user(
  candidate_email text,
  candidate_password text,
  candidate_source text
)
RETURNS TABLE (
  id integer,
  email text,
  role text,
  blocked boolean,
  auth_version bigint,
  rate_limited boolean,
  unverified boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  email_key bytea := public.digest(lower(coalesce(candidate_email, '')), 'sha256');
  source_key bytea := public.digest(coalesce(candidate_source, ''), 'sha256');
  pair_failed_attempts integer := 0;
  pair_window_started_at timestamptz;
  source_failed_attempts bigint := 0;
  dummy_hash constant text := '$2a$12$vDAC/mONY1XhFCXLJzJKEeuU11gysuOWcZeEh61E/Bys6htguv6eC';
  matched_id integer;
  matched_email text;
  matched_role text;
  matched_blocked boolean;
  matched_verified boolean;
  matched_auth_version bigint;
  stored_hash text;
  password_to_check text;
  password_matches boolean := FALSE;
  user_found boolean := FALSE;
BEGIN
  PERFORM pg_advisory_xact_lock(
    hashtextextended(encode(email_key, 'hex') || ':' || encode(source_key, 'hex'), 0)
  );

  DELETE FROM public.login_attempts
  WHERE last_attempt_at < CURRENT_TIMESTAMP - INTERVAL '1 day';

  SELECT failed_attempts, window_started_at
  INTO pair_failed_attempts, pair_window_started_at
  FROM public.login_attempts
  WHERE email_fingerprint = email_key
    AND source_fingerprint = source_key;

  SELECT coalesce(sum(failed_attempts), 0)
  INTO source_failed_attempts
  FROM public.login_attempts
  WHERE source_fingerprint = source_key
    AND last_attempt_at > CURRENT_TIMESTAMP - INTERVAL '15 minutes';

  IF (
       pair_window_started_at > CURRENT_TIMESTAMP - INTERVAL '15 minutes'
       AND pair_failed_attempts >= 5
     )
     OR source_failed_attempts >= 100 THEN
    PERFORM public.record_auth_event(
      'auth.rate_limited', NULL, NULL, 'login', candidate_source
    );
    RETURN QUERY
    SELECT NULL::integer, NULL::text, NULL::text, NULL::boolean,
           NULL::bigint, TRUE, FALSE;
    RETURN;
  END IF;

  -- One cost-12 crypt runs whether or not the email exists.
  SELECT u.id, u.email, u.role, u.blocked, u.email_verified_at IS NOT NULL,
         u.auth_version, u.password_hash
  INTO matched_id, matched_email, matched_role, matched_blocked, matched_verified,
       matched_auth_version, stored_hash
  FROM public.users AS u
  WHERE candidate_email IS NOT NULL
    AND lower(u.email) = lower(btrim(candidate_email));
  user_found := FOUND;

  password_to_check := candidate_password;
  IF NOT user_found OR stored_hash IS NULL
     OR password_to_check IS NULL
     OR octet_length(password_to_check) > 72 THEN
    stored_hash := dummy_hash;
    IF password_to_check IS NULL OR octet_length(password_to_check) > 72 THEN
      password_to_check := 'invalid-password';
    END IF;
  ELSIF left(stored_hash, 4) = '$2b$' THEN
    stored_hash := '$2a$' || substring(stored_hash FROM 5);
  END IF;

  password_matches := public.crypt(password_to_check, stored_hash) = stored_hash;

  -- Branch order: rate limit, one crypt, success, then one failure path for
  -- everything else. Success needs the right password on an account that is
  -- neither blocked nor waiting for email confirmation. Unknown email, wrong
  -- password, blocked and unverified accounts get the same answer (no row,
  -- counter +1, one journal row), so a failed sign-in does not tell whether
  -- the email is registered. The "unverified" column stays for the signature
  -- and is always FALSE.
  IF user_found AND password_matches AND stored_hash IS DISTINCT FROM dummy_hash
     AND NOT matched_blocked AND matched_verified THEN
    DELETE FROM public.login_attempts
    WHERE email_fingerprint = email_key
      AND source_fingerprint = source_key;
    PERFORM public.record_auth_event(
      'auth.login.success', matched_id, matched_role, NULL, candidate_source
    );
    RETURN QUERY
    SELECT matched_id, matched_email, matched_role, matched_blocked,
           matched_auth_version, FALSE, FALSE;
    RETURN;
  END IF;

  -- Blocked or unverified accounts with the right password take the
  -- bad-credentials path as a whole (attempt counter, one journal row, no row
  -- returned); only the journal reason differs, blocked wins over unverified.
  -- Unknown email: no account id and no email in the journal.
  PERFORM public.record_auth_event(
    'auth.login.failure',
    CASE WHEN user_found THEN matched_id END,
    matched_role,
    CASE
      WHEN user_found AND password_matches
           AND stored_hash IS DISTINCT FROM dummy_hash AND matched_blocked
        THEN 'blocked'
      WHEN user_found AND password_matches
           AND stored_hash IS DISTINCT FROM dummy_hash AND NOT matched_verified
        THEN 'unverified'
      ELSE 'bad_credentials'
    END,
    candidate_source
  );

  INSERT INTO public.login_attempts (
    email_fingerprint, source_fingerprint, failed_attempts,
    window_started_at, last_attempt_at
  )
  VALUES (email_key, source_key, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
  ON CONFLICT (email_fingerprint, source_fingerprint)
  DO UPDATE SET
    failed_attempts = CASE
      WHEN public.login_attempts.window_started_at
           <= CURRENT_TIMESTAMP - INTERVAL '15 minutes'
        THEN 1
      ELSE public.login_attempts.failed_attempts + 1
    END,
    window_started_at = CASE
      WHEN public.login_attempts.window_started_at
           <= CURRENT_TIMESTAMP - INTERVAL '15 minutes'
        THEN CURRENT_TIMESTAMP
      ELSE public.login_attempts.window_started_at
    END,
    last_attempt_at = CURRENT_TIMESTAMP;
END;
$function$;
