-- ==========================================================================
-- 030 - Password reset by email
-- Drops old signatures; request_password_reset (rate limit, advisory lock),
-- password_reset_token_status, password_reset_account_email, consume_password_reset. Grants: 120.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

DROP FUNCTION IF EXISTS public.admin_reset_user_password(integer, text);

DROP FUNCTION IF EXISTS public.request_patient_password_reset(text, text);
DROP FUNCTION IF EXISTS public.request_password_reset(text, text, boolean);
CREATE OR REPLACE FUNCTION public.request_password_reset(
  candidate_email text,
  candidate_source text,
  allow_last_admin boolean DEFAULT false
)
RETURNS TABLE (
  reset_token text,
  rate_limited boolean,
  outcome text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  normalized_email text := lower(btrim(coalesce(candidate_email, '')));
  email_key bytea := public.digest(normalized_email, 'sha256');
  source_key bytea := public.digest(coalesce(candidate_source, ''), 'sha256');
  attempt_count integer;
  attempt_window timestamptz;
  attempt_found boolean;
  source_count integer;
  target_id integer;
  target_role text;
  raw_token text;
BEGIN
  PERFORM pg_advisory_xact_lock(
    hashtextextended(encode(email_key, 'hex') || ':' || encode(source_key, 'hex'), 0)
  );

  DELETE FROM public.password_reset_attempts
  WHERE last_request_at < CURRENT_TIMESTAMP - INTERVAL '1 day';
  DELETE FROM public.password_reset_tokens
  WHERE expires_at < CURRENT_TIMESTAMP - INTERVAL '1 day';

  SELECT request_count, window_started_at
  INTO attempt_count, attempt_window
  FROM public.password_reset_attempts
  WHERE email_fingerprint = email_key
    AND source_fingerprint = source_key
  FOR UPDATE;
  attempt_found := FOUND;

  IF attempt_found
     AND attempt_window > CURRENT_TIMESTAMP - INTERVAL '15 minutes'
     AND attempt_count >= 5 THEN
    PERFORM public.record_auth_event(
      'auth.rate_limited', NULL, NULL, 'password_reset', candidate_source
    );
    RETURN QUERY SELECT NULL::text, TRUE, 'rate_limited'::text;
    RETURN;
  END IF;

  SELECT coalesce(sum(request_count), 0)
  INTO source_count
  FROM public.password_reset_attempts
  WHERE source_fingerprint = source_key
    AND window_started_at > CURRENT_TIMESTAMP - INTERVAL '15 minutes';

  IF source_count >= 100 THEN
    PERFORM public.record_auth_event(
      'auth.rate_limited', NULL, NULL, 'password_reset', candidate_source
    );
    RETURN QUERY SELECT NULL::text, TRUE, 'rate_limited'::text;
    RETURN;
  END IF;

  IF attempt_found AND attempt_window > CURRENT_TIMESTAMP - INTERVAL '15 minutes' THEN
    UPDATE public.password_reset_attempts
    SET request_count = request_count + 1,
        last_request_at = CURRENT_TIMESTAMP
    WHERE email_fingerprint = email_key
      AND source_fingerprint = source_key;
  ELSIF attempt_found THEN
    UPDATE public.password_reset_attempts
    SET request_count = 1,
        window_started_at = CURRENT_TIMESTAMP,
        last_request_at = CURRENT_TIMESTAMP
    WHERE email_fingerprint = email_key
      AND source_fingerprint = source_key;
  ELSE
    INSERT INTO public.password_reset_attempts (
      email_fingerprint, source_fingerprint, request_count,
      window_started_at, last_request_at
    )
    VALUES (email_key, source_key, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
  END IF;

  IF candidate_email IS NULL
     OR length(normalized_email) NOT BETWEEN 3 AND 254
     OR position('@' IN normalized_email) = 0 THEN
    RETURN QUERY SELECT NULL::text, FALSE, 'unknown'::text;
    RETURN;
  END IF;

  SELECT u.id, u.role
  INTO target_id, target_role
  FROM public.users AS u
  WHERE lower(u.email) = normalized_email
    AND NOT u.blocked;

  IF target_id IS NULL THEN
    RETURN QUERY SELECT NULL::text, FALSE, 'unknown'::text;
    RETURN;
  END IF;

  IF target_role = 'admin'
     AND (
       SELECT count(*)
       FROM public.users
       WHERE role = 'admin'
     ) <= 1 THEN
    IF NOT allow_last_admin THEN
      RETURN QUERY SELECT NULL::text, FALSE, 'last_admin'::text;
      RETURN;
    END IF;
  ELSIF allow_last_admin THEN
    RETURN QUERY SELECT NULL::text, FALSE, 'not_last_admin'::text;
    RETURN;
  END IF;

  UPDATE public.password_reset_tokens
  SET used_at = CURRENT_TIMESTAMP
  WHERE user_id = target_id
    AND used_at IS NULL;

  raw_token := encode(public.gen_random_bytes(32), 'hex');
  INSERT INTO public.password_reset_tokens (user_id, token_hash, expires_at)
  VALUES (
    target_id,
    public.digest(raw_token, 'sha256'),
    CURRENT_TIMESTAMP + INTERVAL '15 minutes'
  );

  RETURN QUERY SELECT raw_token, FALSE, 'issued'::text;
END;
$function$;

CREATE OR REPLACE FUNCTION public.password_reset_token_status(raw_token text)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT CASE
    WHEN EXISTS (
      SELECT 1
      FROM public.password_reset_tokens AS t
      JOIN public.users AS u ON u.id = t.user_id
      WHERE raw_token ~ '^[0-9a-f]{64}$'
        AND t.token_hash = public.digest(raw_token, 'sha256')
        AND t.used_at IS NULL
        AND t.expires_at > CURRENT_TIMESTAMP
        AND NOT u.blocked
    ) THEN 'valid'
    ELSE 'invalid'
  END;
$function$;

CREATE OR REPLACE FUNCTION public.password_reset_account_email(raw_token text)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT u.email
  FROM public.password_reset_tokens AS t
  JOIN public.users AS u ON u.id = t.user_id
  WHERE raw_token ~ '^[0-9a-f]{64}$'
    AND t.token_hash = public.digest(raw_token, 'sha256')
    AND t.used_at IS NULL
    AND t.expires_at > CURRENT_TIMESTAMP
    AND NOT u.blocked;
$function$;

DROP FUNCTION IF EXISTS public.consume_patient_password_reset(text, text);
DROP FUNCTION IF EXISTS public.consume_patient_password_reset(text, text, text);
CREATE OR REPLACE FUNCTION public.consume_password_reset(
  raw_token text,
  candidate_password text,
  replacement_hash text
)
RETURNS TABLE (
  result text,
  resulting_auth_version bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  token_id bigint;
  target_id integer;
  target_role text;
  stored_hash text;
  crypt_hash text;
  changed_auth_version bigint;
  was_unverified boolean;
BEGIN
  IF raw_token IS NULL
     OR raw_token !~ '^[0-9a-f]{64}$'
     OR replacement_hash IS NULL
     OR replacement_hash !~ '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$' THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::bigint;
    RETURN;
  END IF;

  SELECT t.id, u.id, u.role
  INTO token_id, target_id, target_role
  FROM public.password_reset_tokens AS t
  JOIN public.users AS u ON u.id = t.user_id
  WHERE t.token_hash = public.digest(raw_token, 'sha256')
    AND t.used_at IS NULL
    AND t.expires_at > CURRENT_TIMESTAMP
    AND NOT u.blocked
  FOR UPDATE OF t, u;

  IF NOT FOUND THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::bigint;
    RETURN;
  END IF;

  IF candidate_password IS NULL
     OR candidate_password <> btrim(candidate_password) THEN
    RETURN QUERY SELECT 'edge_space'::text, NULL::bigint;
    RETURN;
  END IF;

  IF candidate_password IS NOT NULL
     AND (
       lower(candidate_password) = (
         SELECT lower(email) FROM public.users WHERE id = target_id
       )
       OR lower(candidate_password) = split_part(
         (SELECT lower(email) FROM public.users WHERE id = target_id),
         '@',
         1
       )
     ) THEN
    RETURN QUERY SELECT 'weak'::text, NULL::bigint;
    RETURN;
  END IF;

  SELECT u.password_hash INTO stored_hash
  FROM public.users AS u
  WHERE u.id = target_id;
  crypt_hash := CASE
    WHEN left(stored_hash, 4) = '$2b$'
      THEN '$2a$' || substring(stored_hash FROM 5)
    ELSE stored_hash
  END;
  IF candidate_password IS NOT NULL
     AND public.crypt(candidate_password, crypt_hash) = crypt_hash THEN
    RETURN QUERY SELECT 'same'::text, NULL::bigint;
    RETURN;
  END IF;

  -- The link reached this mailbox, so setting a password also confirms the
  -- email (staff invites, and the real owner taking back a pre-registered
  -- address).
  SELECT u.email_verified_at IS NULL INTO was_unverified
  FROM public.users AS u
  WHERE u.id = target_id;

  UPDATE public.users
  SET password_hash = replacement_hash,
      auth_version = public.users.auth_version + 1,
      email_verified_at = COALESCE(public.users.email_verified_at, CURRENT_TIMESTAMP)
  WHERE id = target_id
  RETURNING public.users.auth_version INTO changed_auth_version;

  UPDATE public.password_reset_tokens
  SET used_at = CURRENT_TIMESTAMP
  WHERE id = token_id
     OR (user_id = target_id AND used_at IS NULL);

  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id
  )
  VALUES (
    target_id, target_role, 'user.password_recovery', 'user', target_id
  );

  IF was_unverified THEN
    UPDATE public.email_verification_tokens
    SET used_at = CURRENT_TIMESTAMP
    WHERE user_id = target_id AND used_at IS NULL;
    INSERT INTO public.audit_events (
      actor_user_id, actor_role, action, target_type, target_id
    )
    VALUES (target_id, target_role, 'user.email_verified', 'user', target_id);
  END IF;

  RETURN QUERY SELECT 'changed'::text, changed_auth_version;
END;
$function$;
