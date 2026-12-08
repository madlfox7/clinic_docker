-- ==========================================================================
-- 110 - Email change flow
-- request_email_change, confirm_email_change, revoke_email_change. Grants: 120.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

CREATE OR REPLACE FUNCTION public.request_email_change(candidate_email text)
RETURNS TABLE (
  status text,
  old_email text,
  new_email text,
  old_token text,
  new_token text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  actor_email text;
  normalized_email text := lower(btrim(coalesce(candidate_email, '')));
  target_key bytea := public.digest(normalized_email, 'sha256');
  -- a taken address gets the same answer; its new_token is never handed out
  taken_flag boolean := EXISTS (SELECT 1 FROM public.users WHERE lower(email) = normalized_email);
  old_raw text;
  new_raw text;
BEGIN
  IF current_setting('role', true) NOT IN (
       'app_patient', 'app_doctor', 'app_registrar', 'app_admin'
     )
     OR NOT EXISTS (
       SELECT 1 FROM public.users
       WHERE id = actor_id AND NOT blocked
     ) THEN
    RAISE EXCEPTION 'invalid email-change context' USING ERRCODE = '42501';
  END IF;

  SELECT email INTO actor_email FROM public.users WHERE id = actor_id;
  -- 5 / 15 min and 20 / day per user, 3 / day per target address; every allowed call counts
  PERFORM pg_advisory_xact_lock(hashtextextended('email_change:' || actor_id::text, 0));
  -- same order everywhere (user, then address), so no deadlock; counts per address stay exact
  PERFORM pg_advisory_xact_lock(hashtextextended('email_change_addr:' || encode(target_key,'hex'),0));
  DELETE FROM public.email_change_attempts WHERE requested_at < CURRENT_TIMESTAMP - INTERVAL '1 day';
  IF (SELECT count(*) FROM public.email_change_attempts
       WHERE user_id = actor_id AND requested_at > CURRENT_TIMESTAMP - INTERVAL '15 minutes') >= 5
     OR (SELECT count(*) FROM public.email_change_attempts WHERE user_id = actor_id) >= 20
     OR (SELECT count(*) FROM public.email_change_attempts WHERE target_fingerprint = target_key) >= 3 THEN
    PERFORM public.record_auth_event(
      'auth.rate_limited', actor_id,
      (SELECT u.role FROM public.users AS u WHERE u.id = actor_id),
      'email_change', NULL
    );
    RETURN QUERY SELECT 'rate_limited'::text, NULL::text, NULL::text, NULL::text, NULL::text;
    RETURN;
  END IF;
  INSERT INTO public.email_change_attempts (user_id, target_fingerprint) VALUES (actor_id, target_key);
  IF length(normalized_email) NOT BETWEEN 3 AND 254
     OR position('@' IN normalized_email) = 0 THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::text, NULL::text, NULL::text, NULL::text;
    RETURN;
  END IF;
  IF normalized_email = lower(actor_email) THEN
    RETURN QUERY SELECT 'same'::text, NULL::text, NULL::text, NULL::text, NULL::text;
    RETURN;
  END IF;
  DELETE FROM public.email_change_requests
  WHERE user_id = actor_id AND old_confirmed_at IS NULL AND new_confirmed_at IS NULL;
  old_raw := encode(public.gen_random_bytes(32), 'hex');
  new_raw := encode(public.gen_random_bytes(32), 'hex');
  INSERT INTO public.email_change_requests (
    user_id, new_email, old_token_hash, new_token_hash, expires_at
  )
  VALUES (
    actor_id,
    normalized_email,
    public.digest(old_raw, 'sha256'),
    public.digest(new_raw, 'sha256'),
    CURRENT_TIMESTAMP + INTERVAL '15 minutes'
  );
  RETURN QUERY SELECT 'issued'::text, actor_email, normalized_email, old_raw,
                      CASE WHEN taken_flag THEN NULL ELSE new_raw END;
END;
$function$;

CREATE OR REPLACE FUNCTION public.confirm_email_change(raw_token text)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  request_id bigint;
  target_id integer;
  replacement text;
  matches_old boolean;
  old_done timestamptz;
  new_done timestamptz;
  actor_role text;
BEGIN
  IF raw_token IS NULL OR raw_token !~ '^[0-9a-f]{64}$' THEN
    RETURN 'invalid';
  END IF;

  SELECT id, user_id, new_email,
         old_token_hash = public.digest(raw_token, 'sha256'),
         old_confirmed_at, new_confirmed_at
  INTO request_id, target_id, replacement, matches_old, old_done, new_done
  FROM public.email_change_requests
  WHERE expires_at > CURRENT_TIMESTAMP
    AND (
      (old_token_hash = public.digest(raw_token, 'sha256') AND old_confirmed_at IS NULL)
      OR (new_token_hash = public.digest(raw_token, 'sha256') AND new_confirmed_at IS NULL)
    )
  FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'invalid';
  END IF;

  IF matches_old THEN
    UPDATE public.email_change_requests
    SET old_confirmed_at = CURRENT_TIMESTAMP
    WHERE id = request_id
    RETURNING old_confirmed_at, new_confirmed_at INTO old_done, new_done;
  ELSE
    UPDATE public.email_change_requests
    SET new_confirmed_at = CURRENT_TIMESTAMP
    WHERE id = request_id
    RETURNING old_confirmed_at, new_confirmed_at INTO old_done, new_done;
  END IF;

  IF old_done IS NULL OR new_done IS NULL THEN
    RETURN CASE WHEN matches_old THEN 'confirmed_old' ELSE 'confirmed_new' END;
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.users
    WHERE lower(email) = lower(replacement) AND id <> target_id
  ) THEN
    DELETE FROM public.email_change_requests WHERE id = request_id;
    RETURN 'taken';
  END IF;

  PERFORM set_config('app.email_change', 'allowed', true);
  UPDATE public.users
  SET email = replacement,
      auth_version = auth_version + 1
  WHERE id = target_id;
  SELECT role INTO actor_role FROM public.users WHERE id = target_id;
  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id
  )
  VALUES (target_id, actor_role, 'user.email_change', 'user', target_id);
  -- reset links mailed to the old address stop working
  UPDATE public.password_reset_tokens
  SET used_at = CURRENT_TIMESTAMP
  WHERE user_id = target_id AND used_at IS NULL;
  DELETE FROM public.email_change_requests WHERE user_id = target_id;
  RETURN 'changed';
END;
$function$;

CREATE OR REPLACE FUNCTION public.revoke_email_change(raw_old_token text, raw_new_token text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
  DELETE FROM public.email_change_requests
  WHERE old_token_hash = public.digest(coalesce(raw_old_token, ''), 'sha256')
     OR new_token_hash = public.digest(coalesce(raw_new_token, ''), 'sha256');
END;
$function$;
