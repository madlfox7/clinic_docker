-- ==========================================================================
-- 210 - Public registration
-- register_patient (app_guest only), note_registration_attempt.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

-- Public registration: patient, profile and 24 h token in one transaction; only app_guest may call it.
DROP FUNCTION IF EXISTS public.register_patient(text, text, text, text);
CREATE FUNCTION public.register_patient(
  candidate_email text,
  candidate_hash text,
  candidate_name text,
  candidate_phone text
)
RETURNS TABLE (status text, verification_token text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  normalized_email text := lower(btrim(coalesce(candidate_email, '')));
  clean_name text := btrim(coalesce(candidate_name, ''));
  clean_phone text := btrim(coalesce(candidate_phone, ''));
  new_id integer;
  raw_token text;
BEGIN
  IF current_setting('role', true) IS DISTINCT FROM 'app_guest' THEN
    RAISE EXCEPTION 'invalid registration context' USING ERRCODE = '42501';
  END IF;
  IF length(normalized_email) NOT BETWEEN 3 AND 254
     OR normalized_email !~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'
     OR length(clean_name) NOT BETWEEN 2 AND 100
     OR clean_name ~ '[[:cntrl:]]'
     OR clean_phone !~ '^[0-9+() -]{5,40}$'
     OR length(regexp_replace(clean_phone, '[^0-9]', '', 'g')) < 5
     OR candidate_hash IS NULL
     OR candidate_hash !~ '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$' THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::text;
    RETURN;
  END IF;

  IF EXISTS (SELECT 1 FROM public.users AS u WHERE lower(u.email) = normalized_email) THEN
    RETURN QUERY SELECT 'exists'::text, NULL::text;
    RETURN;
  END IF;

  BEGIN
    INSERT INTO public.users (email, password_hash, role, blocked, email_verified_at)
    VALUES (normalized_email, candidate_hash, 'patient', FALSE, NULL)
    RETURNING id INTO new_id;
  EXCEPTION WHEN unique_violation THEN
    RETURN QUERY SELECT 'exists'::text, NULL::text;
    RETURN;
  END;

  INSERT INTO public.patient_profiles (user_id, full_name, phone)
  VALUES (new_id, clean_name, clean_phone);

  raw_token := encode(public.gen_random_bytes(32), 'hex');
  INSERT INTO public.email_verification_tokens (user_id, token_hash, expires_at)
  VALUES (new_id, public.digest(raw_token, 'sha256'), CURRENT_TIMESTAMP + INTERVAL '24 hours');

  RETURN QUERY SELECT 'created'::text, raw_token;
END;
$function$;

REVOKE ALL ON FUNCTION public.register_patient(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.register_patient(text, text, text, text) TO app_guest;

-- /register limits: 20/15 min and 100/day per source, 5/day per email; refused attempts aren't stored.
CREATE OR REPLACE FUNCTION public.note_registration_attempt(
  candidate_email text,
  candidate_source text
)
RETURNS boolean            -- TRUE = limited
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  email_key bytea := public.digest(lower(btrim(coalesce(candidate_email, ''))), 'sha256');
  source_key bytea := public.digest(coalesce(candidate_source, ''), 'sha256');
BEGIN
  PERFORM pg_advisory_xact_lock(
    hashtextextended('registration:' || encode(source_key, 'hex'), 0));

  DELETE FROM public.registration_attempts
  WHERE requested_at < CURRENT_TIMESTAMP - INTERVAL '1 day';

  IF (SELECT count(*) FROM public.registration_attempts
      WHERE source_fingerprint = source_key
        AND requested_at > CURRENT_TIMESTAMP - INTERVAL '15 minutes') >= 20
     OR (SELECT count(*) FROM public.registration_attempts
         WHERE source_fingerprint = source_key
           AND requested_at > CURRENT_TIMESTAMP - INTERVAL '1 day') >= 100
     OR (SELECT count(*) FROM public.registration_attempts
         WHERE email_fingerprint = email_key
           AND requested_at > CURRENT_TIMESTAMP - INTERVAL '1 day') >= 5 THEN
    PERFORM public.record_auth_event(
      'auth.rate_limited', NULL, NULL, 'registration', candidate_source);
    RETURN TRUE;
  END IF;

  INSERT INTO public.registration_attempts (email_fingerprint, source_fingerprint)
  VALUES (email_key, source_key);
  RETURN FALSE;
END;
$function$;

REVOKE ALL ON TABLE public.registration_attempts
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
REVOKE ALL ON SEQUENCE public.registration_attempts_id_seq
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
REVOKE ALL ON FUNCTION public.note_registration_attempt(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.note_registration_attempt(text, text) TO clinic_api;
