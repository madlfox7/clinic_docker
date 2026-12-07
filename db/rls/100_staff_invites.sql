-- ==========================================================================
-- 100 - Staff and doctor invites
-- admin_invite_staff, admin_invite_doctor, discard_undelivered_invite. Grants: 120.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

DROP FUNCTION IF EXISTS public.admin_invite_staff(text, text);
DROP FUNCTION IF EXISTS public.admin_invite_staff(text, text, text);

CREATE OR REPLACE FUNCTION public.admin_invite_staff(
  candidate_email text,
  candidate_role text,
  actor_password text
)
RETURNS TABLE (
  status text,
  invited_user_id integer,
  recipient text,
  reset_token text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  normalized_email text := lower(btrim(coalesce(candidate_email, '')));
  stored_hash text;
  password_to_check text;
  new_id integer;
  issued_token text;
  limited boolean;
  request_outcome text;
BEGIN
  IF current_setting('role', true) IS DISTINCT FROM 'app_admin'
     OR NOT EXISTS (
       SELECT 1 FROM public.users
       WHERE id = actor_id AND role = 'admin' AND NOT blocked
     ) THEN
    RAISE EXCEPTION 'invalid admin invite context' USING ERRCODE = '42501';
  END IF;
  IF candidate_role NOT IN ('registrar', 'admin')
     OR length(normalized_email) NOT BETWEEN 3 AND 254
     OR position('@' IN normalized_email) = 0 THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::integer, NULL::text, NULL::text;
    RETURN;
  END IF;

  IF candidate_role = 'admin' THEN
    IF actor_password IS NULL
       OR actor_password = ''
       OR octet_length(actor_password) > 72 THEN
      RETURN QUERY SELECT 'password_required'::text, NULL::integer, NULL::text, NULL::text;
      RETURN;
    END IF;

    SELECT u.password_hash INTO stored_hash
    FROM public.users AS u
    WHERE u.id = actor_id AND u.role = 'admin' AND NOT u.blocked;
    password_to_check := actor_password;
    IF stored_hash IS NULL THEN
      stored_hash := '$2a$12$vDAC/mONY1XhFCXLJzJKEeuU11gysuOWcZeEh61E/Bys6htguv6eC';
      password_to_check := 'invalid-password';
    ELSIF left(stored_hash, 4) = '$2b$' THEN
      stored_hash := '$2a$' || substring(stored_hash FROM 5);
    END IF;

    IF public.crypt(password_to_check, stored_hash) IS DISTINCT FROM stored_hash
       OR password_to_check IS DISTINCT FROM actor_password THEN
      INSERT INTO public.audit_events (
        actor_user_id, actor_role, action, target_type, target_id
      )
      VALUES (actor_id, 'admin', 'admin.create_denied', 'admin', actor_id);
      RETURN QUERY SELECT 'password_denied'::text, NULL::integer, NULL::text, NULL::text;
      RETURN;
    END IF;
  END IF;

  -- Unconfirmed until the invite link sets a password (consume_password_reset).
  INSERT INTO public.users (email, password_hash, role, blocked, email_verified_at)
  VALUES (
    normalized_email,
    public.crypt(
      encode(public.gen_random_bytes(32), 'hex'),
      public.gen_salt('bf', 12)
    ),
    candidate_role,
    FALSE,
    NULL
  )
  RETURNING id INTO new_id;

  SELECT requested.reset_token, requested.rate_limited, requested.outcome
  INTO issued_token, limited, request_outcome
  FROM public.request_password_reset(
    normalized_email,
    'admin-invite:' || actor_id::text,
    FALSE
  ) AS requested;

  IF limited OR issued_token IS NULL OR request_outcome IS DISTINCT FROM 'issued' THEN
    DELETE FROM public.users WHERE id = new_id;
    RETURN QUERY SELECT
      CASE WHEN limited THEN 'rate_limited' ELSE 'not_allowed' END,
      NULL::integer, NULL::text, NULL::text;
    RETURN;
  END IF;

  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id
  )
  VALUES (
    actor_id,
    'admin',
    CASE WHEN candidate_role = 'admin' THEN 'admin.create' ELSE 'user.invite' END,
    candidate_role,
    new_id
  );

  RETURN QUERY SELECT 'issued'::text, new_id, normalized_email, issued_token;
END;
$function$;

CREATE OR REPLACE FUNCTION public.admin_invite_doctor(
  candidate_email text,
  candidate_name text,
  candidate_specialty text,
  candidate_experience integer
)
RETURNS TABLE (
  status text,
  invited_user_id integer,
  invited_doctor_id integer,
  recipient text,
  reset_token text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  normalized_email text := lower(btrim(coalesce(candidate_email, '')));
  clean_name text := btrim(coalesce(candidate_name, ''));
  clean_specialty text := btrim(coalesce(candidate_specialty, ''));
  new_id integer;
  new_doctor_id integer;
  issued_token text;
  limited boolean;
  request_outcome text;
BEGIN
  IF current_setting('role', true) IS DISTINCT FROM 'app_admin'
     OR NOT EXISTS (
       SELECT 1 FROM public.users
       WHERE id = actor_id AND role = 'admin' AND NOT blocked
     ) THEN
    RAISE EXCEPTION 'invalid admin invite context' USING ERRCODE = '42501';
  END IF;
  IF length(normalized_email) NOT BETWEEN 3 AND 254
     OR position('@' IN normalized_email) = 0
     OR length(clean_name) NOT BETWEEN 2 AND 100
     OR length(clean_specialty) NOT BETWEEN 2 AND 100
     OR clean_name ~ '[[:cntrl:]]'
     OR clean_specialty ~ '[[:cntrl:]]'
     OR candidate_experience IS NULL
     OR candidate_experience NOT BETWEEN 0 AND 70 THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::integer, NULL::integer, NULL::text, NULL::text;
    RETURN;
  END IF;

  -- Unconfirmed until the invite link sets a password (consume_password_reset).
  INSERT INTO public.users (email, password_hash, role, blocked, email_verified_at)
  VALUES (
    normalized_email,
    public.crypt(
      encode(public.gen_random_bytes(32), 'hex'),
      public.gen_salt('bf', 12)
    ),
    'doctor',
    FALSE,
    NULL
  )
  RETURNING id INTO new_id;

  INSERT INTO public.doctors (user_id, full_name, specialty, experience_years)
  VALUES (new_id, clean_name, clean_specialty, candidate_experience)
  RETURNING id INTO new_doctor_id;

  INSERT INTO public.doctor_services (doctor_id, service_id)
  SELECT new_doctor_id, id FROM public.services WHERE active
  ON CONFLICT DO NOTHING;

  SELECT requested.reset_token, requested.rate_limited, requested.outcome
  INTO issued_token, limited, request_outcome
  FROM public.request_password_reset(
    normalized_email,
    'admin-invite:' || actor_id::text,
    FALSE
  ) AS requested;

  IF limited OR issued_token IS NULL OR request_outcome IS DISTINCT FROM 'issued' THEN
    DELETE FROM public.doctor_services WHERE doctor_id = new_doctor_id;
    DELETE FROM public.doctors WHERE id = new_doctor_id;
    DELETE FROM public.users WHERE id = new_id;
    RETURN QUERY SELECT
      CASE WHEN limited THEN 'rate_limited' ELSE 'not_allowed' END,
      NULL::integer, NULL::integer, NULL::text, NULL::text;
    RETURN;
  END IF;

  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id
  )
  VALUES (actor_id, 'admin', 'doctor.invite', 'doctor', new_doctor_id);

  RETURN QUERY SELECT 'issued'::text, new_id, new_doctor_id, normalized_email, issued_token;
END;
$function$;

CREATE OR REPLACE FUNCTION public.discard_undelivered_invite(raw_token text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  invited_id integer;
  invited_doctor_id integer;
  inviter_id integer;
BEGIN
  IF raw_token IS NULL OR raw_token !~ '^[0-9a-f]{64}$' THEN
    RETURN FALSE;
  END IF;

  SELECT user_id
  INTO invited_id
  FROM public.password_reset_tokens
  WHERE token_hash = public.digest(raw_token, 'sha256')
    AND used_at IS NULL
    AND created_at > CURRENT_TIMESTAMP - INTERVAL '15 minutes';
  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.appointments
    WHERE patient_user_id = invited_id
       OR doctor_id IN (SELECT id FROM public.doctors WHERE user_id = invited_id)
  ) THEN
    RETURN FALSE;
  END IF;

  SELECT id INTO invited_doctor_id FROM public.doctors WHERE user_id = invited_id;
  -- The journal is append-only: the invite stays in it and the discard is a
  -- new event by the admin who sent the invite (a doctor invite names the
  -- doctors.id, the other invites the users.id). Without an invite event
  -- nothing is discarded (fail closed); the warning carries no email or id.
  SELECT actor_user_id
  INTO inviter_id
  FROM public.audit_events
  WHERE (action IN ('user.invite', 'admin.create')
         AND target_type IN ('registrar', 'admin', 'doctor', 'patient')
         AND audit_events.target_id = invited_id)
     OR (action = 'doctor.invite'
         AND target_type = 'doctor'
         AND audit_events.target_id = invited_doctor_id)
  ORDER BY seq DESC
  LIMIT 1;
  IF inviter_id IS NULL THEN
    RAISE WARNING 'undelivered invite without an invite event, nothing discarded';
    RETURN FALSE;
  END IF;
  DELETE FROM public.doctor_services WHERE doctor_id = invited_doctor_id;
  DELETE FROM public.doctors WHERE id = invited_doctor_id;
  DELETE FROM public.users WHERE id = invited_id;
  -- Last locking step of the transaction (the chain head lock).
  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id
  )
  VALUES (inviter_id, 'admin', 'user.invite_discarded', 'user', invited_id);
  RETURN TRUE;
END;
$function$;
