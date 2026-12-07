-- ==========================================================================
-- 070 - Change own password
-- change_own_patient_password (all signed-in roles), old helpers dropped.
-- REVOKE in 080, GRANT in 120.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

DROP FUNCTION IF EXISTS public.current_patient_password_hash();
DROP FUNCTION IF EXISTS public.change_own_patient_password(text, text);

CREATE OR REPLACE FUNCTION public.change_own_patient_password(
  current_password text,
  new_password text,
  replacement_hash text
)
RETURNS TABLE (result text, resulting_auth_version bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  actor_role text := current_setting('role', true);
  target_user_role text;
  stored_hash text;
  crypt_hash text;
  changed_auth_version bigint;
BEGIN
  target_user_role := CASE actor_role
    WHEN 'app_patient' THEN 'patient'
    WHEN 'app_doctor' THEN 'doctor'
    WHEN 'app_registrar' THEN 'registrar'
    WHEN 'app_admin' THEN 'admin'
    ELSE NULL
  END;

  IF target_user_role IS NULL
     OR actor_id IS NULL
     OR current_password IS NULL
     OR new_password IS NULL
     OR octet_length(current_password) > 72
     OR octet_length(new_password) > 72
     OR replacement_hash IS NULL
     OR replacement_hash !~ '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$' THEN
    RAISE EXCEPTION 'invalid password-change context'
      USING ERRCODE = '42501';
  END IF;

  SELECT u.password_hash INTO stored_hash
  FROM public.users AS u
  WHERE u.id = actor_id
    AND u.role = target_user_role
    AND NOT u.blocked
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN QUERY SELECT 'unavailable'::text, NULL::bigint;
    RETURN;
  END IF;

  crypt_hash := CASE
    WHEN left(stored_hash, 4) = '$2b$'
      THEN '$2a$' || substring(stored_hash FROM 5)
    ELSE stored_hash
  END;

  IF public.crypt(current_password, crypt_hash) IS DISTINCT FROM crypt_hash THEN
    RETURN QUERY SELECT 'current'::text, NULL::bigint;
    RETURN;
  END IF;

  IF new_password <> btrim(new_password) THEN
    RETURN QUERY SELECT 'edge_space'::text, NULL::bigint;
    RETURN;
  END IF;

  IF public.crypt(new_password, crypt_hash) = crypt_hash THEN
    RETURN QUERY SELECT 'same'::text, NULL::bigint;
    RETURN;
  END IF;

  UPDATE public.users
  SET password_hash = replacement_hash,
      auth_version = public.users.auth_version + 1
  WHERE id = actor_id
    AND role = target_user_role
    AND NOT blocked
    AND password_hash = stored_hash
  RETURNING public.users.auth_version INTO changed_auth_version;

  IF NOT FOUND THEN
    RETURN QUERY SELECT 'stale'::text, NULL::bigint;
    RETURN;
  END IF;

  RETURN QUERY SELECT 'changed'::text, changed_auth_version;
END;
$function$;
