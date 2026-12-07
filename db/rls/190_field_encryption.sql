-- ==========================================================================
-- 190 - Medical field encryption helpers
-- medical_bodies_to_encrypt, medical_body_replace: clinic_api only; the key never reaches SQL.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

-- Field encryption helpers for the api: hand out stored values, take fe2 packets; the key never reaches SQL.
-- Only clinic_api may call them. The old signature is dropped first.
DROP FUNCTION IF EXISTS public.medical_bodies_to_encrypt(text, text, boolean, integer, integer);
CREATE FUNCTION public.medical_bodies_to_encrypt(
  p_table text,
  p_current_key_id text,
  p_include_other_keys boolean,
  p_after_id integer,
  p_limit integer
)
RETURNS TABLE (id integer, appointment_id integer, body text)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  bound_re constant text :=
    '^fe2:[A-Za-z0-9_-]{1,32}:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]+:[A-Za-z0-9_-]{22}$';
BEGIN
  IF session_user IS DISTINCT FROM 'clinic_api'
     OR coalesce(current_setting('role', true), 'none') <> 'none'
     OR p_current_key_id IS NULL
     OR p_current_key_id !~ '^[A-Za-z0-9_-]{1,32}$'
     OR p_limit IS NULL OR p_limit < 1 OR p_limit > 1000 THEN
    RAISE EXCEPTION 'invalid medical encryption context'
      USING ERRCODE = '42501';
  END IF;

  -- Rows that are not yet bound fe2 packets (plaintext or fe1), plus fe2
  -- packets under another key id when re-encrypting after a rotation.
  IF p_table = 'visit_notes' THEN
    RETURN QUERY
      SELECT n.id, n.appointment_id, n.body
      FROM public.visit_notes n
      WHERE n.id > coalesce(p_after_id, 0)
        AND (
          n.body !~ bound_re
          OR (p_include_other_keys
              AND split_part(n.body, ':', 2) <> p_current_key_id)
        )
      ORDER BY n.id
      LIMIT p_limit;
  ELSIF p_table = 'prescriptions' THEN
    RETURN QUERY
      SELECT p.id, p.appointment_id, p.body
      FROM public.prescriptions p
      WHERE p.id > coalesce(p_after_id, 0)
        AND (
          p.body !~ bound_re
          OR (p_include_other_keys
              AND split_part(p.body, ':', 2) <> p_current_key_id)
        )
      ORDER BY p.id
      LIMIT p_limit;
  ELSE
    RAISE EXCEPTION 'invalid medical table'
      USING ERRCODE = '42501';
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION public.medical_body_replace(
  p_table text,
  p_id integer,
  p_old_body text,
  p_new_body text
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  changed integer;
BEGIN
  IF session_user IS DISTINCT FROM 'clinic_api'
     OR coalesce(current_setting('role', true), 'none') <> 'none'
     OR p_id IS NULL OR p_old_body IS NULL
     OR p_new_body IS NULL
     OR char_length(p_new_body) > 24000
     OR p_new_body !~ '^fe2:[A-Za-z0-9_-]{1,32}:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]+:[A-Za-z0-9_-]{22}$' THEN
    RAISE EXCEPTION 'invalid medical encryption context'
      USING ERRCODE = '42501';
  END IF;

  IF p_table = 'visit_notes' THEN
    UPDATE public.visit_notes SET body = p_new_body
    WHERE visit_notes.id = p_id AND visit_notes.body = p_old_body;
  ELSIF p_table = 'prescriptions' THEN
    UPDATE public.prescriptions SET body = p_new_body
    WHERE prescriptions.id = p_id AND prescriptions.body = p_old_body;
  ELSE
    RAISE EXCEPTION 'invalid medical table'
      USING ERRCODE = '42501';
  END IF;
  GET DIAGNOSTICS changed = ROW_COUNT;
  RETURN changed = 1;
END;
$function$;

REVOKE ALL ON FUNCTION public.medical_bodies_to_encrypt(text, text, boolean, integer, integer)
  FROM PUBLIC, app_guest, app_patient, app_doctor, app_registrar, app_admin;
REVOKE ALL ON FUNCTION public.medical_body_replace(text, integer, text, text)
  FROM PUBLIC, app_guest, app_patient, app_doctor, app_registrar, app_admin;
GRANT EXECUTE ON FUNCTION public.medical_bodies_to_encrypt(text, text, boolean, integer, integer)
  TO clinic_api;
GRANT EXECUTE ON FUNCTION public.medical_body_replace(text, integer, text, text)
  TO clinic_api;
