-- ==========================================================================
-- 050 - Seed bootstrap
-- bootstrap_seed_admin, bootstrap_seed_user: used only by cli.seed through clinic_api.
-- REVOKE in 080, GRANT in 120.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

CREATE OR REPLACE FUNCTION public.bootstrap_seed_admin(
  seed_email text,
  replacement_hash text
)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  existing_admin_id integer;
  created_admin_id integer;
BEGIN
  IF session_user IS DISTINCT FROM 'clinic_api'
     OR seed_email IS DISTINCT FROM 'admin@clinic.local'
     OR replacement_hash IS NULL
     OR replacement_hash !~ '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$' THEN
    RAISE EXCEPTION 'invalid seed-admin context'
      USING ERRCODE = '42501';
  END IF;

  SELECT id INTO existing_admin_id
  FROM public.users
  WHERE email = seed_email AND role = 'admin';

  IF existing_admin_id IS NOT NULL THEN
    RETURN existing_admin_id;
  END IF;

  IF EXISTS (SELECT 1 FROM public.users) THEN
    RAISE EXCEPTION 'seed admin can only be bootstrapped into an empty users table'
      USING ERRCODE = '42501';
  END IF;

  INSERT INTO public.users (email, password_hash, role, blocked, email_verified_at)
  VALUES (seed_email, replacement_hash, 'admin', FALSE, CURRENT_TIMESTAMP)
  RETURNING id INTO created_admin_id;

  RETURN created_admin_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.bootstrap_seed_user(
  seed_email text,
  replacement_hash text,
  seed_role text
)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  existing_id integer;
  created_id integer;
  expected_role text;
BEGIN
  expected_role := CASE lower(seed_email)
    WHEN 'doc@clinic.local' THEN 'doctor'
    WHEN 'doc2@clinic.local' THEN 'doctor'
    WHEN 'doc3@clinic.local' THEN 'doctor'
    WHEN 'doc4@clinic.local' THEN 'doctor'
    WHEN 'doc5@clinic.local' THEN 'doctor'
    WHEN 'doc6@clinic.local' THEN 'doctor'
    WHEN 'doc7@clinic.local' THEN 'doctor'
    WHEN 'doc8@clinic.local' THEN 'doctor'
    WHEN 'pat@clinic.local' THEN 'patient'
    WHEN 'pat2@clinic.local' THEN 'patient'
    WHEN 'pat3@clinic.local' THEN 'patient'
    WHEN 'pat4@clinic.local' THEN 'patient'
    WHEN 'pat5@clinic.local' THEN 'patient'
    WHEN 'reg@clinic.local' THEN 'registrar'
    WHEN 'reg2@clinic.local' THEN 'registrar'
    ELSE NULL
  END;

  IF session_user IS DISTINCT FROM 'clinic_api'
     OR expected_role IS NULL
     OR seed_role IS DISTINCT FROM expected_role
     OR replacement_hash IS NULL
     OR replacement_hash !~ '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$' THEN
    RAISE EXCEPTION 'invalid seed-user context'
      USING ERRCODE = '42501';
  END IF;

  SELECT id INTO existing_id
  FROM public.users
  WHERE lower(email) = lower(seed_email);

  IF existing_id IS NULL THEN
    INSERT INTO public.users (email, password_hash, role, blocked, email_verified_at)
    VALUES (lower(seed_email), replacement_hash, seed_role, FALSE, CURRENT_TIMESTAMP)
    RETURNING id INTO created_id;
  ELSE
    created_id := existing_id;
  END IF;

  IF seed_role = 'patient' THEN
    INSERT INTO public.patient_profiles (user_id, full_name, phone)
    VALUES (
      created_id,
      CASE lower(seed_email)
        WHEN 'pat@clinic.local' THEN 'Narek Hakobyan'
        WHEN 'pat2@clinic.local' THEN 'Ani Sargsyan'
        WHEN 'pat3@clinic.local' THEN 'Gohar Manukyan'
        WHEN 'pat4@clinic.local' THEN 'Vahan Galstyan'
        WHEN 'pat5@clinic.local' THEN 'Tatev Hovhannisyan'
      END,
      CASE lower(seed_email)
        WHEN 'pat@clinic.local' THEN '+374 10 123456'
        WHEN 'pat2@clinic.local' THEN '+374 10 654321'
        WHEN 'pat3@clinic.local' THEN '+374 91 200003'
        WHEN 'pat4@clinic.local' THEN '+374 93 200004'
        WHEN 'pat5@clinic.local' THEN '+374 94 200005'
      END
    )
    ON CONFLICT DO NOTHING;
  END IF;

  RETURN created_id;
END;
$function$;
