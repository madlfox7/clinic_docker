-- ==========================================================================
-- 200 - Patient profiles
-- touch trigger, backfill, ENABLE + FORCE RLS, column grants and policies.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

-- Patient name and phone: FORCE RLS; patient and registrar edit full_name and phone only.
CREATE OR REPLACE FUNCTION public.touch_patient_profile()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
  NEW.updated_at := CURRENT_TIMESTAMP;
  RETURN NEW;
END;
$function$;

DROP TRIGGER IF EXISTS patient_profiles_touch ON public.patient_profiles;
CREATE TRIGGER patient_profiles_touch
  BEFORE UPDATE ON public.patient_profiles
  FOR EACH ROW
  EXECUTE FUNCTION public.touch_patient_profile();

-- Older patients: demo names, otherwise a placeholder to fix on /me.
INSERT INTO public.patient_profiles (user_id, full_name, phone)
SELECT u.id,
       CASE lower(u.email)
         WHEN 'pat@clinic.local' THEN 'Narek Hakobyan'
         WHEN 'pat2@clinic.local' THEN 'Ani Sargsyan'
         ELSE 'Patient ' || u.id
       END,
       CASE lower(u.email)
         WHEN 'pat@clinic.local' THEN '+374 10 123456'
         WHEN 'pat2@clinic.local' THEN '+374 10 654321'
         ELSE '+374 00 000000'
       END
FROM public.users AS u
WHERE u.role = 'patient'
ON CONFLICT DO NOTHING;

ALTER TABLE public.patient_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.patient_profiles FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.patient_profiles
  FROM PUBLIC, clinic_api, app_guest, app_patient, app_doctor, app_registrar, app_admin;
GRANT SELECT, UPDATE (full_name, phone) ON public.patient_profiles TO app_patient;
GRANT SELECT, UPDATE (full_name, phone) ON public.patient_profiles TO app_registrar;
GRANT SELECT (user_id, full_name) ON public.patient_profiles TO app_admin;

DROP POLICY IF EXISTS patient_profiles_patient_select ON public.patient_profiles;
DROP POLICY IF EXISTS patient_profiles_patient_update ON public.patient_profiles;
DROP POLICY IF EXISTS patient_profiles_registrar_select ON public.patient_profiles;
DROP POLICY IF EXISTS patient_profiles_registrar_update ON public.patient_profiles;
DROP POLICY IF EXISTS patient_profiles_admin_select ON public.patient_profiles;
CREATE POLICY patient_profiles_patient_select ON public.patient_profiles
  FOR SELECT TO app_patient
  USING (
    user_id = current_setting('app.user_id', true)::integer
    AND public.current_patient_is_active()
  );
CREATE POLICY patient_profiles_patient_update ON public.patient_profiles
  FOR UPDATE TO app_patient
  USING (
    user_id = current_setting('app.user_id', true)::integer
    AND public.current_patient_is_active()
  )
  WITH CHECK (
    user_id = current_setting('app.user_id', true)::integer
    AND public.current_patient_is_active()
  );
CREATE POLICY patient_profiles_registrar_select ON public.patient_profiles
  FOR SELECT TO app_registrar
  USING (
    EXISTS (SELECT 1 FROM public.users AS u WHERE u.id = user_id AND u.role = 'patient')
  );
CREATE POLICY patient_profiles_registrar_update ON public.patient_profiles
  FOR UPDATE TO app_registrar
  USING (
    EXISTS (SELECT 1 FROM public.users AS u WHERE u.id = user_id AND u.role = 'patient')
  )
  WITH CHECK (
    EXISTS (SELECT 1 FROM public.users AS u WHERE u.id = user_id AND u.role = 'patient')
  );
CREATE POLICY patient_profiles_admin_select ON public.patient_profiles
  FOR SELECT TO app_admin
  USING (true);
