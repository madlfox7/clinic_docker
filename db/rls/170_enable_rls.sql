-- ==========================================================================
-- 170 - Enable / force RLS; final appointment UPDATE policies
-- ENABLE (and FORCE for appointments, visit_notes, prescriptions) ROW LEVEL SECURITY;
-- clinic_settings address CHECK; appointments_doctor_complete and the FINAL
-- appointments_registrar_update. Must run after 140.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

ALTER TABLE public.slots ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.clinic_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.clinic_settings DROP CONSTRAINT IF EXISTS clinic_settings_address_check;
ALTER TABLE public.clinic_settings
  ADD CONSTRAINT clinic_settings_address_check
  CHECK (length(btrim(address)) BETWEEN 0 AND 300);
ALTER TABLE public.services ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.work_hours ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.time_off ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.holidays ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.time_off_requests ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.appointments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.appointments FORCE ROW LEVEL SECURITY;
ALTER TABLE public.visit_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.visit_notes FORCE ROW LEVEL SECURITY;
ALTER TABLE public.prescriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.prescriptions FORCE ROW LEVEL SECURITY;

-- doctor may only mark own started visit (last 12 months) as completed
DROP POLICY IF EXISTS appointments_doctor_complete ON public.appointments;
CREATE POLICY appointments_doctor_complete ON public.appointments
  FOR UPDATE TO app_doctor
  USING (
    status = 'scheduled'
    AND starts_at <= CURRENT_TIMESTAMP
    AND starts_at > CURRENT_TIMESTAMP - INTERVAL '12 months'
    AND doctor_id IN (
      SELECT id FROM public.doctors
      WHERE user_id = NULLIF(current_setting('app.user_id', true), '')::int
    )
  )
  WITH CHECK (
    status = 'completed'
    AND doctor_id IN (
      SELECT id FROM public.doctors
      WHERE user_id = NULLIF(current_setting('app.user_id', true), '')::int
    )
  );

-- registrar may only cancel a scheduled future visit
DROP POLICY IF EXISTS appointments_registrar_update ON public.appointments;
CREATE POLICY appointments_registrar_update ON public.appointments
  FOR UPDATE TO app_registrar
  USING (status = 'scheduled' AND starts_at > CURRENT_TIMESTAMP)
  WITH CHECK (status = 'cancelled');
