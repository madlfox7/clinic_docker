-- ==========================================================================
-- 020 - Audit journal writers
-- record_audit_event, audit_view_window, record_audit_view (audit.view, advisory lock),
-- record_auth_event (sign-in journal). Grants in 080; chain trigger and append-only in init.sql.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

CREATE OR REPLACE FUNCTION public.record_audit_event(
  event_action text,
  target_type text,
  target_id integer
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  app_role text := current_setting('role', true);
  actor_role text;
BEGIN
  SELECT u.role INTO actor_role
  FROM public.users AS u
  WHERE u.id = actor_id;

  IF actor_role IS NULL
     OR app_role IS DISTINCT FROM ('app_' || actor_role)
     OR event_action IS NULL
     OR length(event_action) NOT BETWEEN 1 AND 80
     OR target_type IS NULL
     OR length(target_type) NOT BETWEEN 1 AND 80 THEN
    RAISE EXCEPTION 'invalid audit context or event'
      USING ERRCODE = '42501';
  END IF;

  -- only events the application itself emits, with targets the actor owns
  IF NOT (
    (event_action IN ('user.email_notifications')
      AND target_type = 'user' AND target_id = actor_id)
    OR (event_action = 'user.password_change'
      AND target_type IN ('user', actor_role) AND target_id = actor_id)
    OR (actor_role = 'patient' AND (
      (event_action IN ('appointment.book', 'appointment.cancel')
        AND target_type = 'appointment'
        AND EXISTS (SELECT 1 FROM public.appointments AS a
                    WHERE a.id = target_id AND a.patient_user_id = actor_id))
      OR (event_action IN ('medical.records.view', 'patient.profile.update')
        AND target_type = 'patient' AND target_id = actor_id)))
    OR (actor_role = 'registrar' AND (
      (event_action IN ('appointment.book', 'appointment.cancel')
        AND target_type = 'appointment'
        AND EXISTS (SELECT 1 FROM public.appointments AS a WHERE a.id = target_id))
      OR (event_action = 'patient.profile.update'
        AND target_type = 'patient'
        AND EXISTS (SELECT 1 FROM public.users AS u
                    WHERE u.id = target_id AND u.role = 'patient'))))
    OR (actor_role = 'doctor' AND (
      (event_action IN ('medical.records.view', 'medical.note.save',
                        'medical.prescription.add', 'appointment.complete')
        AND target_type = 'appointment'
        AND EXISTS (SELECT 1 FROM public.appointments AS a
                    JOIN public.doctors AS d ON d.id = a.doctor_id
                    WHERE a.id = target_id AND d.user_id = actor_id))
      OR (event_action = 'medical.patient_history.view'
        AND target_type = 'patient'
        AND EXISTS (SELECT 1 FROM public.appointments AS a
                    JOIN public.doctors AS d ON d.id = a.doctor_id
                    WHERE a.patient_user_id = target_id AND d.user_id = actor_id))
      OR (event_action = 'schedule.time_off_request.submit'
        AND target_type = 'time_off_request'
        AND EXISTS (SELECT 1 FROM public.time_off_requests AS r
                    JOIN public.doctors AS d ON d.id = r.doctor_id
                    WHERE r.id = target_id AND d.user_id = actor_id))))
    OR (actor_role = 'admin' AND event_action IN (
      'user.password_link', 'user.block', 'user.unblock',
      'service.create', 'service.update', 'service.activate',
      'service.deactivate', 'service.delete',
      'doctor.update', 'doctor.activate', 'doctor.deactivate',
      'clinic.settings.update',
      'schedule.work_hours.save', 'schedule.work_hours.apply',
      'schedule.time_off.add', 'schedule.time_off_request.approved',
      'schedule.time_off_request.rejected', 'schedule.holiday.save',
      'schedule.slots.generate',
      'appointment.cancel', 'appointment.cancel_future'))
  ) THEN
    RAISE EXCEPTION 'audit event is not allowed for this role'
      USING ERRCODE = '42501';
  END IF;

  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id
  )
  VALUES (actor_id, actor_role, event_action, target_type, target_id);
END;
$function$;

-- audit.view: views of /admin/audit are journaled with the filter bit mask, never the values.
-- The same mask is written again only after audit_view_window (a constant the api can't change).
CREATE OR REPLACE FUNCTION public.audit_view_window()
RETURNS interval
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public, pg_temp
AS $function$
  SELECT interval '10 minutes'
$function$;

CREATE OR REPLACE FUNCTION public.record_audit_view(filter_mask integer)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  actor_id integer := NULLIF(current_setting('app.user_id', true), '')::integer;
  app_role text := current_setting('role', true);
  actor_role text;
BEGIN
  SELECT u.role INTO actor_role
  FROM public.users AS u
  WHERE u.id = actor_id;

  IF actor_role IS DISTINCT FROM 'admin'
     OR app_role IS DISTINCT FROM 'app_admin' THEN
    RAISE EXCEPTION 'invalid audit context'
      USING ERRCODE = '42501';
  END IF;
  IF filter_mask IS NULL OR filter_mask NOT BETWEEN 0 AND 127 THEN
    RAISE EXCEPTION 'invalid audit view filter mask'
      USING ERRCODE = '22023';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtext('audit.view'), actor_id);
  IF EXISTS (
    SELECT 1 FROM public.audit_events
    WHERE action = 'audit.view'
      AND actor_user_id = actor_id
      AND target_id = filter_mask
      AND created_at > CURRENT_TIMESTAMP - public.audit_view_window()
  ) THEN
    RETURN FALSE;
  END IF;

  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id
  )
  VALUES (actor_id, 'admin', 'audit.view', 'audit_log', filter_mask);
  RETURN TRUE;
END;
$function$;

-- Sign-in journal, called only from the DEFINER auth functions; a journal error never changes the answer.
CREATE OR REPLACE FUNCTION public.record_auth_event(
  event_action text,
  event_user_id integer,
  event_role text,
  event_reason text,
  event_source text
)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  short_source text := left(event_source, 64);
BEGIN
  BEGIN
    IF event_action = 'auth.rate_limited' AND EXISTS (
      SELECT 1 FROM public.audit_events
      WHERE action = 'auth.rate_limited'
        AND created_at > CURRENT_TIMESTAMP - INTERVAL '15 minutes'
        AND reason IS NOT DISTINCT FROM event_reason
        AND source IS NOT DISTINCT FROM short_source
        AND actor_user_id IS NOT DISTINCT FROM event_user_id
    ) THEN
      RETURN;
    END IF;
    INSERT INTO public.audit_events (
      actor_user_id, actor_role, action, target_type, target_id, reason, source
    )
    VALUES (
      event_user_id,
      CASE WHEN event_user_id IS NULL THEN 'anonymous' ELSE event_role END,
      event_action,
      'user',
      event_user_id,
      event_reason,
      short_source
    );
  EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'auth audit failed';
  END;
END;
$function$;

REVOKE ALL ON FUNCTION public.record_auth_event(text, integer, text, text, text) FROM PUBLIC;
