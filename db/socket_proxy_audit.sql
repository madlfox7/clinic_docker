CREATE OR REPLACE FUNCTION public.record_socket_proxy_event(
  was_allowed boolean,
  request_method text,
  request_path text,
  deny_reason text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
  clean_method text := left(regexp_replace(coalesce(request_method, ''), '[^A-Za-z]', '', 'g'), 10);
  clean_path text := left(regexp_replace(coalesce(request_path, ''), '[^ -~]', '?', 'g'), 200);
  clean_reason text := left(regexp_replace(coalesce(deny_reason, ''), '[^ -~]', '?', 'g'), 60);
  event_reason text;
BEGIN
  IF session_user <> 'clinic_socket_proxy' THEN
    RAISE EXCEPTION 'socket proxy audit is only for clinic_socket_proxy'
      USING ERRCODE = '42501';
  END IF;
  IF was_allowed IS NULL OR clean_method = '' OR clean_path = '' THEN
    RAISE EXCEPTION 'invalid socket proxy audit event'
      USING ERRCODE = '22023';
  END IF;

  IF was_allowed THEN
    event_reason := clean_method || ' ' || clean_path;
  ELSE
    event_reason := clean_method || ' ' || clean_path || ' denied: ' || coalesce(nullif(clean_reason, ''), 'denied');
  END IF;

  INSERT INTO public.audit_events (
    actor_user_id, actor_role, action, target_type, target_id, reason
  )
  VALUES (
    NULL,
    'system',
    CASE WHEN was_allowed THEN 'socket_proxy.allow' ELSE 'socket_proxy.deny' END,
    'docker_api',
    NULL,
    left(event_reason, 300)
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.record_socket_proxy_event(boolean, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.record_socket_proxy_event(boolean, text, text, text) TO clinic_socket_proxy;
