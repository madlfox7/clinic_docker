-- ==========================================================================
-- 090 - Email change: table and guard trigger
-- email_change_requests (also in init.sql, IF NOT EXISTS), reject_unconfirmed_email_change
-- trigger on users: email changes only through confirm_email_change. Table REVOKE in 120.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

CREATE TABLE IF NOT EXISTS public.email_change_requests (
  id BIGSERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  new_email TEXT NOT NULL,
  old_token_hash BYTEA NOT NULL UNIQUE,
  new_token_hash BYTEA NOT NULL UNIQUE,
  old_confirmed_at TIMESTAMPTZ,
  new_confirmed_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE OR REPLACE FUNCTION public.reject_unconfirmed_email_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
  IF NEW.email IS DISTINCT FROM OLD.email
     AND current_setting('app.email_change', true) IS DISTINCT FROM 'allowed' THEN
    RAISE EXCEPTION 'email can only be changed by the account owner'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$function$;

DROP TRIGGER IF EXISTS users_reject_email_change ON public.users;
CREATE TRIGGER users_reject_email_change
  BEFORE UPDATE OF email ON public.users
  FOR EACH ROW
  EXECUTE FUNCTION public.reject_unconfirmed_email_change();
