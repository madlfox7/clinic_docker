-- ==========================================================================
-- 130 - Email normalization trigger
-- enforce_normalized_user_email trigger on users and a one-time lower(btrim()) backfill.
-- Part of db/rls.sql; run only through it (one transaction, file order).
-- ==========================================================================

CREATE OR REPLACE FUNCTION public.enforce_normalized_user_email()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  NEW.email := lower(btrim(coalesce(NEW.email, '')));
  IF NEW.email = ''
     OR position(' ' in NEW.email) > 0
     OR NEW.email !~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' THEN
    RAISE EXCEPTION 'invalid email'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS users_normalize_email ON public.users;
CREATE TRIGGER users_normalize_email
BEFORE INSERT OR UPDATE OF email ON public.users
FOR EACH ROW
EXECUTE FUNCTION public.enforce_normalized_user_email();

UPDATE public.users
SET email = lower(btrim(email))
WHERE email IS DISTINCT FROM lower(btrim(email));
