-- Same pattern as set_api_password.sql.
\set audit_db_password `cat /run/secrets/audit_db_password`
SET log_statement = 'none';
ALTER ROLE clinic_auditor PASSWORD :'audit_db_password';
