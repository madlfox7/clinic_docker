\set backup_db_password `cat /run/secrets/backup_db_password`
SET log_statement = 'none';
ALTER ROLE clinic_backup PASSWORD :'backup_db_password';
