\set socket_proxy_db_password `cat /run/secrets/socket_proxy_db_password`
SET log_statement = 'none';
ALTER ROLE clinic_socket_proxy PASSWORD :'socket_proxy_db_password';
