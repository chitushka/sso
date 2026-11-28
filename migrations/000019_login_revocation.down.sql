DROP TRIGGER IF EXISTS revoke_login_credentials ON users;
DROP FUNCTION IF EXISTS revoke_login_credentials();
DROP TRIGGER IF EXISTS advance_auth_version ON users;
DROP FUNCTION IF EXISTS advance_auth_version();
DROP TABLE IF EXISTS mfa_login_challenges;
ALTER TABLE users DROP COLUMN IF EXISTS auth_version;
