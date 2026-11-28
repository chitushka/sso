DROP TRIGGER IF EXISTS security_audit ON oauth_authorization_codes;
ALTER TABLE refresh_tokens DROP COLUMN IF EXISTS auth_version;
ALTER TABLE oauth_authorization_codes DROP COLUMN IF EXISTS auth_version;
