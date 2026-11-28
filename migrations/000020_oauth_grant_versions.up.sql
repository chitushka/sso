ALTER TABLE oauth_authorization_codes ADD COLUMN auth_version BIGINT NOT NULL DEFAULT 0 CHECK (auth_version >= 0);
ALTER TABLE refresh_tokens ADD COLUMN auth_version BIGINT NOT NULL DEFAULT 0 CHECK (auth_version >= 0);

CREATE TRIGGER security_audit AFTER INSERT OR UPDATE ON oauth_authorization_codes
    FOR EACH ROW EXECUTE FUNCTION write_security_audit();

-- Старые grants не содержат подтверждённой версии полномочий: их нельзя
-- перепривязать к текущей версии пользователя после уже состоявшегося отзыва.
UPDATE oauth_authorization_codes SET used_at=clock_timestamp() WHERE used_at IS NULL;
UPDATE refresh_tokens SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL;
ALTER TABLE oauth_authorization_codes ALTER COLUMN auth_version DROP DEFAULT;
ALTER TABLE refresh_tokens ALTER COLUMN auth_version DROP DEFAULT;
