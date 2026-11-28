ALTER TABLE users ADD COLUMN auth_version BIGINT NOT NULL DEFAULT 0 CHECK (auth_version >= 0);

CREATE TABLE mfa_login_challenges (
    token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    auth_version BIGINT NOT NULL CHECK (auth_version >= 0),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_mfa_login_challenges_user ON mfa_login_challenges(user_id);
CREATE INDEX idx_mfa_login_challenges_expiry ON mfa_login_challenges(expires_at);
CREATE TRIGGER security_audit AFTER INSERT ON mfa_login_challenges
    FOR EACH ROW EXECUTE FUNCTION write_security_audit();

-- Версия не зависит от точности часов и изменяется под блокировкой пользователя.
CREATE FUNCTION advance_auth_version() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    revoke_credentials BOOLEAN;
BEGIN
    revoke_credentials := NEW.password_hash IS DISTINCT FROM OLD.password_hash
        OR (NEW.status IS DISTINCT FROM OLD.status AND NEW.status <> 'active')
        OR NEW.tokens_invalid_before IS DISTINCT FROM OLD.tokens_invalid_before
        OR NEW.auth_version IS DISTINCT FROM OLD.auth_version;
    IF revoke_credentials OR NEW.status IS DISTINCT FROM OLD.status
        OR NEW.mfa_enabled IS DISTINCT FROM OLD.mfa_enabled
        OR NEW.mfa_secret IS DISTINCT FROM OLD.mfa_secret THEN
        NEW.auth_version := OLD.auth_version + 1;
    END IF;
    IF revoke_credentials THEN
        NEW.tokens_invalid_before := GREATEST(OLD.tokens_invalid_before + interval '1 microsecond', NEW.tokens_invalid_before, clock_timestamp());
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER advance_auth_version BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION advance_auth_version();

-- Отзыв и все его последствия фиксируются вместе; ошибка аудита откатывает их.
CREATE FUNCTION revoke_login_credentials() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM mfa_login_challenges WHERE user_id = NEW.id;
    IF NEW.tokens_invalid_before IS DISTINCT FROM OLD.tokens_invalid_before THEN
        UPDATE sessions SET revoked_at = clock_timestamp() WHERE user_id = NEW.id AND revoked_at IS NULL;
        UPDATE refresh_tokens SET revoked_at = clock_timestamp() WHERE user_id = NEW.id AND revoked_at IS NULL;
        UPDATE oauth_authorization_codes SET used_at = clock_timestamp() WHERE user_id = NEW.id AND used_at IS NULL;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER revoke_login_credentials AFTER UPDATE ON users
    FOR EACH ROW WHEN (OLD.auth_version IS DISTINCT FROM NEW.auth_version)
    EXECUTE FUNCTION revoke_login_credentials();
