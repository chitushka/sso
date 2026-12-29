-- Начальная схема для установки с нуля; содержит только текущую модель данных.
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

CREATE FUNCTION public.advance_auth_version() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    revoke_credentials BOOLEAN;
BEGIN
	IF NEW.email IS DISTINCT FROM OLD.email THEN
		NEW.email_verified := false;
	END IF;
    revoke_credentials := NEW.password_hash IS DISTINCT FROM OLD.password_hash
		OR NEW.email IS DISTINCT FROM OLD.email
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

CREATE FUNCTION public.revoke_login_credentials() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    DELETE FROM mfa_login_challenges WHERE user_id = NEW.id;
    IF NEW.tokens_invalid_before IS DISTINCT FROM OLD.tokens_invalid_before THEN
        UPDATE sessions SET revoked_at = clock_timestamp() WHERE user_id = NEW.id AND revoked_at IS NULL;
        UPDATE refresh_tokens SET revoked_at = clock_timestamp() WHERE user_id = NEW.id AND revoked_at IS NULL;
        UPDATE oauth_authorization_codes SET used_at = clock_timestamp() WHERE user_id = NEW.id AND used_at IS NULL;
		UPDATE one_time_tokens SET used_at = clock_timestamp() WHERE user_id = NEW.id AND used_at IS NULL;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.write_security_audit() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    row_data JSONB;
    target TEXT;
BEGIN
    IF TG_OP = 'UPDATE' AND OLD IS NOT DISTINCT FROM NEW THEN
        RETURN NEW;
    END IF;

    row_data := CASE WHEN TG_OP = 'DELETE' THEN to_jsonb(OLD) ELSE to_jsonb(NEW) END;
    target := COALESCE(
        NULLIF(row_data->>'id', ''),
        NULLIF(concat_ws(':',
            NULLIF(row_data->>'user_id', ''),
            NULLIF(row_data->>'role_id', ''),
            NULLIF(row_data->>'permission_id', ''),
            NULLIF(row_data->>'group_id', ''),
            NULLIF(row_data->>'provider_id', ''),
            NULLIF(row_data->>'client_id', '')
        ), ''),
        'row'
    );

    INSERT INTO audit_logs(actor_user_id, action, target_type, target_id, ip, user_agent)
    VALUES (NULLIF(current_setting('sso.actor_user_id', true), '')::uuid,
        'security.' || TG_TABLE_NAME || '.' || lower(TG_OP), TG_TABLE_NAME, target,
        NULLIF(current_setting('sso.audit_ip', true), ''),
        NULLIF(current_setting('sso.audit_user_agent', true), ''));

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TABLE public.audit_logs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    actor_user_id uuid,
    action text NOT NULL,
    target_type text NOT NULL,
    target_id text NOT NULL,
    ip text,
    user_agent text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
) PARTITION BY RANGE (created_at);

CREATE TABLE public.broker_login_states (
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    state_hash bytea NOT NULL,
    provider_code text NOT NULL,
    provider_id uuid NOT NULL,
    nonce_hash bytea NOT NULL CHECK (octet_length(nonce_hash) = 32),
    continue_url text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT broker_login_states_state_hash_check CHECK ((octet_length(state_hash) = 32))
);

CREATE TABLE public.encryption_key_metadata (
    id smallint NOT NULL,
    verifier text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT encryption_key_metadata_id_check CHECK ((id = 1))
);

CREATE TABLE public.federated_identities (
    provider_id uuid NOT NULL,
    external_subject text NOT NULL,
    user_id uuid NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.group_roles (
    group_id uuid NOT NULL,
    role_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.groups (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    code text NOT NULL,
    name text NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.identity_providers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    code text NOT NULL,
    name text NOT NULL,
    type text DEFAULT 'oidc'::text NOT NULL,
    client_id text NOT NULL,
    client_secret text DEFAULT ''::text NOT NULL,
    authorize_url text DEFAULT ''::text NOT NULL,
    token_url text DEFAULT ''::text NOT NULL,
    userinfo_url text DEFAULT ''::text NOT NULL,
    issuer text DEFAULT ''::text NOT NULL,
    jwks_url text DEFAULT ''::text NOT NULL,
    scopes text DEFAULT 'openid profile email'::text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT identity_providers_type_check CHECK ((type = ANY (ARRAY['google'::text, 'github'::text, 'oidc'::text])))
);

CREATE TABLE public.ldap_group_mappings (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    provider_id uuid NOT NULL,
    ldap_group text NOT NULL,
    group_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.ldap_providers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    host text NOT NULL,
    port integer DEFAULT 389 NOT NULL,
    use_tls boolean DEFAULT false NOT NULL,
    start_tls boolean DEFAULT false NOT NULL,
    bind_dn text NOT NULL,
    bind_password text NOT NULL,
    base_dn text NOT NULL,
    user_filter text DEFAULT '(&(objectClass=user)(sAMAccountName={username}))'::text NOT NULL,
    username_attribute text DEFAULT 'sAMAccountName'::text NOT NULL,
    email_attribute text DEFAULT 'mail'::text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    group_attribute text DEFAULT 'memberOf'::text NOT NULL,
    CONSTRAINT ldap_providers_check CHECK ((NOT (use_tls AND start_tls))),
    CONSTRAINT ldap_providers_port_check CHECK (((port > 0) AND (port <= 65535)))
);

CREATE TABLE public.mfa_login_challenges (
    token_hash text NOT NULL,
    user_id uuid NOT NULL,
    auth_version bigint NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT mfa_login_challenges_auth_version_check CHECK ((auth_version >= 0)),
    CONSTRAINT mfa_login_challenges_token_hash_check CHECK ((length(token_hash) = 64))
);

CREATE TABLE public.mfa_recovery_codes (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    code_hash text NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.oauth_authorization_codes (
    proof jsonb NOT NULL DEFAULT '{}',
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    code_hash text NOT NULL,
    client_id text NOT NULL,
    user_id uuid NOT NULL,
    redirect_uri text NOT NULL,
    scope text NOT NULL,
    code_challenge text DEFAULT ''::text NOT NULL,
    code_challenge_method text DEFAULT ''::text NOT NULL,
    nonce text DEFAULT ''::text NOT NULL,
    auth_time timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    auth_version bigint NOT NULL,
    CONSTRAINT oauth_authorization_codes_auth_version_check CHECK ((auth_version >= 0))
);

CREATE TABLE public.oauth_authorization_requests (
    requirements jsonb NOT NULL DEFAULT '{}', started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    client_instance_id uuid NOT NULL,
    request_hash text NOT NULL,
    response_type text NOT NULL,
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    scope text DEFAULT ''::text NOT NULL,
    state text DEFAULT ''::text NOT NULL,
    code_challenge text DEFAULT ''::text NOT NULL,
    code_challenge_method text DEFAULT ''::text NOT NULL,
    nonce text DEFAULT ''::text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT oauth_authorization_requests_request_hash_check CHECK ((length(request_hash) = 64))
);

CREATE TABLE public.oauth_clients (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    client_id text NOT NULL,
    client_secret_hash text,
    name text NOT NULL,
    type text NOT NULL,
    redirect_uris text[] DEFAULT '{}'::text[] NOT NULL,
    allowed_scopes text[] DEFAULT '{}'::text[] NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    post_logout_redirect_uris text[] DEFAULT '{}'::text[] NOT NULL,
    backchannel_logout_uri text DEFAULT ''::text NOT NULL,
    skip_consent boolean DEFAULT false NOT NULL,
    CONSTRAINT oauth_clients_type_check CHECK ((type = ANY (ARRAY['confidential'::text, 'public'::text])))
);

CREATE TABLE public.oidc_signing_keys (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    kid text NOT NULL,
    alg text NOT NULL,
    private_key_pem text NOT NULL,
    public_key_pem text NOT NULL,
    status text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone,
    CONSTRAINT oidc_signing_keys_alg_check CHECK ((alg = 'RS256'::text)),
    CONSTRAINT oidc_signing_keys_status_check CHECK ((status = ANY (ARRAY['active'::text, 'retiring'::text, 'retired'::text])))
);

CREATE TABLE public.one_time_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    purpose text NOT NULL,
    token_hash text NOT NULL,
	email text NOT NULL,
	auth_version bigint NOT NULL CHECK (auth_version >= 0),
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT one_time_tokens_purpose_check CHECK ((purpose = ANY (ARRAY['password_reset'::text, 'email_verify'::text])))
);

CREATE TABLE public.permissions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    code text NOT NULL,
    resource text NOT NULL,
    action text NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.rate_limit_buckets (
    key_hash bytea NOT NULL,
    tokens double precision NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT rate_limit_buckets_key_hash_check CHECK ((octet_length(key_hash) = 32)),
    CONSTRAINT rate_limit_buckets_tokens_check CHECK ((tokens >= (0)::double precision))
);

CREATE TABLE public.refresh_tokens (
    proof jsonb NOT NULL DEFAULT '{}',
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    token_hash text NOT NULL,
    family_id uuid NOT NULL,
    user_id uuid NOT NULL,
    client_id text NOT NULL,
    scope text DEFAULT ''::text NOT NULL,
    auth_time timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    rotated_at timestamp with time zone,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    auth_version bigint NOT NULL,
    CONSTRAINT refresh_tokens_auth_version_check CHECK ((auth_version >= 0))
);

CREATE TABLE public.role_permissions (
    role_id uuid NOT NULL,
    permission_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.roles (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    code text NOT NULL,
    name text NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.sessions (
    last_activity timestamptz NOT NULL DEFAULT clock_timestamp(),
    mfa_version bigint,
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    token_hash text NOT NULL,
    ip text,
    user_agent text,
    auth_time timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.user_consents (
    user_id uuid NOT NULL,
    client_id text NOT NULL,
    scopes text DEFAULT ''::text NOT NULL,
    granted_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.user_groups (
    user_id uuid NOT NULL,
    group_id uuid NOT NULL,
    source text DEFAULT 'manual'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.user_roles (
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.users (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    username text NOT NULL,
    email text NOT NULL,
    password_hash text,
    status text DEFAULT 'active'::text NOT NULL,
    source text DEFAULT 'local'::text NOT NULL,
    ldap_provider_id uuid,
    ldap_dn text,
    ldap_object_id text,
    ldap_checked_at timestamptz,
    ldap_synced_at timestamptz,
    CONSTRAINT ldap_object_required CHECK ((source='ldap') = (ldap_object_id IS NOT NULL AND ldap_object_id <> '')),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    last_login_at timestamp with time zone,
    first_name text DEFAULT ''::text NOT NULL,
    last_name text DEFAULT ''::text NOT NULL,
    attributes jsonb DEFAULT '{}'::jsonb NOT NULL,
    email_verified boolean DEFAULT false NOT NULL,
    mfa_enabled boolean DEFAULT false NOT NULL,
    mfa_secret text DEFAULT ''::text NOT NULL,
    tokens_invalid_before timestamp with time zone,
    mfa_last_used_counter bigint DEFAULT 0 NOT NULL,
    auth_version bigint DEFAULT 0 NOT NULL,
    CONSTRAINT users_auth_version_check CHECK ((auth_version >= 0)),
    CONSTRAINT users_ldap_identity_consistent CHECK ((((source = 'ldap'::text) AND (ldap_provider_id IS NOT NULL) AND (ldap_dn IS NOT NULL) AND (btrim(ldap_dn) <> ''::text)) OR ((source <> 'ldap'::text) AND (ldap_provider_id IS NULL) AND (ldap_dn IS NULL)))),
    CONSTRAINT users_mfa_counter_check CHECK ((mfa_last_used_counter >= 0)),
    CONSTRAINT users_source_check CHECK ((source = ANY (ARRAY['local'::text, 'ldap'::text, 'federated'::text]))),
    CONSTRAINT users_status_check CHECK ((status = ANY (ARRAY['active'::text, 'blocked'::text, 'pending'::text, 'deleted'::text])))
);

ALTER TABLE public.audit_logs ADD CONSTRAINT audit_logs_pkey PRIMARY KEY (created_at,id);
CREATE INDEX audit_actor_time ON public.audit_logs(actor_user_id,created_at DESC,id DESC) WHERE actor_user_id IS NOT NULL;
CREATE INDEX audit_action_time ON public.audit_logs(action,created_at DESC,id DESC);
CREATE FUNCTION public.prepare_audit_months() RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    start_month date := date_trunc('month',now() AT TIME ZONE 'UTC')::date;
    m date;
    part text;
BEGIN
    PERFORM pg_advisory_xact_lock(14339211);
    FOR i IN 0..3 LOOP
        m := start_month + make_interval(months => i);
        part := 'audit_logs_' || to_char(m,'YYYYMM');
        IF to_regclass('public.' || part) IS NULL THEN
            EXECUTE format('CREATE TABLE public.%I PARTITION OF public.audit_logs FOR VALUES FROM (%L) TO (%L)',
                part, m::timestamp AT TIME ZONE 'UTC', (m+interval '1 month') AT TIME ZONE 'UTC');
        END IF;
    END LOOP;
END;
$$;
REVOKE EXECUTE ON FUNCTION public.prepare_audit_months() FROM PUBLIC;
SELECT public.prepare_audit_months();
CREATE TABLE public.audit_logs_default PARTITION OF public.audit_logs DEFAULT;

CREATE INDEX sessions_active_user ON public.sessions(user_id,created_at DESC) WHERE revoked_at IS NULL;
CREATE INDEX codes_unused_user ON public.oauth_authorization_codes(user_id) WHERE used_at IS NULL;
CREATE INDEX users_created ON public.users(created_at DESC,id DESC);
CREATE INDEX sessions_expiry ON public.sessions(expires_at);
CREATE INDEX sessions_revoked ON public.sessions(revoked_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX codes_expiry ON public.oauth_authorization_codes(expires_at);
CREATE INDEX refresh_expiry ON public.refresh_tokens(expires_at);
CREATE INDEX refresh_revoked ON public.refresh_tokens(revoked_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX one_time_expiry ON public.one_time_tokens(expires_at);
CREATE INDEX one_time_used ON public.one_time_tokens(used_at) WHERE used_at IS NOT NULL;

ALTER TABLE ONLY public.broker_login_states
    ADD CONSTRAINT broker_login_states_pkey PRIMARY KEY (state_hash);

ALTER TABLE ONLY public.encryption_key_metadata
    ADD CONSTRAINT encryption_key_metadata_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.federated_identities
    ADD CONSTRAINT federated_identities_pkey PRIMARY KEY (provider_id, external_subject);

ALTER TABLE ONLY public.group_roles
    ADD CONSTRAINT group_roles_pkey PRIMARY KEY (group_id, role_id);

ALTER TABLE ONLY public.groups
    ADD CONSTRAINT groups_code_key UNIQUE (code);

ALTER TABLE ONLY public.groups
    ADD CONSTRAINT groups_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.identity_providers
    ADD CONSTRAINT identity_providers_code_key UNIQUE (code);

ALTER TABLE ONLY public.identity_providers
    ADD CONSTRAINT identity_providers_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.ldap_group_mappings
    ADD CONSTRAINT ldap_group_mappings_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.ldap_group_mappings
    ADD CONSTRAINT ldap_group_mappings_provider_id_ldap_group_group_id_key UNIQUE (provider_id, ldap_group, group_id);

ALTER TABLE ONLY public.ldap_providers
    ADD CONSTRAINT ldap_providers_name_key UNIQUE (name);

ALTER TABLE ONLY public.ldap_providers
    ADD CONSTRAINT ldap_providers_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.mfa_login_challenges
    ADD CONSTRAINT mfa_login_challenges_pkey PRIMARY KEY (token_hash);

ALTER TABLE ONLY public.mfa_recovery_codes
    ADD CONSTRAINT mfa_recovery_codes_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oauth_authorization_codes
    ADD CONSTRAINT oauth_authorization_codes_code_hash_key UNIQUE (code_hash);

ALTER TABLE ONLY public.oauth_authorization_codes
    ADD CONSTRAINT oauth_authorization_codes_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oauth_authorization_requests
    ADD CONSTRAINT oauth_authorization_requests_pkey PRIMARY KEY (request_hash);

ALTER TABLE ONLY public.oauth_clients
    ADD CONSTRAINT oauth_clients_client_id_key UNIQUE (client_id);

ALTER TABLE ONLY public.oauth_clients
    ADD CONSTRAINT oauth_clients_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oidc_signing_keys
    ADD CONSTRAINT oidc_signing_keys_kid_key UNIQUE (kid);

ALTER TABLE ONLY public.oidc_signing_keys
    ADD CONSTRAINT oidc_signing_keys_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.one_time_tokens
    ADD CONSTRAINT one_time_tokens_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.one_time_tokens
    ADD CONSTRAINT one_time_tokens_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY public.permissions
    ADD CONSTRAINT permissions_code_key UNIQUE (code);

ALTER TABLE ONLY public.permissions
    ADD CONSTRAINT permissions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.permissions
    ADD CONSTRAINT permissions_resource_action_key UNIQUE (resource, action);

ALTER TABLE ONLY public.rate_limit_buckets
    ADD CONSTRAINT rate_limit_buckets_pkey PRIMARY KEY (key_hash);

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT role_permissions_pkey PRIMARY KEY (role_id, permission_id);

ALTER TABLE ONLY public.roles
    ADD CONSTRAINT roles_code_key UNIQUE (code);

ALTER TABLE ONLY public.roles
    ADD CONSTRAINT roles_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY public.user_consents
    ADD CONSTRAINT user_consents_pkey PRIMARY KEY (user_id, client_id);

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT user_groups_pkey PRIMARY KEY (user_id, group_id);

ALTER TABLE ONLY public.user_roles
    ADD CONSTRAINT user_roles_pkey PRIMARY KEY (user_id, role_id);

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);


CREATE UNIQUE INDEX ldap_one_enabled ON public.ldap_providers ((true)) WHERE enabled;

CREATE INDEX broker_login_states_expires_at_idx ON public.broker_login_states USING btree (expires_at);

CREATE INDEX idx_federated_identities_user ON public.federated_identities USING btree (user_id);

CREATE INDEX idx_ldap_providers_enabled ON public.ldap_providers USING btree (enabled);

CREATE INDEX idx_mfa_login_challenges_expiry ON public.mfa_login_challenges USING btree (expires_at);

CREATE INDEX idx_mfa_login_challenges_user ON public.mfa_login_challenges USING btree (user_id);

CREATE INDEX idx_mfa_recovery_codes_user ON public.mfa_recovery_codes USING btree (user_id);

CREATE INDEX idx_oidc_signing_keys_status ON public.oidc_signing_keys USING btree (status);

CREATE INDEX idx_one_time_tokens_user ON public.one_time_tokens USING btree (user_id, purpose);

CREATE INDEX idx_refresh_tokens_family_id ON public.refresh_tokens USING btree (family_id);

CREATE INDEX idx_refresh_tokens_user_id ON public.refresh_tokens USING btree (user_id);

CREATE INDEX idx_role_permissions_permission_id ON public.role_permissions USING btree (permission_id);

CREATE INDEX idx_user_groups_group ON public.user_groups USING btree (group_id);

CREATE INDEX idx_user_roles_role_id ON public.user_roles USING btree (role_id);

CREATE INDEX idx_users_ldap_provider_id ON public.users USING btree (ldap_provider_id);

CREATE UNIQUE INDEX idx_users_normalized_username ON public.users USING btree (lower(username));

CREATE INDEX oauth_authorization_requests_expires_at_idx ON public.oauth_authorization_requests USING btree (expires_at);

CREATE INDEX rate_limit_buckets_expires_at_idx ON public.rate_limit_buckets USING btree (expires_at);

CREATE UNIQUE INDEX uq_oidc_signing_keys_active ON public.oidc_signing_keys USING btree (status) WHERE (status = 'active'::text);

CREATE UNIQUE INDEX uq_users_email_normalized ON public.users USING btree (lower(email)) WHERE ((email <> ''::text) AND (status <> 'deleted'::text));

CREATE UNIQUE INDEX users_ldap_identity_unique ON public.users (ldap_provider_id, ldap_object_id) WHERE source='ldap';
CREATE INDEX users_ldap_sync ON public.users (ldap_provider_id, ldap_checked_at NULLS FIRST, id) WHERE source='ldap' AND status='active';
CREATE INDEX users_ldap_lag ON public.users (ldap_provider_id, ldap_synced_at NULLS FIRST, created_at) WHERE source='ldap' AND status='active';

CREATE TRIGGER advance_auth_version BEFORE UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.advance_auth_version();

CREATE TRIGGER revoke_login_credentials AFTER UPDATE ON public.users FOR EACH ROW WHEN ((old.auth_version IS DISTINCT FROM new.auth_version)) EXECUTE FUNCTION public.revoke_login_credentials();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.encryption_key_metadata FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.federated_identities FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.group_roles FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.groups FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.identity_providers FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.ldap_group_mappings FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.ldap_providers FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT ON public.mfa_login_challenges FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.mfa_recovery_codes FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR UPDATE ON public.oauth_authorization_codes FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.oauth_clients FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.oidc_signing_keys FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR UPDATE ON public.one_time_tokens FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.permissions FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR UPDATE ON public.refresh_tokens FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.role_permissions FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.roles FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR UPDATE OF revoked_at,token_hash,user_id,expires_at,auth_time,mfa_version ON public.sessions FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.user_consents FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.user_groups FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.user_roles FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

CREATE TRIGGER security_audit AFTER INSERT OR DELETE OR UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();

ALTER TABLE ONLY public.broker_login_states
    ADD CONSTRAINT broker_login_states_provider_id_fkey FOREIGN KEY (provider_id) REFERENCES public.identity_providers(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.broker_login_states
    ADD CONSTRAINT broker_login_states_provider_code_fkey FOREIGN KEY (provider_code) REFERENCES public.identity_providers(code) ON UPDATE CASCADE ON DELETE CASCADE;

ALTER TABLE ONLY public.federated_identities
    ADD CONSTRAINT federated_identities_provider_id_fkey FOREIGN KEY (provider_id) REFERENCES public.identity_providers(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.federated_identities
    ADD CONSTRAINT federated_identities_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.users
    ADD CONSTRAINT fk_users_ldap_provider FOREIGN KEY (ldap_provider_id) REFERENCES public.ldap_providers(id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.group_roles
    ADD CONSTRAINT group_roles_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.groups(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.group_roles
    ADD CONSTRAINT group_roles_role_id_fkey FOREIGN KEY (role_id) REFERENCES public.roles(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.ldap_group_mappings
    ADD CONSTRAINT ldap_group_mappings_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.groups(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.ldap_group_mappings
    ADD CONSTRAINT ldap_group_mappings_provider_id_fkey FOREIGN KEY (provider_id) REFERENCES public.ldap_providers(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.mfa_login_challenges
    ADD CONSTRAINT mfa_login_challenges_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.mfa_recovery_codes
    ADD CONSTRAINT mfa_recovery_codes_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_authorization_codes
    ADD CONSTRAINT oauth_authorization_codes_client_id_fkey FOREIGN KEY (client_id) REFERENCES public.oauth_clients(client_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_authorization_codes
    ADD CONSTRAINT oauth_authorization_codes_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_authorization_requests
    ADD CONSTRAINT oauth_authorization_requests_client_id_fkey FOREIGN KEY (client_id) REFERENCES public.oauth_clients(client_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.one_time_tokens
    ADD CONSTRAINT one_time_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.refresh_tokens
	ADD CONSTRAINT refresh_tokens_client_id_fkey FOREIGN KEY (client_id) REFERENCES public.oauth_clients(client_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT role_permissions_permission_id_fkey FOREIGN KEY (permission_id) REFERENCES public.permissions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT role_permissions_role_id_fkey FOREIGN KEY (role_id) REFERENCES public.roles(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_consents
    ADD CONSTRAINT user_consents_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_consents
	ADD CONSTRAINT user_consents_client_id_fkey FOREIGN KEY (client_id) REFERENCES public.oauth_clients(client_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT user_groups_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.groups(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT user_groups_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_roles
    ADD CONSTRAINT user_roles_role_id_fkey FOREIGN KEY (role_id) REFERENCES public.roles(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_roles
    ADD CONSTRAINT user_roles_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

-- Встроенные роли и полный набор разрешений текущего приложения.
INSERT INTO public.roles(code,name,description) VALUES
    ('admin','Администратор','Полный доступ к управлению системой'),
    ('user','Пользователь','Обычный пользователь');

INSERT INTO public.permissions(code,resource,action,description) VALUES
    ('policy:require_mfa','policy','require_mfa','Требовать MFA для входа в приложения'),
    ('users:effective','users','effective','Просмотр источников эффективных прав'),
    ('users:bulk','users','bulk','Массовая блокировка и отзыв сессий'),
    ('users:export','users','export','Экспорт выбранных пользователей'),
    ('users:read','users','read','Просмотр пользователей'),
    ('users:create','users','create','Создание пользователей'),
    ('users:update','users','update','Изменение пользователей'),
    ('users:delete','users','delete','Удаление пользователей'),
    ('roles:read','roles','read','Просмотр ролей'),
    ('roles:create','roles','create','Создание ролей'),
    ('roles:update','roles','update','Изменение ролей'),
    ('roles:delete','roles','delete','Удаление ролей'),
    ('roles:assign','roles','assign','Назначение ролей'),
    ('permissions:read','permissions','read','Просмотр разрешений'),
    ('permissions:assign','permissions','assign','Назначение разрешений'),
    ('ldap:read','ldap','read','Просмотр LDAP-провайдеров'),
    ('ldap:create','ldap','create','Создание LDAP-провайдеров'),
    ('ldap:update','ldap','update','Изменение LDAP-провайдеров'),
    ('ldap:delete','ldap','delete','Удаление LDAP-провайдеров'),
    ('ldap:test','ldap','test','Проверка LDAP-провайдеров'),
    ('oauth_clients:read','oauth_clients','read','Просмотр OAuth-клиентов'),
    ('oauth_clients:create','oauth_clients','create','Создание OAuth-клиентов'),
    ('oauth_clients:update','oauth_clients','update','Изменение OAuth-клиентов'),
    ('oauth_clients:delete','oauth_clients','delete','Удаление OAuth-клиентов'),
    ('audit:read','audit','read','Просмотр аудита'),
    ('groups:read','groups','read','Просмотр групп'),
    ('groups:create','groups','create','Создание групп'),
    ('groups:update','groups','update','Изменение групп'),
    ('groups:delete','groups','delete','Удаление групп'),
    ('groups:assign','groups','assign','Назначение групп и их ролей'),
    ('identity_providers:read','identity_providers','read','Просмотр внешних поставщиков удостоверений'),
    ('identity_providers:create','identity_providers','create','Создание внешних поставщиков удостоверений'),
    ('identity_providers:update','identity_providers','update','Изменение внешних поставщиков удостоверений'),
    ('identity_providers:delete','identity_providers','delete','Удаление внешних поставщиков удостоверений'),
    ('metrics:read','metrics','read','Просмотр метрик Prometheus');

INSERT INTO public.role_permissions(role_id,permission_id)
SELECT r.id,p.id FROM public.roles r CROSS JOIN public.permissions p WHERE r.code='admin';

INSERT INTO public.role_permissions(role_id,permission_id)
SELECT r.id,p.id FROM public.roles r JOIN public.permissions p ON p.code='users:read' WHERE r.code='user';

-- Источник утверждений неизменяем: иной issuer или endpoint требует новой конфигурации.
CREATE FUNCTION public.protect_identity_source() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF ROW(NEW.code,NEW.type,NEW.client_id,NEW.authorize_url,NEW.token_url,NEW.userinfo_url,NEW.issuer,NEW.jwks_url)
       IS DISTINCT FROM ROW(OLD.code,OLD.type,OLD.client_id,OLD.authorize_url,OLD.token_url,OLD.userinfo_url,OLD.issuer,OLD.jwks_url) THEN
        RAISE EXCEPTION 'Источник внешней идентичности неизменяем' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_identity_source BEFORE UPDATE ON public.identity_providers FOR EACH ROW EXECUTE FUNCTION public.protect_identity_source();

ALTER TABLE public.oauth_authorization_requests ADD CONSTRAINT authorization_request_instance FOREIGN KEY (client_instance_id) REFERENCES public.oauth_clients(id) ON DELETE CASCADE;

CREATE TABLE public.session_clients (
    sid uuid REFERENCES public.sessions(id) ON DELETE CASCADE,
    client_uuid uuid REFERENCES public.oauth_clients(id) ON DELETE CASCADE,
    PRIMARY KEY (sid,client_uuid)
);
CREATE INDEX refresh_sid ON public.refresh_tokens ((proof->>'SID')) WHERE revoked_at IS NULL;
CREATE INDEX code_sid ON public.oauth_authorization_codes ((proof->>'SID')) WHERE used_at IS NULL;

CREATE TABLE public.delivery_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('logout','password_reset','email_verify')),
    user_id uuid NOT NULL,
    token_id uuid UNIQUE,
    sid uuid,
    client_uuid uuid,
    endpoint text,
    attempts integer NOT NULL DEFAULT 0,
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','sent','failed','expired','cancelled')),
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (sid,client_uuid)
);
CREATE INDEX delivery_due ON public.delivery_jobs(available_at) WHERE state IN ('queued','running');
CREATE INDEX delivery_expiry ON public.delivery_jobs(expires_at);

CREATE FUNCTION public.enqueue_mail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO public.delivery_jobs(kind,user_id,token_id,expires_at,available_at,attempts,state)
    VALUES(NEW.purpose,NEW.user_id,NEW.id,NEW.expires_at,clock_timestamp()+interval '1 minute',1,'running');
    RETURN NEW;
END $$;
CREATE TRIGGER enqueue_mail AFTER INSERT ON public.one_time_tokens
FOR EACH ROW EXECUTE FUNCTION public.enqueue_mail();

CREATE FUNCTION public.logout_session() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.refresh_tokens SET revoked_at=clock_timestamp()
        WHERE proof->>'SID'=NEW.id::text AND revoked_at IS NULL;
    UPDATE public.oauth_authorization_codes SET used_at=clock_timestamp()
        WHERE proof->>'SID'=NEW.id::text AND used_at IS NULL;
    INSERT INTO public.delivery_jobs(kind,user_id,sid,client_uuid,endpoint,expires_at)
        SELECT 'logout',NEW.user_id,NEW.id,c.id,c.backchannel_logout_uri,clock_timestamp()+interval '24 hours'
        FROM public.session_clients sc JOIN public.oauth_clients c ON c.id=sc.client_uuid
        WHERE sc.sid=NEW.id AND c.backchannel_logout_uri<>'';
    RETURN NEW;
END $$;
CREATE TRIGGER logout_session AFTER UPDATE OF revoked_at ON public.sessions
FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
EXECUTE FUNCTION public.logout_session();

CREATE VIEW public.effective_roles AS
 SELECT user_id,role_id,NULL::uuid AS group_id,'direct'::text AS source FROM public.user_roles
 UNION ALL SELECT ug.user_id,gr.role_id,ug.group_id,ug.source FROM public.user_groups ug JOIN public.group_roles gr USING(group_id);
CREATE VIEW public.mfa_required_users AS
 SELECT DISTINCT er.user_id FROM public.effective_roles er JOIN public.role_permissions rp USING(role_id)
 JOIN public.permissions p ON p.id=rp.permission_id WHERE p.code='policy:require_mfa';

CREATE TABLE public.security_keys (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
 credential_id bytea UNIQUE NOT NULL,
 credential jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX security_keys_user ON public.security_keys(user_id);
CREATE TRIGGER security_audit AFTER INSERT OR UPDATE OR DELETE ON public.security_keys FOR EACH ROW EXECUTE FUNCTION public.write_security_audit();
CREATE TABLE public.key_challenges (
 binding text PRIMARY KEY,
 user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
 auth_version bigint NOT NULL,
 ceremony jsonb NOT NULL,
 expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '2 minutes'
);
CREATE INDEX key_challenges_expiry ON public.key_challenges(expires_at);

CREATE FUNCTION public.clear_disabled_keys() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 DELETE FROM public.security_keys WHERE user_id=NEW.id;
 DELETE FROM public.key_challenges WHERE user_id=NEW.id;
 RETURN NEW;
END $$;
CREATE TRIGGER clear_disabled_keys AFTER UPDATE ON public.users
 FOR EACH ROW WHEN ((OLD.mfa_enabled AND NOT NEW.mfa_enabled) OR NEW.status='deleted')
 EXECUTE FUNCTION public.clear_disabled_keys();
