-- Полный откат начальной схемы; расширение PostgreSQL остаётся доступным базе.
DROP VIEW public.mfa_required_users,public.effective_roles;
DROP TABLE public.security_keys,public.key_challenges,public.session_clients, public.delivery_jobs, public.audit_logs,
    public.broker_login_states,
    public.encryption_key_metadata,
    public.federated_identities,
    public.group_roles,
    public.groups,
    public.identity_providers,
    public.ldap_group_mappings,
    public.ldap_providers,
    public.mfa_login_challenges,
    public.mfa_recovery_codes,
    public.oauth_authorization_codes,
    public.oauth_authorization_requests,
    public.oauth_clients,
    public.oidc_signing_keys,
    public.one_time_tokens,
    public.permissions,
    public.rate_limit_buckets,
    public.refresh_tokens,
    public.role_permissions,
    public.roles,
    public.sessions,
    public.user_consents,
    public.user_groups,
    public.user_roles,
    public.users;

DROP FUNCTION public.prepare_audit_months();
DROP FUNCTION public.revoke_login_credentials();
DROP FUNCTION public.advance_auth_version();
DROP FUNCTION public.write_security_audit();

DROP FUNCTION public.protect_identity_source();

DROP FUNCTION public.logout_session(), public.enqueue_mail();
DROP FUNCTION public.clear_disabled_keys();
