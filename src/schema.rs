//! Diesel table definitions. Hand-written rather than emitted by `diesel
//! print-schema` so they're identical for both backends — every column is
//! `Text` / `Nullable<Text>` / `Integer`, with timestamps as ISO-8601 UTC
//! strings, except the `bytes` columns on `org_logos` / `client_logos`
//! which are `Binary` (`BLOB`/`BYTEA`), and `resource_registry` whose DDL
//! uses native `BIGSERIAL`/`BOOLEAN`/`TIMESTAMP` on postgres, so it maps
//! `BigInt`/`Bool`/`Timestamp` (valid for both backends), and
//! `identity_webauthn_keys.sign_count`, which is `BIGINT` on postgres and `BigInt`.
//! See `migrations/{sqlite,postgres}/...` for the SQL.

diesel::table! {
    webhook_outbox (id) {
        id -> Text,
        event_id -> Text,
        client_id -> Nullable<Text>,
        url -> Text,
        payload -> Text,
        state -> Text,
        attempts -> Integer,
        next_attempt_at -> Text,
        last_error -> Nullable<Text>,
        created_at -> Text,
        delivered_at -> Nullable<Text>,
        kind -> Text,
        method -> Nullable<Text>,
        hook_ref -> Nullable<Text>,
    }
}

diesel::table! {
    _forseti_meta (key) {
        key -> Text,
        value -> Text,
        created_at -> Text,
    }
}

diesel::table! {
    secret_reveals (token) {
        token -> Text,
        payload -> Text,
        created_at -> Text,
        attempts -> Integer,
    }
}

diesel::table! {
    oauth_client_metadata (client_id) {
        client_id -> Text,
        verification -> Text,
        verified_by -> Nullable<Text>,
        verified_at -> Nullable<Text>,
        verification_revoked_by -> Nullable<Text>,
        verification_revoked_at -> Nullable<Text>,
        source -> Text,
        dcr_iat_id -> Nullable<Text>,
        dcr_registered_at -> Nullable<Text>,
        created_at -> Text,
        audience -> Nullable<Text>,
        resource_url -> Nullable<Text>,
        org_id -> Text,
        template_slug -> Nullable<Text>,
        cimd_doc_hash -> Nullable<Text>,
        claim_org -> Nullable<Text>,
        grants_outdated -> Nullable<Text>,
    }
}

diesel::table! {
    organizations (id) {
        id -> Text,
        slug -> Text,
        name -> Text,
        logo_url -> Nullable<Text>,
        support_email -> Nullable<Text>,
        created_at -> Text,
        created_by -> Nullable<Text>,
        member_visibility -> Text,
        theme_preset -> Nullable<Text>,
        brand_primary -> Nullable<Text>,
        brand_on_primary -> Nullable<Text>,
        brand_secondary -> Nullable<Text>,
        public_login_enabled -> Integer,
        has_logo -> Integer,
        access_mode -> Text,
        domain_join_policy -> Text,
    }
}

diesel::table! {
    org_slug_tombstones (slug) {
        slug -> Text,
        org_id -> Text,
        released_at -> Text,
    }
}

diesel::table! {
    org_logos (org_id) {
        org_id -> Text,
        bytes -> Binary,
        content_type -> Text,
        etag -> Text,
        updated_at -> Text,
    }
}

diesel::table! {
    organization_members (org_id, identity_id) {
        org_id -> Text,
        identity_id -> Text,
        role -> Text,
        added_at -> Text,
        added_by -> Nullable<Text>,
        hidden_from_directory -> Integer,
    }
}

diesel::table! {
    organization_invites (token) {
        token -> Text,
        org_id -> Text,
        email -> Text,
        role -> Text,
        invited_by -> Nullable<Text>,
        created_at -> Text,
        expires_at -> Text,
        accepted_at -> Nullable<Text>,
        accepted_by -> Nullable<Text>,
    }
}

diesel::table! {
    forseti_license (id) {
        id -> Text,
        blob -> Text,
        license_id -> Text,
        customer -> Text,
        email -> Text,
        tier -> Text,
        issued_at -> Text,
        expires_at -> Nullable<Text>,
        features -> Text,
        max_orgs -> Nullable<Integer>,
        max_seats -> Nullable<Integer>,
        activated_at -> Text,
        verified_at -> Text,
    }
}

diesel::table! {
    audit_events (id) {
        id -> Text,
        created_at -> Text,
        actor_kind -> Text,
        actor_id -> Nullable<Text>,
        actor_email -> Nullable<Text>,
        action -> Text,
        target_kind -> Nullable<Text>,
        target_id -> Nullable<Text>,
        org_id -> Nullable<Text>,
        ip_hash -> Nullable<Text>,
        user_agent -> Nullable<Text>,
        request_id -> Nullable<Text>,
        severity -> Text,
        success -> Integer,
        metadata -> Text,
    }
}

diesel::table! {
    member_profiles (identity_id) {
        identity_id -> Text,
        bio -> Nullable<Text>,
        location -> Nullable<Text>,
        pronouns -> Nullable<Text>,
        website -> Nullable<Text>,
        avatar_url -> Nullable<Text>,
        links_json -> Nullable<Text>,
        updated_at -> Text,
        username -> Nullable<Text>,
        username_lc -> Nullable<Text>,
    }
}

diesel::table! {
    member_username_history (username_lc) {
        username_lc -> Text,
        identity_id -> Text,
        released_at -> Text,
    }
}

diesel::table! {
    saml_connections (org_id) {
        org_id -> Text,
        enabled -> Integer,
        display_name -> Text,
        created_by -> Nullable<Text>,
        created_at -> Text,
        updated_at -> Text,
    }
}

diesel::table! {
    saml_links (org_id, email) {
        org_id -> Text,
        email -> Text,
        identity_id -> Text,
        created_at -> Text,
        idp_subject -> Nullable<Text>,
    }
}

diesel::table! {
    posix_accounts (identity_id) {
        identity_id -> Text,
        username -> Text,
        uid -> Integer,
        gid -> Integer,
        gecos -> Text,
        shell -> Text,
        home_dir -> Text,
        enabled -> Integer,
        created_at -> Text,
        updated_at -> Text,
    }
}

diesel::table! {
    posix_groups (gid) {
        gid -> Integer,
        name -> Text,
        kind -> Text,
        created_at -> Text,
    }
}

diesel::table! {
    org_teams (id) {
        id -> Text,
        org_id -> Text,
        name -> Text,
        slug -> Text,
        gid -> Nullable<Integer>,
        parent_id -> Nullable<Text>,
        created_at -> Text,
        created_by -> Nullable<Text>,
    }
}

diesel::table! {
    org_team_members (team_id, identity_id) {
        team_id -> Text,
        identity_id -> Text,
        source -> Text,
        added_at -> Text,
    }
}

diesel::table! {
    posix_sequences (name) {
        name -> Text,
        next -> Integer,
    }
}

diesel::table! {
    posix_group_members (gid, identity_id) {
        gid -> Integer,
        identity_id -> Text,
        added_at -> Text,
    }
}

diesel::table! {
    host_enrollments (id) {
        id -> Text,
        hostname -> Text,
        secret_hash -> Text,
        org_id -> Text,
        force_mfa -> Integer,
        created_by -> Nullable<Text>,
        created_at -> Text,
        last_seen_at -> Nullable<Text>,
    }
}

diesel::table! {
    host_allowed_groups (host_id, team_id) {
        host_id -> Text,
        team_id -> Text,
    }
}

diesel::table! {
    host_account_logins (host_id, identity_id) {
        host_id -> Text,
        identity_id -> Text,
        last_login_at -> Text,
    }
}

diesel::table! {
    hydra_login_sessions (sid) {
        sid -> Text,
        subject -> Text,
        kratos_session_id -> Nullable<Text>,
        created_at -> Text,
    }
}

diesel::table! {
    hydra_consent_grants (consent_request_id) {
        consent_request_id -> Text,
        sid -> Text,
        subject -> Text,
        client_id -> Text,
        created_at -> Text,
    }
}

diesel::table! {
    app_authorizations (subject, client_id) {
        subject -> Text,
        client_id -> Text,
        authorized_at -> Text,
    }
}

diesel::table! {
    device_sessions (device_code) {
        device_code -> Text,
        user_code -> Text,
        host_id -> Text,
        requested_username -> Text,
        status -> Text,
        identity_id -> Nullable<Text>,
        created_at -> Text,
        expires_at -> Text,
        client_code_hash -> Text,
    }
}

diesel::table! {
    ssh_authorized_keys (id) {
        id -> Text,
        identity_id -> Text,
        public_key -> Text,
        comment -> Text,
        created_at -> Text,
        expires_at -> Nullable<Text>,
    }
}

diesel::table! {
    offline_secrets (identity_id) {
        identity_id -> Text,
        verifier -> Text,
        algo_version -> Integer,
        created_at -> Text,
        updated_at -> Text,
    }
}

diesel::table! {
    org_allowed_domains (org_id, domain) {
        org_id -> Text,
        domain -> Text,
        method -> Text,
        verification_token -> Text,
        verified_at -> Nullable<Text>,
        added_by -> Nullable<Text>,
        added_at -> Text,
    }
}

diesel::table! {
    oidc_links (identity_id, provider) {
        identity_id -> Text,
        provider -> Text,
        first_seen_at -> Text,
    }
}

diesel::table! {
    client_logos (client_id) {
        client_id -> Text,
        bytes -> Binary,
        content_type -> Text,
        etag -> Text,
        updated_at -> Text,
    }
}

diesel::table! {
    resource_registry (id) {
        id -> BigInt,
        resource -> Text,
        display_name -> Text,
        org_id -> Text,
        enabled -> Bool,
        corroboration -> Text,
        corroborated_at -> Nullable<Timestamp>,
        created_by -> Nullable<Text>,
        created_at -> Timestamp,
        access_token_claims -> Text,
        self_service_claim -> Text,
        self_service_issuer -> Text,
        self_service_client_id -> Text,
        self_service_template -> Text,
        scopes_supported -> Text,
        self_service_id_token_signed_response_alg -> Text,
    }
}

diesel::table! {
    identities (id) {
        id -> Text,
        email -> Text,
        email_norm -> Text,
        email_verified_at -> Nullable<Text>,
        first_name -> Nullable<Text>,
        last_name -> Nullable<Text>,
        preferred_language -> Nullable<Text>,
        state -> Text,
        state_changed_at -> Text,
        created_at -> Text,
        updated_at -> Text,
        metadata_public -> Nullable<Text>,
        metadata_admin -> Nullable<Text>,
        first_verified_at -> Nullable<Text>,
    }
}

diesel::table! {
    identity_oidc_links (provider, subject) {
        provider -> Text,
        subject -> Text,
        identity_id -> Text,
        created_at -> Text,
    }
}

diesel::table! {
    identity_credentials (id) {
        id -> Text,
        identity_id -> Text,
        kind -> Text,
        config -> Text,
        version -> Integer,
        created_at -> Text,
        updated_at -> Text,
    }
}

diesel::table! {
    identity_webauthn_keys (id) {
        id -> Text,
        identity_id -> Text,
        kind -> Text,
        credential_id -> Text,
        display_name -> Text,
        credential -> Text,
        sign_count -> BigInt,
        version -> Integer,
        created_at -> Text,
        updated_at -> Text,
    }
}

diesel::table! {
    identity_auth_failures (identity_id, authenticator) {
        identity_id -> Text,
        authenticator -> Text,
        failures -> Integer,
        retry_after -> Nullable<Text>,
        disabled_at -> Nullable<Text>,
        updated_at -> Text,
    }
}

diesel::table! {
    oauth_signing_keys (kid) {
        kid -> Text,
        alg -> Text,
        public_jwk -> Text,
        private_sealed -> Text,
        status -> Text,
        created_at -> Text,
        retired_at -> Nullable<Text>,
        activate_at -> Nullable<Text>,
    }
}

diesel::table! {
    oauth_clients (client_id) {
        client_id -> Text,
        client_name -> Nullable<Text>,
        secret_hash -> Nullable<Text>,
        token_endpoint_auth_method -> Text,
        redirect_uris -> Nullable<Text>,
        post_logout_redirect_uris -> Nullable<Text>,
        grant_types -> Nullable<Text>,
        response_types -> Nullable<Text>,
        audience -> Nullable<Text>,
        scope -> Nullable<Text>,
        skip_consent -> Nullable<Integer>,
        logo_uri -> Nullable<Text>,
        client_uri -> Nullable<Text>,
        backchannel_logout_uri -> Nullable<Text>,
        backchannel_logout_session_required -> Nullable<Integer>,
        frontchannel_logout_uri -> Nullable<Text>,
        frontchannel_logout_session_required -> Nullable<Integer>,
        metadata -> Nullable<Text>,
        extra -> Text,
        created_at -> Text,
        updated_at -> Text,
    }
}

diesel::table! {
    oauth_authorize_requests (id) {
        id -> Text,
        client_id -> Text,
        login_challenge_hash -> Text,
        consent_challenge_hash -> Nullable<Text>,
        verifier_hash -> Nullable<Text>,
        state -> Text,
        request_url -> Text,
        redirect_uri -> Text,
        response_mode -> Text,
        oauth_state -> Nullable<Text>,
        nonce -> Nullable<Text>,
        code_challenge -> Nullable<Text>,
        requested_scope -> Text,
        requested_audience -> Text,
        requested_resource -> Text,
        oidc_context -> Text,
        session_id -> Text,
        skip_login -> Integer,
        subject -> Nullable<Text>,
        skip_consent -> Nullable<Integer>,
        login_result -> Nullable<Text>,
        consent_result -> Nullable<Text>,
        error -> Nullable<Text>,
        created_at -> Text,
        expires_at -> Text,
        redirect_uri_sent -> Integer,
    }
}

diesel::table! {
    oauth_login_sessions (sid) {
        sid -> Text,
        subject -> Text,
        auth_time -> Text,
        acr -> Nullable<Text>,
        amr -> Text,
        remember -> Integer,
        created_at -> Text,
        expires_at -> Text,
    }
}

diesel::table! {
    oauth_consent_grants (id) {
        id -> Text,
        client_id -> Text,
        subject -> Text,
        session_id -> Text,
        scope -> Text,
        audience -> Text,
        id_token_claims -> Text,
        access_token_claims -> Text,
        remember -> Integer,
        skipped -> Integer,
        handled_at -> Text,
        auto_granted -> Integer,
        tokens_revoked_at -> Nullable<Text>,
        granted_claims -> Text,
        userinfo_claims -> Text,
    }
}

diesel::table! {
    oauth_authorization_codes (code_hash) {
        code_hash -> Text,
        grant_id -> Text,
        client_id -> Text,
        subject -> Text,
        session_id -> Text,
        redirect_uri -> Text,
        code_challenge -> Nullable<Text>,
        nonce -> Nullable<Text>,
        scope -> Text,
        audience -> Text,
        auth_time -> Text,
        acr -> Nullable<Text>,
        amr -> Text,
        family_id -> Text,
        created_at -> Text,
        expires_at -> Text,
        used_at -> Nullable<Text>,
        redirect_uri_sent -> Integer,
    }
}

diesel::table! {
    oauth_refresh_tokens (id) {
        id -> Text,
        token_hash -> Text,
        family_id -> Text,
        grant_id -> Text,
        client_id -> Text,
        subject -> Text,
        session_id -> Text,
        scope -> Text,
        audience -> Text,
        auth_time -> Text,
        acr -> Nullable<Text>,
        amr -> Text,
        created_at -> Text,
        expires_at -> Text,
        used_at -> Nullable<Text>,
    }
}

diesel::table! {
    oauth_revoked_tokens (jti) {
        jti -> Text,
        expires_at -> Text,
    }
}

diesel::table! {
    oauth_assertion_jtis (issuer, jti) {
        issuer -> Text,
        jti -> Text,
        expires_at -> Text,
    }
}

diesel::table! {
    oauth_trusted_issuers (id) {
        id -> Text,
        issuer -> Text,
        subject -> Text,
        any_subject -> Integer,
        kid -> Text,
        jwk -> Text,
        scope -> Text,
        expires_at -> Text,
        created_at -> Text,
        created_by -> Text,
    }
}

diesel::table! {
    oauth_logout_requests (id) {
        id -> Text,
        challenge_hash -> Text,
        client_id -> Nullable<Text>,
        sid -> Text,
        browser_sid -> Nullable<Text>,
        subject -> Text,
        post_logout_redirect_uri -> Nullable<Text>,
        oauth_state -> Nullable<Text>,
        accepted_at -> Nullable<Text>,
        created_at -> Text,
        expires_at -> Text,
        hinted -> Integer,
    }
}

diesel::table! {
    oauth_device_codes (device_code_hash) {
        device_code_hash -> Text,
        user_code -> Text,
        client_id -> Text,
        scope -> Text,
        status -> Text,
        flow_id -> Nullable<Text>,
        interval_secs -> Integer,
        last_polled_at -> Nullable<Text>,
        created_at -> Text,
        expires_at -> Text,
    }
}

diesel::table! {
    identity_sessions (id) {
        id -> Text,
        identity_id -> Text,
        token_hash -> Text,
        aal -> Text,
        methods -> Text,
        issued_at -> Text,
        authenticated_at -> Text,
        expires_at -> Text,
        revoked_at -> Nullable<Text>,
        ip_address -> Nullable<Text>,
        user_agent -> Nullable<Text>,
    }
}

diesel::table! {
    identity_flows (id) {
        id -> Text,
        kind -> Text,
        state -> Text,
        binding -> Nullable<Text>,
        identity_id -> Nullable<Text>,
        session_id -> Nullable<Text>,
        requested_aal -> Nullable<Text>,
        refresh -> Integer,
        return_to -> Nullable<Text>,
        request_url -> Text,
        context -> Text,
        version -> Integer,
        issued_at -> Text,
        expires_at -> Text,
    }
}

diesel::table! {
    identity_codes (id) {
        id -> Text,
        flow_id -> Text,
        purpose -> Text,
        identity_id -> Nullable<Text>,
        address -> Text,
        code_mac -> Text,
        attempts -> Integer,
        expires_at -> Text,
        used_at -> Nullable<Text>,
        created_at -> Text,
    }
}

diesel::table! {
    identity_mail_outbox (id) {
        id -> Text,
        identity_id -> Nullable<Text>,
        recipient -> Text,
        kind -> Text,
        payload -> Text,
        state -> Text,
        attempts -> Integer,
        next_attempt_at -> Text,
        last_error -> Nullable<Text>,
        created_at -> Text,
        sent_at -> Nullable<Text>,
    }
}

diesel::joinable!(organization_members -> organizations (org_id));
diesel::joinable!(saml_connections -> organizations (org_id));
diesel::joinable!(org_allowed_domains -> organizations (org_id));
diesel::allow_tables_to_appear_in_same_query!(organizations, organization_members);
diesel::allow_tables_to_appear_in_same_query!(organizations, saml_connections);
diesel::allow_tables_to_appear_in_same_query!(organizations, org_allowed_domains);
diesel::allow_tables_to_appear_in_same_query!(organizations, org_teams);
diesel::allow_tables_to_appear_in_same_query!(organizations, org_team_members);
diesel::joinable!(identity_credentials -> identities (identity_id));
diesel::joinable!(identity_sessions -> identities (identity_id));
diesel::joinable!(identity_oidc_links -> identities (identity_id));
diesel::joinable!(identity_webauthn_keys -> identities (identity_id));
diesel::joinable!(identity_auth_failures -> identities (identity_id));
diesel::allow_tables_to_appear_in_same_query!(
    identities,
    identity_credentials,
    identity_sessions,
    identity_oidc_links,
    identity_webauthn_keys,
    identity_auth_failures
);
diesel::allow_tables_to_appear_in_same_query!(posix_group_members, posix_accounts);
diesel::allow_tables_to_appear_in_same_query!(app_authorizations, hydra_consent_grants);
diesel::allow_tables_to_appear_in_same_query!(oauth_consent_grants, oauth_refresh_tokens);
diesel::allow_tables_to_appear_in_same_query!(oauth_consent_grants, oauth_login_sessions);
diesel::allow_tables_to_appear_in_same_query!(oauth_consent_grants, oauth_authorization_codes);
diesel::allow_tables_to_appear_in_same_query!(
    posix_accounts,
    organization_members,
    org_team_members,
    org_teams
);
