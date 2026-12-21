use anyhow::Result;
use serde_json::{Map, Value};

use super::{NativeOAuth, challenge, clients, device, discovery, grants, logout, sessions};
use crate::backend::OAuthBackend;
use crate::backend::oauth::{
    ConsentRequest, ConsentSession, DeviceAuthorization, DeviceTokenOutcome, GrantPath,
    IdTokenClaims, JwkSummary, LoginAccept, LoginRequest, LogoutAccepted, LogoutRequest,
    OAuthClient, OidcDiscovery, RedirectTo,
};
use crate::oauth::claims_request::GrantedClaims;

impl OAuthBackend for NativeOAuth {
    async fn get_login_request(&self, challenge: &str) -> Result<LoginRequest> {
        challenge::get_login_request(&self.db, challenge).await
    }

    async fn accept_login_request(
        &self,
        challenge: &str,
        accept: LoginAccept,
    ) -> Result<RedirectTo> {
        challenge::accept_login(self, challenge, accept).await
    }

    async fn reject_login_request(
        &self,
        challenge: &str,
        error: &str,
        error_description: &str,
    ) -> Result<RedirectTo> {
        challenge::reject_login(self, challenge, error, error_description).await
    }

    async fn get_consent_request(&self, challenge: &str) -> Result<ConsentRequest> {
        challenge::get_consent_request(&self.db, challenge).await
    }

    async fn accept_consent_request(
        &self,
        challenge: &str,
        grant_scope: Vec<String>,
        grant_audience: Vec<String>,
        path: GrantPath,
        id_token_session: Value,
        access_token_session: Map<String, Value>,
        claims: GrantedClaims,
    ) -> Result<RedirectTo> {
        challenge::accept_consent(
            self,
            challenge,
            grant_scope,
            grant_audience,
            path,
            id_token_session,
            access_token_session,
            claims,
        )
        .await
    }

    async fn reject_consent_request(
        &self,
        challenge: &str,
        error: &str,
        error_description: &str,
    ) -> Result<RedirectTo> {
        challenge::reject_consent(self, challenge, error, error_description).await
    }

    async fn get_logout_request(&self, challenge: &str) -> Result<LogoutRequest> {
        logout::get_logout_request(&self.db, challenge).await
    }

    async fn accept_logout_request(&self, challenge: &str) -> Result<LogoutAccepted> {
        logout::accept_logout_request(self, challenge).await
    }

    async fn reject_logout_request(&self, challenge: &str) -> Result<()> {
        logout::reject_logout_request(&self.db, challenge).await
    }

    async fn device_authorization(
        &self,
        client_id: &str,
        client_secret: &str,
        scope: &str,
    ) -> Result<DeviceAuthorization> {
        device::start(self, client_id, client_secret, scope).await
    }

    async fn poll_device_token(
        &self,
        client_id: &str,
        client_secret: &str,
        device_code: &str,
    ) -> Result<DeviceTokenOutcome> {
        device::poll_token(self, client_id, client_secret, device_code).await
    }

    async fn accept_user_code_request(
        &self,
        _device_challenge: &str,
        user_code: &str,
    ) -> Result<RedirectTo> {
        device::accept_user_code(self, user_code).await
    }

    async fn verify_id_token(
        &self,
        id_token: &str,
        issuer: &str,
        client_id: &str,
        iat_window_secs: u64,
    ) -> Result<IdTokenClaims> {
        device::verify_id_token(self, id_token, issuer, client_id, iat_window_secs).await
    }

    async fn list_clients_page(
        &self,
        page_size: i64,
        page_token: Option<&str>,
        client_name: Option<&str>,
    ) -> Result<(Vec<OAuthClient>, Option<String>)> {
        clients::list(&self.db, page_size, page_token, client_name).await
    }

    async fn get_client(&self, id: &str) -> Result<OAuthClient> {
        clients::get(&self.db, id)
            .await?
            .ok_or_else(|| clients::ClientError::NotFound.into())
    }

    async fn get_client_opt(&self, id: &str) -> Result<Option<OAuthClient>> {
        clients::get(&self.db, id).await
    }

    async fn create_client(&self, client: OAuthClient) -> Result<OAuthClient> {
        self.lifetimes.check_client(&client)?;
        clients::create(
            &self.db,
            &self.hash_permits,
            client,
            self.allow_private_targets,
        )
        .await
    }

    async fn update_client(&self, id: &str, client: OAuthClient) -> Result<OAuthClient> {
        self.lifetimes.check_client(&client)?;
        clients::update(
            &self.db,
            &self.hash_permits,
            id,
            client,
            self.allow_private_targets,
        )
        .await
    }

    async fn delete_client(&self, id: &str) -> Result<()> {
        clients::delete(&self.db, id).await
    }

    /// The granted audience is stored with the grant, not on the client.
    async fn add_client_audiences(
        &self,
        _client_id: &str,
        _on_record: &[String],
        _granted: &[String],
    ) -> Result<()> {
        Ok(())
    }

    async fn rotate_client_secret(&self, id: &str) -> Result<OAuthClient> {
        clients::rotate_secret(&self.db, id).await
    }

    async fn list_consent_sessions_by_subject(&self, subject: &str) -> Result<Vec<ConsentSession>> {
        grants::list_by_subject(&self.db, subject).await
    }

    async fn revoke_consent_sessions_for_subject(&self, subject: &str) -> Result<()> {
        grants::revoke_for_subject(&self.db, subject).await
    }

    async fn revoke_consent_sessions_by_request_id(&self, consent_request_id: &str) -> Result<()> {
        grants::revoke_by_id(&self.db, consent_request_id).await
    }

    async fn list_consent_sessions_by_login_session(
        &self,
        subject: &str,
        sid: &str,
    ) -> Result<Vec<ConsentSession>> {
        grants::list_by_login_session(&self.db, subject, sid).await
    }

    async fn revoke_consent_sessions_for_client(
        &self,
        subject: &str,
        client_id: &str,
    ) -> Result<()> {
        grants::revoke_for_client(&self.db, subject, client_id).await
    }

    /// No back-channel logout is sent.
    async fn revoke_login_sessions_for_subject(&self, subject: &str) -> Result<()> {
        sessions::revoke_for_subject(&self.db, subject).await
    }

    /// Sends back-channel logout to the clients with a grant under `sid`; an unknown `sid` counts
    /// as revoked. Without a browser page, front-channel logout is not sent.
    async fn revoke_login_session_by_sid(&self, sid: &str) -> Result<()> {
        logout::end_session(self, sid).await?;
        Ok(())
    }

    async fn health_alive(&self) -> Result<()> {
        Ok(())
    }

    async fn health_ready(&self) -> Result<()> {
        self.db.ping().await?;
        if self.keys.load().is_none() {
            anyhow::bail!("signing keys not loaded");
        }
        Ok(())
    }

    async fn version(&self) -> Result<String> {
        Ok(format!("native {}", crate::web::FORSETI_VERSION))
    }

    async fn signing_keys(&self) -> Result<Vec<JwkSummary>> {
        Ok(self.keys()?.summaries())
    }

    /// Without `idp_hints_supported`: the providers come from the identity backend, which the
    /// discovery route adds.
    async fn fetch_discovery(&self) -> Result<(OidcDiscovery, Value)> {
        let raw = discovery::document(&self.issuer, &[], true);
        Ok((serde_json::from_value(raw.clone())?, raw))
    }

    fn issuer(&self) -> &str {
        &self.issuer
    }

    fn form_action_origins(&self) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;

    #[tokio::test]
    async fn ready_once_keys_are_loaded_and_lists_the_active_kid() {
        let db = crate::db::test_pool().await;
        let oauth = NativeOAuth::new(
            &AppConfig::test_fixture(),
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        assert!(oauth.health_alive().await.is_ok());
        assert!(oauth.health_ready().await.is_err());
        oauth.init().await.unwrap();
        assert!(oauth.health_ready().await.is_ok());
        let loaded = oauth.keys().unwrap();
        let mut listed: Vec<_> = oauth
            .signing_keys()
            .await
            .unwrap()
            .into_iter()
            .map(|k| (k.kid, k.alg, k.kty))
            .collect();
        listed.sort();
        let mut want = vec![
            (
                loaded.signing().kid.clone(),
                "RS256".to_string(),
                "RSA".to_string(),
            ),
            (
                loaded
                    .signing_for(crate::oauth_native::Alg::Es256)
                    .kid
                    .clone(),
                "ES256".to_string(),
                "EC".to_string(),
            ),
        ];
        want.sort();
        assert_eq!(listed, want);
    }
}
