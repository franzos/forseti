use anyhow::{Context, Result};
use base64::Engine;
use forseti_unix_proto::{ClientResponse, GroupEntry, PasswdEntry};
use reqwest::StatusCode;
use std::time::Duration;

/// HTTP client for the Forseti `/posix/v1/*` resolver, authenticated by
/// HTTP Basic `host_id:host_secret`.
pub struct Upstream {
    client: reqwest::Client,
    server_url: String,
    auth_header: String,
    min_id: u32,
    max_id: u32,
}

impl Upstream {
    pub fn new(
        server_url: &str,
        host_id: &str,
        host_secret: &str,
        timeout_secs: u64,
        min_id: u32,
        max_id: u32,
    ) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .connect_timeout(Duration::from_secs(timeout_secs))
            .build()
            .context("building reqwest client")?;
        let creds =
            base64::engine::general_purpose::STANDARD.encode(format!("{host_id}:{host_secret}"));
        Ok(Self {
            client,
            server_url: server_url.trim_end_matches('/').to_string(),
            auth_header: format!("Basic {creds}"),
            min_id,
            max_id,
        })
    }

    fn id_in_range(&self, id: u32) -> bool {
        id >= self.min_id && (self.max_id == 0 || id <= self.max_id)
    }

    fn accept_passwd(&self, e: PasswdEntry) -> Option<PasswdEntry> {
        let ok = self.id_in_range(e.uid) && self.id_in_range(e.gid) && is_valid_posix_name(&e.name);
        if !ok {
            tracing::warn!(name = ?e.name, uid = e.uid, gid = e.gid, "dropping passwd entry from server");
        }
        ok.then_some(e)
    }

    fn accept_group(&self, mut g: GroupEntry) -> Option<GroupEntry> {
        if !self.id_in_range(g.gid) || !is_nss_group_name(&g.name) {
            tracing::warn!(name = ?g.name, gid = g.gid, "dropping group entry from server");
            return None;
        }
        g.members.retain(|m| is_valid_posix_name(m));
        Some(g)
    }

    /// GET `<server_url>/posix/v1/<segments...>`. Segments are pushed through
    /// the URL parser one at a time so a caller-supplied name can never
    /// introduce `/`, `?`, `#` or a `..` hop into the request path.
    async fn get(&self, segments: &[&str]) -> Result<reqwest::Response> {
        let mut url = reqwest::Url::parse(&self.server_url).context("parsing server_url")?;
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("server_url cannot be a base"))?
            .pop_if_empty()
            .extend(["posix", "v1"])
            .extend(segments);
        self.client
            .get(url.clone())
            .header(reqwest::header::AUTHORIZATION, &self.auth_header)
            .send()
            .await
            .with_context(|| format!("GET {url}"))
    }

    pub async fn passwd_by_name(&self, name: &str) -> Result<ClientResponse> {
        if !is_valid_posix_name(name) {
            return Ok(ClientResponse::Passwd(None));
        }
        let resp = self.get(&["passwd", "name", name]).await?;
        Ok(ClientResponse::Passwd(
            decode_single::<PasswdEntry>(resp)
                .await?
                .filter(|e| e.name == name)
                .and_then(|e| self.accept_passwd(e)),
        ))
    }

    pub async fn passwd_by_uid(&self, uid: u32) -> Result<ClientResponse> {
        let resp = self.get(&["passwd", "uid", &uid.to_string()]).await?;
        Ok(ClientResponse::Passwd(
            decode_single::<PasswdEntry>(resp)
                .await?
                .filter(|e| e.uid == uid)
                .and_then(|e| self.accept_passwd(e)),
        ))
    }

    pub async fn passwd_all(&self) -> Result<ClientResponse> {
        let resp = self.get(&["passwd"]).await?;
        Ok(ClientResponse::PasswdList(
            decode_list::<PasswdEntry>(resp)
                .await?
                .into_iter()
                .filter_map(|e| self.accept_passwd(e))
                .collect(),
        ))
    }

    pub async fn group_by_name(&self, name: &str) -> Result<ClientResponse> {
        if !is_valid_posix_name(name) {
            return Ok(ClientResponse::Group(None));
        }
        let resp = self.get(&["group", "name", name]).await?;
        Ok(ClientResponse::Group(
            decode_single::<GroupEntry>(resp)
                .await?
                .filter(|g| g.name == name)
                .and_then(|g| self.accept_group(g)),
        ))
    }

    pub async fn group_by_gid(&self, gid: u32) -> Result<ClientResponse> {
        let resp = self.get(&["group", "gid", &gid.to_string()]).await?;
        Ok(ClientResponse::Group(
            decode_single::<GroupEntry>(resp)
                .await?
                .filter(|g| g.gid == gid)
                .and_then(|g| self.accept_group(g)),
        ))
    }

    pub async fn group_all(&self) -> Result<ClientResponse> {
        let resp = self.get(&["group"]).await?;
        Ok(ClientResponse::GroupList(
            decode_list::<GroupEntry>(resp)
                .await?
                .into_iter()
                .filter_map(|g| self.accept_group(g))
                .collect(),
        ))
    }

    pub async fn ssh_keys(&self, name: &str) -> Result<ClientResponse> {
        if !is_valid_posix_name(name) {
            return Ok(ClientResponse::SshKeys(Vec::new()));
        }
        let resp = self.get(&["authorized_keys", name]).await?;
        match resp.status() {
            StatusCode::OK => {
                let body = resp.text().await.context("reading authorized_keys body")?;
                let keys = body
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect();
                Ok(ClientResponse::SshKeys(keys))
            }
            StatusCode::NOT_FOUND => Ok(ClientResponse::SshKeys(Vec::new())),
            other => anyhow::bail!("authorized_keys upstream status {other}"),
        }
    }
}

/// The resolver answered with a status other than the ones it decodes.
#[derive(Debug)]
pub(crate) struct UpstreamStatus(pub(crate) StatusCode);

impl std::fmt::Display for UpstreamStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "upstream status {}", self.0)
    }
}

impl std::error::Error for UpstreamStatus {}

async fn decode_single<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<Option<T>> {
    match resp.status() {
        StatusCode::OK => Ok(Some(resp.json::<T>().await.context("decoding entry JSON")?)),
        StatusCode::NOT_FOUND => Ok(None),
        other => Err(UpstreamStatus(other).into()),
    }
}

async fn decode_list<T: serde::de::DeserializeOwned>(resp: reqwest::Response) -> Result<Vec<T>> {
    match resp.status() {
        StatusCode::OK => Ok(resp.json::<Vec<T>>().await.context("decoding list JSON")?),
        other => Err(UpstreamStatus(other).into()),
    }
}

/// Looser than `is_valid_posix_name`: the server emits `team-<uuid>` (41 bytes)
/// for teams whose slug is not a valid username. Only rejects what would break
/// the `name:x:gid:members` group line.
fn is_nss_group_name(s: &str) -> bool {
    !s.is_empty()
        && !s
            .chars()
            .any(|c| c == ':' || c == ',' || c.is_whitespace() || c.is_control())
}

/// Same shape Forseti enforces when it provisions a POSIX account
/// (`[a-z_][a-z0-9_-]*`, at most 32 bytes). Names arrive over the
/// world-connectable socket, so anything else is answered "absent" locally
/// and never reaches the upstream with the host credential.
pub fn is_valid_posix_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn up(url: &str) -> Upstream {
        Upstream::new(url, "host", "secret", 3, 1, 0).unwrap()
    }

    fn passwd_json(name: &str, uid: u32, gid: u32, shell: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name, "uid": uid, "gid": gid,
            "gecos": "", "dir": format!("/home/{name}"), "shell": shell
        })
    }

    async fn serve(server: &MockServer, p: &str, body: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path(p))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    #[test]
    fn nss_group_name_shape() {
        assert!(is_nss_group_name("staff"));
        assert!(is_nss_group_name(
            "team-0b8f3c2e-4a1d-4e6b-9f7a-2c5d8e1f0a3b"
        ));
        assert!(!is_nss_group_name(""));
        assert!(!is_nss_group_name("a:b"));
        assert!(!is_nss_group_name("a,b"));
        assert!(!is_nss_group_name("a b"));
        assert!(!is_nss_group_name("a\nb"));
        assert!(!is_nss_group_name("a\0"));
    }

    #[tokio::test]
    async fn team_uuid_group_passes_by_gid_and_list() {
        let server = MockServer::start().await;
        let team = serde_json::json!({
            "name": "team-0b8f3c2e-4a1d-4e6b-9f7a-2c5d8e1f0a3b",
            "gid": 3_000_000,
            "members": ["alice", "bob"]
        });
        serve(&server, "/posix/v1/group/gid/3000000", team.clone()).await;
        serve(&server, "/posix/v1/group", serde_json::json!([team])).await;
        let u = up(&server.uri());
        match u.group_by_gid(3_000_000).await.unwrap() {
            ClientResponse::Group(Some(g)) => {
                assert_eq!(g.name, "team-0b8f3c2e-4a1d-4e6b-9f7a-2c5d8e1f0a3b");
                assert_eq!(g.members, vec!["alice", "bob"]);
            }
            other => panic!("unexpected {other:?}"),
        }
        match u.group_all().await.unwrap() {
            ClientResponse::GroupList(v) => assert_eq!(v.len(), 1),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn passwd_with_uid_zero_is_dropped() {
        let server = MockServer::start().await;
        serve(
            &server,
            "/posix/v1/passwd/name/alice",
            passwd_json("alice", 0, 2_000_000, "/bin/sh"),
        )
        .await;
        serve(
            &server,
            "/posix/v1/passwd/uid/0",
            passwd_json("alice", 0, 2_000_000, "/bin/sh"),
        )
        .await;
        let u = up(&server.uri());
        assert_eq!(
            u.passwd_by_name("alice").await.unwrap(),
            ClientResponse::Passwd(None)
        );
        assert_eq!(
            u.passwd_by_uid(0).await.unwrap(),
            ClientResponse::Passwd(None)
        );
    }

    #[tokio::test]
    async fn passwd_with_gid_zero_is_dropped() {
        let server = MockServer::start().await;
        serve(
            &server,
            "/posix/v1/passwd/name/alice",
            passwd_json("alice", 2_000_000, 0, "/bin/sh"),
        )
        .await;
        let u = up(&server.uri());
        assert_eq!(
            u.passwd_by_name("alice").await.unwrap(),
            ClientResponse::Passwd(None)
        );
    }

    #[tokio::test]
    async fn group_with_gid_zero_is_dropped() {
        let server = MockServer::start().await;
        let root = serde_json::json!({"name": "wheel", "gid": 0, "members": ["alice"]});
        serve(&server, "/posix/v1/group/gid/0", root.clone()).await;
        serve(&server, "/posix/v1/group/name/wheel", root.clone()).await;
        serve(&server, "/posix/v1/group", serde_json::json!([root])).await;
        let u = up(&server.uri());
        assert_eq!(
            u.group_by_gid(0).await.unwrap(),
            ClientResponse::Group(None)
        );
        assert_eq!(
            u.group_by_name("wheel").await.unwrap(),
            ClientResponse::Group(None)
        );
        assert_eq!(
            u.group_all().await.unwrap(),
            ClientResponse::GroupList(Vec::new())
        );
    }

    #[tokio::test]
    async fn mismatched_name_or_id_is_dropped() {
        let server = MockServer::start().await;
        serve(
            &server,
            "/posix/v1/passwd/name/alice",
            passwd_json("root", 2_000_000, 2_000_000, "/bin/sh"),
        )
        .await;
        serve(
            &server,
            "/posix/v1/passwd/uid/2000000",
            passwd_json("alice", 2_000_001, 2_000_000, "/bin/sh"),
        )
        .await;
        serve(
            &server,
            "/posix/v1/group/name/staff",
            serde_json::json!({"name": "admins", "gid": 3_000_000, "members": []}),
        )
        .await;
        serve(
            &server,
            "/posix/v1/group/gid/3000000",
            serde_json::json!({"name": "staff", "gid": 3_000_001, "members": []}),
        )
        .await;
        let u = up(&server.uri());
        assert_eq!(
            u.passwd_by_name("alice").await.unwrap(),
            ClientResponse::Passwd(None)
        );
        assert_eq!(
            u.passwd_by_uid(2_000_000).await.unwrap(),
            ClientResponse::Passwd(None)
        );
        assert_eq!(
            u.group_by_name("staff").await.unwrap(),
            ClientResponse::Group(None)
        );
        assert_eq!(
            u.group_by_gid(3_000_000).await.unwrap(),
            ClientResponse::Group(None)
        );
    }

    #[tokio::test]
    async fn list_drops_invalid_name_keeps_legacy_shell() {
        let server = MockServer::start().await;
        serve(
            &server,
            "/posix/v1/passwd",
            serde_json::json!([
                passwd_json("Root:x", 2_000_000, 2_000_000, "/bin/sh"),
                passwd_json("bob", 2_000_001, 2_000_001, ""),
            ]),
        )
        .await;
        match up(&server.uri()).passwd_all().await.unwrap() {
            ClientResponse::PasswdList(v) => {
                assert_eq!(v.len(), 1);
                assert_eq!(v[0].name, "bob");
                assert_eq!(v[0].shell, "");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn max_id_caps_when_set() {
        let server = MockServer::start().await;
        serve(
            &server,
            "/posix/v1/passwd/name/alice",
            passwd_json("alice", 70_000, 70_000, "/bin/sh"),
        )
        .await;
        let u = Upstream::new(&server.uri(), "host", "secret", 3, 1, 65_000).unwrap();
        assert_eq!(
            u.passwd_by_name("alice").await.unwrap(),
            ClientResponse::Passwd(None)
        );
    }

    #[tokio::test]
    async fn invalid_group_members_are_filtered() {
        let server = MockServer::start().await;
        serve(
            &server,
            "/posix/v1/group/gid/3000000",
            serde_json::json!({"name": "staff", "gid": 3_000_000, "members": ["alice", "Bad,root", "bob"]}),
        )
        .await;
        match up(&server.uri()).group_by_gid(3_000_000).await.unwrap() {
            ClientResponse::Group(Some(g)) => assert_eq!(g.members, vec!["alice", "bob"]),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn posix_name_shape() {
        assert!(is_valid_posix_name("alice"));
        assert!(is_valid_posix_name("_svc-1"));
        assert!(!is_valid_posix_name(""));
        assert!(!is_valid_posix_name("Alice"));
        assert!(!is_valid_posix_name("1alice"));
        assert!(!is_valid_posix_name("../offline_verifiers"));
        assert!(!is_valid_posix_name("a?x=1"));
        assert!(!is_valid_posix_name("a#f"));
        assert!(!is_valid_posix_name(&"x".repeat(33)));
    }

    #[tokio::test]
    async fn traversal_name_never_reaches_upstream() {
        let server = MockServer::start().await;
        // No mocks mounted: any request would 404 with a wiremock error body.
        // The daemon must answer "absent" without issuing a request at all.
        let u = up(&server.uri());
        assert_eq!(
            u.ssh_keys("../offline_verifiers").await.unwrap(),
            ClientResponse::SshKeys(Vec::new())
        );
        assert_eq!(
            u.passwd_by_name("../passwd").await.unwrap(),
            ClientResponse::Passwd(None)
        );
        assert_eq!(
            u.group_by_name("x/../../metrics").await.unwrap(),
            ClientResponse::Group(None)
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn server_url_with_prefix_keeps_path() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/idp/posix/v1/passwd"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;
        let u = up(&format!("{}/idp/", server.uri()));
        assert_eq!(
            u.passwd_all().await.unwrap(),
            ClientResponse::PasswdList(Vec::new())
        );
    }

    #[tokio::test]
    async fn passwd_by_name_ok() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/passwd/name/alice"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "alice", "uid": 2000000, "gid": 2000000,
                "gecos": "Alice", "dir": "/home/alice", "shell": "/bin/bash"
            })))
            .mount(&server)
            .await;

        let resp = up(&server.uri()).passwd_by_name("alice").await.unwrap();
        match resp {
            ClientResponse::Passwd(Some(e)) => {
                assert_eq!(e.name, "alice");
                assert_eq!(e.uid, 2000000);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn passwd_by_name_404_is_none() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/passwd/name/ghost"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let resp = up(&server.uri()).passwd_by_name("ghost").await.unwrap();
        assert_eq!(resp, ClientResponse::Passwd(None));
    }

    #[tokio::test]
    async fn passwd_all_list() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/passwd"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"name": "a", "uid": 60001, "gid": 60001, "gecos": "", "dir": "/", "shell": "/bin/sh"}
            ])))
            .mount(&server)
            .await;
        let resp = up(&server.uri()).passwd_all().await.unwrap();
        match resp {
            ClientResponse::PasswdList(v) => assert_eq!(v.len(), 1),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn group_by_gid_ok() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/group/gid/2000000"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "staff", "gid": 2000000, "members": ["alice", "bob"]
            })))
            .mount(&server)
            .await;
        let resp = up(&server.uri()).group_by_gid(2000000).await.unwrap();
        match resp {
            ClientResponse::Group(Some(g)) => {
                assert_eq!(g.name, "staff");
                assert_eq!(g.members, vec!["alice", "bob"]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn ssh_keys_splits_lines() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/authorized_keys/alice"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain")
                    .set_body_string("ssh-ed25519 AAAA one\n\nssh-rsa BBBB two\n"),
            )
            .mount(&server)
            .await;
        let resp = up(&server.uri()).ssh_keys("alice").await.unwrap();
        assert_eq!(
            resp,
            ClientResponse::SshKeys(vec![
                "ssh-ed25519 AAAA one".to_string(),
                "ssh-rsa BBBB two".to_string(),
            ])
        );
    }

    #[tokio::test]
    async fn ssh_keys_404_empty() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/authorized_keys/ghost"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let resp = up(&server.uri()).ssh_keys("ghost").await.unwrap();
        assert_eq!(resp, ClientResponse::SshKeys(Vec::new()));
    }

    #[tokio::test]
    async fn server_error_is_err() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/passwd/name/alice"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        assert!(up(&server.uri()).passwd_by_name("alice").await.is_err());
    }
}
