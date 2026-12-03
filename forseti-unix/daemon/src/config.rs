use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/forseti/unixd.toml";

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server_url: String,
    pub host_id: String,
    pub host_secret: String,
    /// File holding the host secret (mode `0600`); exclusive with `host_secret`.
    pub host_secret_file: Option<String>,
    pub socket_path: String,
    pub cache_db: String,
    pub cache_ttl_secs: u64,
    pub request_timeout_secs: u64,
    /// Per-request timeout for the device-flow client (init/poll). Distinct from
    /// `request_timeout_secs` (NSS): a single device HTTP call is short; the long
    /// wait is the PAM-side poll loop, not one request.
    pub device_timeout_secs: u64,
    /// Hard cap on a single device session's lifetime, regardless of Hydra's
    /// `expires_in`. Kept below sshd's LoginGraceTime (default ~120s).
    pub device_session_cap_secs: u64,
    /// Offline-auth keystore path (`forseti-unixd`-owned `0600`).
    pub credentials_db: String,
    /// Hard lock after this many consecutive offline failures (live-guess defence).
    pub offline_lockout_max: u32,
    /// How often the provisioning poller pulls verifiers / flushes audit.
    pub offline_poll_secs: u64,
    /// Refuse an offline login once this long has passed since the user's last online login on this host.
    pub offline_max_lifetime_secs: u64,
    /// Lowest uid/gid accepted from the server.
    pub min_id: u32,
    /// Highest uid/gid accepted from the server; `0` means no upper limit.
    pub max_id: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            host_id: String::new(),
            host_secret: String::new(),
            host_secret_file: None,
            socket_path: "/run/forseti/unixd.sock".to_string(),
            cache_db: "/var/cache/forseti/unixd.db".to_string(),
            cache_ttl_secs: 3600,
            request_timeout_secs: 3,
            device_timeout_secs: 8,
            device_session_cap_secs: 90,
            credentials_db: "/var/lib/forseti/credentials.db".to_string(),
            offline_lockout_max: 5,
            offline_poll_secs: 300,
            offline_max_lifetime_secs: 604_800,
            min_id: 1,
            max_id: 0,
        }
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("server_url", &self.server_url)
            .field("host_id", &self.host_id)
            .field("host_secret", &"[redacted]")
            .field("host_secret_file", &self.host_secret_file)
            .field("socket_path", &self.socket_path)
            .field("cache_db", &self.cache_db)
            .field("cache_ttl_secs", &self.cache_ttl_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("device_timeout_secs", &self.device_timeout_secs)
            .field("device_session_cap_secs", &self.device_session_cap_secs)
            .field("credentials_db", &self.credentials_db)
            .field("offline_lockout_max", &self.offline_lockout_max)
            .field("offline_poll_secs", &self.offline_poll_secs)
            .field("offline_max_lifetime_secs", &self.offline_max_lifetime_secs)
            .field("min_id", &self.min_id)
            .field("max_id", &self.max_id)
            .finish()
    }
}

impl Config {
    pub fn parse_str(s: &str) -> Result<Self> {
        toml::from_str(s).context("parsing unixd config TOML")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(path)
            .with_context(|| format!("reading config at {}", path.display()))?;
        let mut cfg = Self::parse_str(&s)?;
        if let Some(file) = cfg.host_secret_file.as_deref() {
            if !cfg.host_secret.is_empty() {
                anyhow::bail!("config sets both host_secret and host_secret_file; keep one");
            }
            cfg.host_secret = read_secret_file(Path::new(file))?;
        }
        if is_plaintext_remote(&cfg.server_url) {
            tracing::error!(
                server_url = %cfg.server_url,
                "server_url uses plain http to a non-loopback host; the host secret and lookups travel unencrypted"
            );
        }
        Ok(cfg)
    }
}

fn read_secret_file(path: &Path) -> Result<String> {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("opening host_secret_file {}", path.display()))?;
    let mode = f
        .metadata()
        .with_context(|| format!("reading metadata of host_secret_file {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "host_secret_file {} has mode {:o}; it must not be readable by group or others (chmod 600)",
            path.display(),
            mode & 0o7777
        );
    }
    let mut s = String::new();
    f.read_to_string(&mut s)
        .with_context(|| format!("reading host_secret_file {}", path.display()))?;
    let secret = s.trim_end();
    if secret.is_empty() {
        anyhow::bail!("host_secret_file {} is empty", path.display());
    }
    Ok(secret.to_string())
}

fn is_plaintext_remote(server_url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(server_url) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    !host
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Resolve the config path: argv[1], else `FORSETI_UNIXD_CONFIG`, else the default.
pub fn resolve_path(argv1: Option<String>) -> String {
    argv1
        .or_else(|| std::env::var("FORSETI_UNIXD_CONFIG").ok())
        .unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let c = Config::parse_str(
            r#"
            server_url = "https://id.example.com"
            host_id = "host-123"
            host_secret = "s3cr3t"
            socket_path = "/tmp/unixd.sock"
            cache_db = "/tmp/unixd.db"
            cache_ttl_secs = 60
            request_timeout_secs = 5
            device_timeout_secs = 10
            device_session_cap_secs = 75
            credentials_db = "/tmp/creds.db"
            offline_lockout_max = 3
            offline_poll_secs = 120
            offline_max_lifetime_secs = 86400
        "#,
        )
        .unwrap();
        assert_eq!(c.server_url, "https://id.example.com");
        assert_eq!(c.host_id, "host-123");
        assert_eq!(c.host_secret, "s3cr3t");
        assert_eq!(c.socket_path, "/tmp/unixd.sock");
        assert_eq!(c.cache_db, "/tmp/unixd.db");
        assert_eq!(c.cache_ttl_secs, 60);
        assert_eq!(c.request_timeout_secs, 5);
        assert_eq!(c.device_timeout_secs, 10);
        assert_eq!(c.device_session_cap_secs, 75);
        assert_eq!(c.credentials_db, "/tmp/creds.db");
        assert_eq!(c.offline_lockout_max, 3);
        assert_eq!(c.offline_poll_secs, 120);
        assert_eq!(c.offline_max_lifetime_secs, 86400);
    }

    #[test]
    fn defaults_apply_when_keys_omitted() {
        let c = Config::parse_str(
            r#"
            server_url = "https://id.example.com"
            host_id = "h"
            host_secret = "s"
        "#,
        )
        .unwrap();
        assert_eq!(c.socket_path, "/run/forseti/unixd.sock");
        assert_eq!(c.cache_db, "/var/cache/forseti/unixd.db");
        assert_eq!(c.cache_ttl_secs, 3600);
        assert_eq!(c.request_timeout_secs, 3);
        assert_eq!(c.device_timeout_secs, 8);
        assert_eq!(c.device_session_cap_secs, 90);
        assert_eq!(c.credentials_db, "/var/lib/forseti/credentials.db");
        assert_eq!(c.offline_lockout_max, 5);
        assert_eq!(c.offline_poll_secs, 300);
        assert_eq!(c.offline_max_lifetime_secs, 604_800);
        assert_eq!(c.min_id, 1);
        assert_eq!(c.max_id, 0);
    }

    #[test]
    fn parses_id_limits() {
        let c = Config::parse_str("min_id = 60000\nmax_id = 70000\n").unwrap();
        assert_eq!(c.min_id, 60000);
        assert_eq!(c.max_id, 70000);
    }

    fn write_mode(path: &Path, body: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn load_with(dir: &Path, extra: &str) -> Result<Config> {
        let cfg = dir.join("unixd.toml");
        std::fs::write(
            &cfg,
            format!("server_url = \"https://id.example.com\"\nhost_id = \"h\"\n{extra}"),
        )
        .unwrap();
        Config::load(&cfg)
    }

    #[test]
    fn host_secret_read_from_private_file() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        write_mode(&secret, "s3cr3t\n", 0o600);
        let c = load_with(
            dir.path(),
            &format!("host_secret_file = \"{}\"\n", secret.display()),
        )
        .unwrap();
        assert_eq!(c.host_secret, "s3cr3t");
    }

    #[test]
    fn empty_host_secret_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        write_mode(&secret, " \n", 0o600);
        let err = load_with(
            dir.path(),
            &format!("host_secret_file = \"{}\"\n", secret.display()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("empty"), "{err}");
    }

    #[test]
    fn host_secret_file_readable_by_others_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        write_mode(&secret, "s3cr3t\n", 0o644);
        let err = load_with(
            dir.path(),
            &format!("host_secret_file = \"{}\"\n", secret.display()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("644"), "{err}");
    }

    #[test]
    fn host_secret_and_file_together_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        write_mode(&secret, "s3cr3t\n", 0o600);
        let err = load_with(
            dir.path(),
            &format!(
                "host_secret = \"inline\"\nhost_secret_file = \"{}\"\n",
                secret.display()
            ),
        )
        .unwrap_err();
        assert!(err.to_string().contains("both"), "{err}");
    }

    #[test]
    fn inline_host_secret_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let c = load_with(dir.path(), "host_secret = \" inline \"\n").unwrap();
        assert_eq!(c.host_secret, " inline ");
        assert_eq!(c.host_secret_file, None);
        let c = load_with(dir.path(), "").unwrap();
        assert_eq!(c.host_secret, "");
    }

    #[test]
    fn plaintext_remote_detection() {
        assert!(is_plaintext_remote("http://id.example.com"));
        assert!(is_plaintext_remote("http://10.0.0.5:4455"));
        assert!(!is_plaintext_remote("https://id.example.com"));
        assert!(!is_plaintext_remote("http://localhost:4455"));
        assert!(!is_plaintext_remote("http://127.0.0.1:4455"));
        assert!(!is_plaintext_remote("http://[::1]:4455"));
        assert!(!is_plaintext_remote(""));
    }

    #[test]
    fn debug_redacts_host_secret() {
        let c = Config::parse_str(
            r#"
            server_url = "https://id.example.com"
            host_id = "h"
            host_secret = "s3cr3t"
        "#,
        )
        .unwrap();
        let out = format!("{c:?}");
        assert!(out.contains("[redacted]"));
        assert!(out.contains("server_url"));
        assert!(!out.contains("s3cr3t"));
    }
}
