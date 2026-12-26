//! `pam_forseti.so` — the Forseti device-auth PAM module.
//!
//! A thin, libc-only cdylib that PAM dlopens into `sshd`/`login`. It runs the
//! OAuth 2.0 Device Authorization Grant conversation by talking ONLY to the
//! local `forseti-unixd` daemon over its Unix socket (`PamRequest`/`PamResponse`);
//! it never sees OAuth tokens — the daemon returns `pending | success | denied`.
//!
//! Lockout-safety is paramount (this loads into pre-auth sshd):
//! - a name in `/etc/passwd` → `PAM_IGNORE` in auth, setcred and account, before
//!   the daemon is asked, so an outage never reaches local accounts.
//! - non-interactive callers (no tty) → `PAM_IGNORE`, never start a device flow.
//! - non-Forseti users → daemon says `Unknown` → `PAM_IGNORE` → falls to `pam_unix`.
//! - daemon unreachable (auth) → `PAM_AUTHINFO_UNAVAIL` → falls to the next module.
//! - daemon unreachable (account) → `PAM_AUTHINFO_UNAVAIL` → the control map's
//!   `authinfo_unavail=die` denies the login.
//! - the poll loop is wall-clock + attempt bounded (< sshd `LoginGraceTime`).
//! - the conversation always shows state and always has a cancel point.
//!
//! See `core.rs` for the testable poll-driver; this file is just the FFI glue.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]

pub mod core;
pub mod pam;

use std::ffi::CStr;
use std::time::{Duration, Instant};

use forseti_unix_proto::{PamRequest, PamResponse};

use crate::core::{AUTH_CALL_TIMEOUT, Conversation, Daemon, is_local_name, map_account_response};
use crate::pam::constants::{PamFlag, PamMessageStyle, PamResultCode};
use crate::pam::conv::PamConv;
use crate::pam::module::{PamHandle, PamHooks};

// Fixed, never read from the environment: sudo/su/login run this module with
// the caller's environ, so an env override would let a local user substitute
// their own socket and answer as the daemon.
const SOCKET: &str = "/run/forseti/unixd.sock";

/// Above the daemon's `request_timeout_secs` (default 3), after which its cache answers.
const ACCOUNT_CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// A missing or unreadable file counts as not local.
fn is_local_user(username: &str) -> bool {
    std::fs::read("/etc/passwd").is_ok_and(|passwd| is_local_name(&passwd, username))
}

/// Real conversation seam over a `PamConv`.
struct PamConvChannel<'a> {
    conv: &'a PamConv,
}

impl Conversation for PamConvChannel<'_> {
    fn send(&self, style: PamMessageStyle, msg: &str) -> Result<Option<String>, PamResultCode> {
        self.conv.send(style, msg)
    }
}

/// Real daemon seam over the blocking socket client (fail-soft `None`).
struct SocketDaemon {
    timeout: Duration,
}

impl Daemon for SocketDaemon {
    fn query(&self, req: &PamRequest) -> Option<PamResponse> {
        forseti_unix_client::query_pam(SOCKET, req, self.timeout)
    }
}

pub struct PamForseti;

impl PamHooks for PamForseti {
    fn sm_authenticate(pamh: &PamHandle, _args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        let username = match pamh.get_user() {
            Ok(u) => u,
            Err(e) => return e,
        };

        if is_local_user(&username) {
            return PamResultCode::PAM_IGNORE;
        }

        // No-tty fast-fail (R8): never start a device flow for a non-interactive
        // caller. Treat a missing tty AND a tty lookup error as "no tty".
        let tty = pamh.get_tty().unwrap_or(None);
        if !crate::core::has_usable_tty(tty.as_deref()) {
            return PamResultCode::PAM_IGNORE;
        }

        let conv = match pamh.get_conv() {
            Ok(c) => c,
            Err(e) => return e,
        };

        let channel = PamConvChannel { conv };
        let daemon = SocketDaemon {
            timeout: AUTH_CALL_TIMEOUT,
        };

        crate::core::run_device_auth(
            &channel,
            &daemon,
            &username,
            Instant::now,
            // Real sleep drives the poll cadence between AuthPoll round-trips.
            std::thread::sleep,
        )
    }

    fn acct_mgmt(pamh: &PamHandle, _args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        let username = match pamh.get_user() {
            Ok(u) => u,
            Err(e) => return e,
        };

        if is_local_user(&username) {
            return PamResultCode::PAM_IGNORE;
        }

        let daemon = SocketDaemon {
            timeout: ACCOUNT_CALL_TIMEOUT,
        };
        map_account_response(
            daemon
                .query(&PamRequest::AccountAllowed { username })
                .as_ref(),
        )
    }

    fn sm_setcred(pamh: &PamHandle, _args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        if pamh.get_user().is_ok_and(|user| is_local_user(&user)) {
            return PamResultCode::PAM_IGNORE;
        }
        PamResultCode::PAM_SUCCESS
    }

    fn sm_open_session(_pamh: &PamHandle, _args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        // No-op: pam_mkhomedir handles home dir creation in the stack.
        PamResultCode::PAM_SUCCESS
    }

    fn sm_close_session(_pamh: &PamHandle, _args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        PamResultCode::PAM_SUCCESS
    }

    fn sm_chauthtok(_pamh: &PamHandle, _args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        PamResultCode::PAM_IGNORE
    }
}

pam_hooks!(PamForseti);
