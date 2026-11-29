//! Hand-vendored PAM constants (no bindgen). Values from Linux-PAM's
//! `/usr/include/security/_pam_types.h`; the kanidm pam crate uses the same set.

use libc::{c_int, c_uint};

pub type PamFlag = c_uint;
pub type PamItemType = c_int;
pub type PamMessageStyle = c_int;
pub type AlwaysZero = c_int;

// Item types
/// The tty name.
pub const PAM_TTY: PamItemType = 3;
/// The `pam_conv` structure.
pub const PAM_CONV: PamItemType = 5;

// Message styles
pub const PAM_PROMPT_ECHO_OFF: PamMessageStyle = 1;
pub const PAM_PROMPT_ECHO_ON: PamMessageStyle = 2;
pub const PAM_ERROR_MSG: PamMessageStyle = 3;
pub const PAM_TEXT_INFO: PamMessageStyle = 4;

// Return values (subset we map to). The full enum mirrors `_pam_types.h` so the
// discriminants are correct even where we don't construct a given variant.
#[allow(non_camel_case_types, dead_code)]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[repr(C)]
pub enum PamResultCode {
    PAM_SUCCESS = 0,
    PAM_OPEN_ERR = 1,
    PAM_SYMBOL_ERR = 2,
    PAM_SERVICE_ERR = 3,
    PAM_SYSTEM_ERR = 4,
    PAM_BUF_ERR = 5,
    PAM_PERM_DENIED = 6,
    PAM_AUTH_ERR = 7,
    PAM_CRED_INSUFFICIENT = 8,
    PAM_AUTHINFO_UNAVAIL = 9,
    PAM_USER_UNKNOWN = 10,
    PAM_MAXTRIES = 11,
    PAM_NEW_AUTHTOK_REQD = 12,
    PAM_ACCT_EXPIRED = 13,
    PAM_SESSION_ERR = 14,
    PAM_CRED_UNAVAIL = 15,
    PAM_CRED_EXPIRED = 16,
    PAM_CRED_ERR = 17,
    PAM_NO_MODULE_DATA = 18,
    PAM_CONV_ERR = 19,
    PAM_AUTHTOK_ERR = 20,
    PAM_AUTHTOK_RECOVERY_ERR = 21,
    PAM_AUTHTOK_LOCK_BUSY = 22,
    PAM_AUTHTOK_DISABLE_AGING = 23,
    PAM_TRY_AGAIN = 24,
    PAM_IGNORE = 25,
    PAM_ABORT = 26,
    PAM_AUTHTOK_EXPIRED = 27,
    PAM_MODULE_UNKNOWN = 28,
    PAM_BAD_ITEM = 29,
    PAM_CONV_AGAIN = 30,
    PAM_INCOMPLETE = 31,
}

impl PamResultCode {
    /// Decode a C return value; unknown values map to `PAM_SYSTEM_ERR`.
    pub fn from_raw(raw: c_int) -> Self {
        Self::try_from(raw).unwrap_or(Self::PAM_SYSTEM_ERR)
    }
}

impl TryFrom<c_int> for PamResultCode {
    type Error = c_int;

    fn try_from(raw: c_int) -> Result<Self, c_int> {
        use PamResultCode::*;
        Ok(match raw {
            0 => PAM_SUCCESS,
            1 => PAM_OPEN_ERR,
            2 => PAM_SYMBOL_ERR,
            3 => PAM_SERVICE_ERR,
            4 => PAM_SYSTEM_ERR,
            5 => PAM_BUF_ERR,
            6 => PAM_PERM_DENIED,
            7 => PAM_AUTH_ERR,
            8 => PAM_CRED_INSUFFICIENT,
            9 => PAM_AUTHINFO_UNAVAIL,
            10 => PAM_USER_UNKNOWN,
            11 => PAM_MAXTRIES,
            12 => PAM_NEW_AUTHTOK_REQD,
            13 => PAM_ACCT_EXPIRED,
            14 => PAM_SESSION_ERR,
            15 => PAM_CRED_UNAVAIL,
            16 => PAM_CRED_EXPIRED,
            17 => PAM_CRED_ERR,
            18 => PAM_NO_MODULE_DATA,
            19 => PAM_CONV_ERR,
            20 => PAM_AUTHTOK_ERR,
            21 => PAM_AUTHTOK_RECOVERY_ERR,
            22 => PAM_AUTHTOK_LOCK_BUSY,
            23 => PAM_AUTHTOK_DISABLE_AGING,
            24 => PAM_TRY_AGAIN,
            25 => PAM_IGNORE,
            26 => PAM_ABORT,
            27 => PAM_AUTHTOK_EXPIRED,
            28 => PAM_MODULE_UNKNOWN,
            29 => PAM_BAD_ITEM,
            30 => PAM_CONV_AGAIN,
            31 => PAM_INCOMPLETE,
            other => return Err(other),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_codes_round_trip() {
        for raw in 0..=31 {
            assert_eq!(PamResultCode::try_from(raw).map(|c| c as c_int), Ok(raw));
        }
    }

    #[test]
    fn unknown_codes_are_rejected() {
        assert_eq!(PamResultCode::try_from(99), Err(99));
        assert_eq!(PamResultCode::try_from(-1), Err(-1));
        assert_eq!(PamResultCode::try_from(32), Err(32));
        assert_eq!(PamResultCode::from_raw(99), PamResultCode::PAM_SYSTEM_ERR);
    }
}
