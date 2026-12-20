//! Pure POSIX-name validation + monotonic id allocation. No DB here so the
//! policy is unit-testable in isolation; callers feed the existing-id slice
//! from a SELECT (inside their transaction).

use std::collections::HashSet;

use crate::orgs::teams::Team;

/// NSS-safe group name for a team: its slug if POSIX-valid and not reserved, else `team-<id>`.
fn posix_group_name(t: &Team) -> String {
    if is_valid_username(&t.slug) && !is_reserved_username(&t.slug) {
        t.slug.clone()
    } else {
        format!("team-{}", t.id)
    }
}

/// The group name a team is served under on every resolver path. A slug in
/// `usernames` falls back to `team-<id>` so the user-private group keeps the name.
pub fn group_name(t: &Team, usernames: &HashSet<String>) -> String {
    if usernames.contains(&t.slug) {
        format!("team-{}", t.id)
    } else {
        posix_group_name(t)
    }
}

/// POSIX portable username: `[a-z_][a-z0-9_-]*`, 1..=32 chars. Stricter than
/// useradd's default on purpose: these names flow into NSS.
pub fn is_valid_username(s: &str) -> bool {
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

const RESERVED_USERNAMES: &[&str] = &[
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "nobody",
    "messagebus",
    "sshd",
    "adm",
    "admin",
    "wheel",
    "sudo",
    "operator",
    "ftp",
    "halt",
    "shutdown",
    "git",
    "postgres",
    "mysql",
    "redis",
    "nginx",
    "forseti",
    "ubuntu",
    "debian",
    "ec2-user",
    "centos",
    "fedora",
    "rocky",
    "almalinux",
    "cloud-user",
    "azureuser",
    "opc",
    "core",
    "pi",
    "vagrant",
    "deploy",
    "ansible",
    "docker",
    "lxd",
    "incus-admin",
    "libvirt",
    "kvm",
    "disk",
    "shadow",
    "staff",
    "users",
];

/// System account names a new POSIX account may not take.
pub fn is_reserved_username(s: &str) -> bool {
    s.starts_with("systemd-") || RESERVED_USERNAMES.contains(&s)
}

/// A login shell fit to hand the NSS resolver: an absolute path, no control
/// characters, no whitespace, no `:` (the `passwd` field separator, which
/// would let a shell smuggle extra fields into the entry). The NUL is the pointed one - the shell is a
/// field of every `passwd` entry, and a NUL in there is what makes the C-side
/// buffer writer panic across the ABI into sshd or sudo. The resolver drops
/// such an entry now, but nothing should be able to store one in the first
/// place. Length matches the username cap's order of magnitude; real shells
/// are far shorter.
pub fn is_valid_shell(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.starts_with('/')
        && !s.contains("//")
        && !s.ends_with('/')
        && !s
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == ':')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_usernames_are_refused() {
        assert!(is_reserved_username("root"));
        assert!(is_reserved_username("www-data"));
        assert!(is_reserved_username("systemd-network"));
        for name in [
            "ubuntu",
            "debian",
            "ec2-user",
            "centos",
            "fedora",
            "rocky",
            "almalinux",
            "cloud-user",
            "azureuser",
            "opc",
            "core",
            "pi",
            "vagrant",
            "deploy",
            "ansible",
            "docker",
            "lxd",
            "incus-admin",
            "libvirt",
            "kvm",
            "disk",
            "shadow",
            "staff",
            "users",
        ] {
            assert!(is_reserved_username(name), "{name}");
        }
        assert!(!is_reserved_username("alice"));
        assert!(!is_reserved_username("rooter"));
    }

    fn team(id: &str, slug: &str) -> Team {
        Team {
            id: id.into(),
            org_id: "org".into(),
            name: slug.into(),
            slug: slug.into(),
            gid: Some(3_000_000),
            parent_id: None,
            created_at: String::new(),
            created_by: None,
        }
    }

    #[test]
    fn reserved_slug_falls_back_to_team_id() {
        let none = HashSet::new();
        for slug in [
            "wheel",
            "sudo",
            "admin",
            "adm",
            "git",
            "systemd-journal",
            "docker",
            "lxd",
            "incus-admin",
            "libvirt",
            "kvm",
            "disk",
            "shadow",
            "staff",
            "users",
        ] {
            assert_eq!(group_name(&team("t1", slug), &none), "team-t1", "{slug}");
        }
        assert_eq!(group_name(&team("t1", "platform"), &none), "platform");
        assert_eq!(group_name(&team("t1", "9lives"), &none), "team-t1");
    }

    #[test]
    fn slug_equal_to_a_username_falls_back_to_team_id() {
        let usernames = HashSet::from(["alice".to_string()]);
        assert_eq!(group_name(&team("t1", "alice"), &usernames), "team-t1");
        assert_eq!(group_name(&team("t1", "platform"), &usernames), "platform");
    }

    #[test]
    fn valid_shells_are_absolute_and_clean() {
        assert!(is_valid_shell("/bin/bash"));
        assert!(is_valid_shell("/usr/sbin/nologin"));
        assert!(is_valid_shell("/bin/sh"));
    }

    #[test]
    fn invalid_shells_are_refused() {
        assert!(!is_valid_shell(""));
        assert!(!is_valid_shell("bash"), "must be absolute");
        assert!(!is_valid_shell("/bin/"), "trailing slash");
        assert!(!is_valid_shell("/bin//bash"), "empty path segment");
        assert!(!is_valid_shell("/bin/my shell"), "whitespace");
        assert!(!is_valid_shell("/bin/sh\n/bin/evil"), "newline");
        assert!(!is_valid_shell("/bin/sh:0:0"), "passwd field separator");
        // The one that aborts sshd if it reaches the NSS buffer writer.
        assert!(!is_valid_shell("/bin/sh\0/bin/evil"), "interior NUL");
        assert!(!is_valid_shell(&format!("/bin/{}", "a".repeat(300))));
    }

    #[test]
    fn valid_posix_names() {
        assert!(is_valid_username("alice"));
        assert!(is_valid_username("a_b-c1"));
        assert!(is_valid_username("_svc"));
    }
    #[test]
    fn invalid_posix_names() {
        assert!(!is_valid_username(""));
        assert!(!is_valid_username("1alice")); // leading digit
        assert!(!is_valid_username("Alice")); // uppercase
        assert!(!is_valid_username("a b")); // space
        assert!(!is_valid_username(&"x".repeat(33))); // >32
    }
}
