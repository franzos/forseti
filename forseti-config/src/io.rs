use std::fs::{self, File, OpenOptions};
use std::io::{IsTerminal as _, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, fchown};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngExt as _;
use sha2::{Digest as _, Sha256};

const BACKUP_RING_SIZE: usize = 3;

// ---------------------------------------------------------------------------
// Target resolution
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct Target {
    pub path: PathBuf,
}

/// Canonicalize `path`'s parent directory (resolving any symlinks in it), then
/// join the final component back on without resolving it: a symlinked final
/// component is rejected unless `follow_symlink` is set, in which case the
/// fully resolved path is used instead. A nonexistent file under an existing
/// parent directory is fine (the `forseti-config init` case).
pub(crate) fn resolve_target(path: &Path, follow_symlink: bool) -> anyhow::Result<Target> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let canon_parent = parent
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("{}: {e}", parent.display()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{}: not a file path", path.display()))?;
    let candidate = canon_parent.join(file_name);

    match fs::symlink_metadata(&candidate) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if follow_symlink {
                let resolved = candidate
                    .canonicalize()
                    .map_err(|e| anyhow::anyhow!("{}: {e}", candidate.display()))?;
                Ok(Target { path: resolved })
            } else {
                Err(anyhow::anyhow!(
                    "{}: refusing to operate on a symlink (pass --follow-symlink to override)",
                    candidate.display()
                ))
            }
        }
        _ => Ok(Target { path: candidate }),
    }
}

// ---------------------------------------------------------------------------
// Directory locking
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct LockGuard(#[allow(dead_code)] File); // held only for its Drop (releases the lock)

/// Advisory `flock(2)` on `.forseti-config.lock` next to `target`. Locks are per open
/// file description (unlike `fcntl` record locks, which are per-process and
/// wouldn't conflict with a second open by the same process), so a second
/// in-process acquisition correctly fails. Releases automatically when the
/// guard (and its `File`) drops and the fd closes.
pub(crate) fn lock_config_dir(target: &Target) -> anyhow::Result<LockGuard> {
    let dir = target
        .path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock_path = dir.join(".forseti-config.lock");
    if !lock_path.exists() {
        // Left to root, the lock would shut out the user who owns the config.
        let attrs = Attrs::of(&target.path)?.map(|a| Attrs { mode: 0o600, ..a });
        if let Err(e) = create_file(&lock_path, attrs, |_| Ok(()))
            && !lock_path.exists()
        {
            return Err(e);
        }
    }
    let file = OpenOptions::new()
        .write(true)
        .open(&lock_path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", lock_path.display()))?;

    match file.try_lock() {
        Ok(()) => Ok(LockGuard(file)),
        Err(fs::TryLockError::WouldBlock) => {
            Err(anyhow::anyhow!("another forseti-config modify is running"))
        }
        Err(fs::TryLockError::Error(e)) => Err(anyhow::anyhow!("{}: {e}", lock_path.display())),
    }
}

// ---------------------------------------------------------------------------
// Ownership
// ---------------------------------------------------------------------------

/// Owner, group and mode a written file gets.
#[derive(Clone, Copy)]
pub(crate) struct Attrs {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

impl Attrs {
    /// `None` when `path` doesn't exist.
    pub(crate) fn of(path: &Path) -> anyhow::Result<Option<Self>> {
        match fs::metadata(path) {
            Ok(m) => Ok(Some(Attrs {
                uid: m.uid(),
                gid: m.gid(),
                mode: m.mode() & 0o777,
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(anyhow::anyhow!("{}: {e}", path.display())),
        }
    }
}

/// Create `path`, 0600 until it is complete and has its owner and group; a failure removes it.
fn create_file(
    path: &Path,
    attrs: Option<Attrs>,
    fill: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true) // O_EXCL
        .mode(0o600)
        .open(path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    let result = (|| {
        if let Some(a) = attrs {
            let meta = file.metadata()?;
            if (meta.uid(), meta.gid()) != (a.uid, a.gid) {
                fchown(&file, Some(a.uid), Some(a.gid)).map_err(|e| {
                    anyhow::anyhow!(
                        "{}: can't give it owner {} and group {} like the config file ({e}), \
                         so nothing was written there. Run this as root, or as the owner if that \
                         user is in group {}.",
                        path.display(),
                        a.uid,
                        a.gid,
                        a.gid
                    )
                })?;
            }
        }
        fill(&mut file)?;
        if let Some(a) = attrs {
            file.set_permissions(fs::Permissions::from_mode(a.mode))?;
        }
        file.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        fs::remove_file(path).ok();
    }
    result
}

// ---------------------------------------------------------------------------
// Backups
// ---------------------------------------------------------------------------

fn backup_prefix(target: &Target) -> anyhow::Result<(PathBuf, String)> {
    let dir = target
        .path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let file_name = target
        .path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{}: not a file path", target.path.display()))?
        .to_string_lossy()
        .into_owned();
    Ok((dir, file_name))
}

/// Copy `target` to `<file>.bak.<unix-secs>` with its owner and group and mode
/// 0600, then prune the ring to the newest `BACKUP_RING_SIZE`. No-op (`Ok(None)`) when `target` doesn't
/// exist yet.
pub(crate) fn backup(target: &Target) -> anyhow::Result<Option<PathBuf>> {
    let Some(attrs) = Attrs::of(&target.path)? else {
        return Ok(None);
    };
    let (dir, file_name) = backup_prefix(target)?;
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("system clock before epoch: {e}"))?
        .as_secs();
    let backup_path = dir.join(format!("{file_name}.bak.{secs}"));

    let mut src =
        File::open(&target.path).map_err(|e| anyhow::anyhow!("{}: {e}", target.path.display()))?;
    let attrs = Attrs {
        mode: 0o600,
        ..attrs
    };
    create_file(&backup_path, Some(attrs), |dst| {
        std::io::copy(&mut src, dst).map(|_| ())
    })?;

    let ring = list_backups(target)?; // newest first
    for stale in ring.into_iter().skip(BACKUP_RING_SIZE) {
        fs::remove_file(stale).ok();
    }
    Ok(Some(backup_path))
}

/// All `<file>.bak.<unix-secs>` backups for `target`, newest first.
pub(crate) fn list_backups(target: &Target) -> anyhow::Result<Vec<PathBuf>> {
    let (dir, file_name) = backup_prefix(target)?;
    let prefix = format!("{file_name}.bak.");

    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(anyhow::anyhow!("{}: {e}", dir.display())),
    };

    let mut backups: Vec<(u64, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(suffix) = name.strip_prefix(&prefix)
            && let Ok(secs) = suffix.parse::<u64>()
        {
            backups.push((secs, entry.path()));
        }
    }
    backups.sort_by_key(|b| std::cmp::Reverse(b.0));
    Ok(backups.into_iter().map(|(_, p)| p).collect())
}

// ---------------------------------------------------------------------------
// Atomic writes
// ---------------------------------------------------------------------------

fn random_hex_suffix() -> String {
    let n: u32 = rand::rng().random();
    format!("{n:08x}")
}

/// Replace `target` with `contents`, keeping its owner, group and mode; a new
/// file is 0600. Refuses when the owner or group can't be kept.
pub(crate) fn atomic_write(target: &Target, contents: &[u8]) -> anyhow::Result<()> {
    write_with(target, contents, Attrs::of(&target.path)?)
}

/// Fails when `atomic_write` couldn't keep the owner and group of `target`.
pub(crate) fn check_replaceable(target: &Target) -> anyhow::Result<()> {
    let probe = target
        .path
        .with_extension(format!("tmp.{}", random_hex_suffix()));
    create_file(&probe, Attrs::of(&target.path)?, |_| Ok(()))?;
    fs::remove_file(&probe).map_err(|e| anyhow::anyhow!("{}: {e}", probe.display()))
}

/// Write `contents` to `target` via a randomized `O_EXCL` temp file in the same
/// directory (so the final rename is same-filesystem/atomic), fsync, then
/// rename over the target. Stale `.<name>.tmp.*` files for this target (left by
/// a prior crashed write) are removed first.
pub(crate) fn write_with(
    target: &Target,
    contents: &[u8],
    attrs: Option<Attrs>,
) -> anyhow::Result<()> {
    let dir = target
        .path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{}: not a file path", target.path.display()))?
        .to_string_lossy()
        .into_owned();

    let stale_prefix = format!(".{file_name}.tmp.");
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(&stale_prefix)
            {
                fs::remove_file(entry.path()).ok();
            }
        }
    }

    let tmp_path = dir.join(format!(".{file_name}.tmp.{}", random_hex_suffix()));
    create_file(&tmp_path, attrs, |tmp| tmp.write_all(contents))?;
    fs::rename(&tmp_path, &target.path).map_err(|e| {
        fs::remove_file(&tmp_path).ok();
        anyhow::anyhow!(
            "renaming {} to {}: {e}",
            tmp_path.display(),
            target.path.display()
        )
    })
}

// ---------------------------------------------------------------------------
// Secret input
// ---------------------------------------------------------------------------

pub(crate) enum SecretSource {
    Env(String),
    File(PathBuf),
    Stdin,
    Prompt(&'static str),
}

/// Read a secret from the given source, trimming trailing whitespace
/// (`Env`/`File`/`Stdin`) so a stray trailing newline from `echo` or an
/// editor doesn't become part of the value.
///
/// `Prompt` refuses when stdin isn't a TTY (script/CI context) rather than
/// silently hanging or reading garbage, and points the caller at the
/// `--*-stdin` alternative. `rpassword::prompt_password` saves and restores
/// the terminal's echo state around the blocking read, but that restore runs
/// only on normal return — see the crate-level note in this module's report
/// for the SIGINT-mid-prompt limitation; no signal handler is installed here.
pub(crate) fn read_secret(src: SecretSource) -> anyhow::Result<String> {
    match src {
        SecretSource::Env(name) => {
            let v = std::env::var(&name).map_err(|_| {
                // The secret itself passed in place of the name must not be echoed.
                let is_name = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
                if name.chars().all(is_name) {
                    anyhow::anyhow!("environment variable {name} is not set")
                } else {
                    anyhow::anyhow!(
                        "the given environment variable is not set (pass its name, not the secret)"
                    )
                }
            })?;
            Ok(v.trim_end().to_string())
        }
        SecretSource::File(path) => {
            warn_if_readable_by_others(&path);
            let v = fs::read_to_string(&path)
                .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
            Ok(v.trim_end().to_string())
        }
        SecretSource::Stdin => {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            Ok(buf.trim_end().to_string())
        }
        SecretSource::Prompt(label) => {
            if !std::io::stdin().is_terminal() {
                anyhow::bail!("{label}: stdin is not a TTY; use --*-stdin instead");
            }
            let v = rpassword::prompt_password(format!("{label}: "))?;
            Ok(v.trim_end().to_string())
        }
    }
}

fn warn_if_readable_by_others(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            eprintln!(
                "warning: {} is readable by group/other (mode {:o}); consider chmod 600",
                path.display(),
                mode & 0o777
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Fingerprinting
// ---------------------------------------------------------------------------

pub(crate) fn fingerprint(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    hex::encode(digest)[..8].to_string()
}

// ---------------------------------------------------------------------------
// git tracking
// ---------------------------------------------------------------------------

/// True when `git ls-files --error-unmatch <path>` succeeds, run with cwd set
/// to `path`'s directory. Any error (not a repo, git missing, not tracked)
/// is treated as "not tracked" — this only feeds an operator-facing warning.
pub(crate) fn is_git_tracked(path: &Path) -> bool {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(file_name) = path.file_name() else {
        return false;
    };
    std::process::Command::new("git")
        .arg("ls-files")
        .arg("--error-unmatch")
        .arg(file_name)
        .current_dir(dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// A supplementary group of the test process that differs from `path`'s group.
#[cfg(test)]
pub(crate) fn second_group(path: &Path) -> Option<u32> {
    let own = fs::metadata(path).unwrap().gid();
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let group = status
        .lines()
        .find_map(|l| l.strip_prefix("Groups:"))?
        .split_whitespace()
        .filter_map(|g| g.parse().ok())
        .find(|g| *g != own);
    if group.is_none() {
        eprintln!("skipped: the test user has a single group");
    }
    group
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::chown;

    fn unique_tmp_dir(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("forseti-io-{}-{label}", std::process::id()))
    }

    #[test]
    fn atomic_write_preserves_existing_mode() {
        let dir = unique_tmp_dir("atomic-preserve");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.yml");
        fs::write(&file, b"old").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

        let target = resolve_target(&file, false).unwrap();
        atomic_write(&target, b"new content").unwrap();

        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o644,
            "atomic_write must preserve the pre-existing mode"
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), "new content");

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn atomic_write_creates_as_0600_when_target_absent() {
        let dir = unique_tmp_dir("atomic-fresh");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.yml");

        let target = resolve_target(&file, false).unwrap();
        atomic_write(&target, b"fresh").unwrap();

        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "atomic_write must create as 0600 when there's no prior file"
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn backup_creates_0600_bak_file() {
        let dir = unique_tmp_dir("backup-mode");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.yml");
        fs::write(&file, b"secret-content").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

        let target = Target { path: file.clone() };
        let backup_path = backup(&target)
            .unwrap()
            .expect("existing target must back up");
        assert!(
            backup_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("config.yml.bak."),
            "unexpected backup name: {backup_path:?}"
        );
        let mode = fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn write_and_backup_keep_the_group() {
        let dir = unique_tmp_dir("keep-group");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.yml");
        fs::write(&file, b"old").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        let Some(gid) = second_group(&file) else {
            return;
        };
        chown(&file, None, Some(gid)).unwrap();

        let target = Target { path: file.clone() };
        let _lock = lock_config_dir(&target).unwrap();
        let bak = backup(&target).unwrap().unwrap();
        atomic_write(&target, b"new").unwrap();

        let meta = fs::metadata(dir.join(".forseti-config.lock")).unwrap();
        assert_eq!((meta.gid(), meta.mode() & 0o777), (gid, 0o600));

        let meta = fs::metadata(&file).unwrap();
        assert_eq!((meta.gid(), meta.mode() & 0o777), (gid, 0o640));
        let meta = fs::metadata(&bak).unwrap();
        assert_eq!((meta.gid(), meta.mode() & 0o777), (gid, 0o600));

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_write_that_cannot_keep_the_owner_changes_nothing() {
        let dir = unique_tmp_dir("refuse-owner");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.yml");
        fs::write(&file, b"old").unwrap();
        if fs::metadata(&file).unwrap().uid() == 0 {
            return;
        }
        let root = Attrs {
            uid: 0,
            gid: 0,
            mode: 0o644,
        };

        let target = Target { path: file.clone() };
        let err = write_with(&target, b"new", Some(root)).unwrap_err();

        assert!(err.to_string().contains("owner 0"), "{err}");
        assert!(err.to_string().contains("in group 0"), "{err}");
        assert_eq!(fs::read_to_string(&file).unwrap(), "old");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "temp file left");

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn backup_noops_when_target_missing() {
        let dir = unique_tmp_dir("backup-missing");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.yml");
        let target = Target { path: file };
        assert_eq!(backup(&target).unwrap(), None);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn backup_prunes_ring_to_newest_three() {
        let dir = unique_tmp_dir("backup-prune");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.yml");
        fs::write(&file, b"content").unwrap();
        let target = Target { path: file.clone() };

        // Seed 3 synthetic older backups so the pruning path doesn't depend on
        // real wall-clock gaps between unix-second-granularity timestamps.
        for secs in [1_000u64, 1_001, 1_002] {
            fs::write(dir.join(format!("config.yml.bak.{secs}")), b"old").unwrap();
        }

        let created = backup(&target).unwrap().expect("target exists");
        assert!(created.exists());

        let remaining = list_backups(&target).unwrap();
        assert_eq!(remaining.len(), 3, "ring must keep exactly 3 backups");
        assert!(
            !remaining.iter().any(|p| p
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".bak.1000")),
            "oldest backup (.bak.1000) must be pruned"
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn list_backups_orders_newest_first() {
        let dir = unique_tmp_dir("list-order");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.yml");
        fs::write(&file, b"content").unwrap();
        let target = Target { path: file.clone() };

        for secs in [500u64, 700, 600] {
            fs::write(dir.join(format!("config.yml.bak.{secs}")), b"x").unwrap();
        }

        let backups = list_backups(&target).unwrap();
        let names: Vec<_> = backups
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            vec![
                "config.yml.bak.700".to_string(),
                "config.yml.bak.600".to_string(),
                "config.yml.bak.500".to_string(),
            ]
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolve_target_rejects_symlink_without_flag() {
        let dir = unique_tmp_dir("resolve-symlink");
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.yml");
        fs::write(&real, b"x").unwrap();
        let link = dir.join("link.yml");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let err = resolve_target(&link, false).unwrap_err();
        assert!(err.to_string().contains("symlink"), "err: {err}");

        let ok = resolve_target(&link, true).unwrap();
        assert_eq!(ok.path, real.canonicalize().unwrap());

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolve_target_allows_nonexistent_file_with_existing_parent() {
        let dir = unique_tmp_dir("resolve-init");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("not-yet.yml");

        let target = resolve_target(&file, false).unwrap();
        assert_eq!(target.path.file_name().unwrap(), "not-yet.yml");

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn fingerprint_is_8_hex_chars() {
        let fp = fingerprint("x");
        assert_eq!(fp.len(), 8);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()), "fp: {fp}");
    }

    #[test]
    fn read_secret_env_trims_trailing_whitespace() {
        // SAFETY: test-only; this env var name is unique to this test and no
        // other thread in the test binary touches it concurrently.
        unsafe {
            std::env::set_var("FORSETI_TEST_IO_SECRET", "tok\n");
        }
        let v = read_secret(SecretSource::Env("FORSETI_TEST_IO_SECRET".to_string())).unwrap();
        assert_eq!(v, "tok");
        unsafe {
            std::env::remove_var("FORSETI_TEST_IO_SECRET");
        }
    }

    #[test]
    fn read_secret_env_missing_is_an_error() {
        let err = read_secret(SecretSource::Env(
            "FORSETI_TEST_IO_SECRET_MISSING".to_string(),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("FORSETI_TEST_IO_SECRET_MISSING"));

        let err = read_secret(SecretSource::Env("pl4nted-secret".to_string())).unwrap_err();
        assert!(!err.to_string().contains("pl4nted"), "{err}");
    }

    #[test]
    fn lock_config_dir_second_acquisition_in_process_fails() {
        let dir = unique_tmp_dir("lock");
        fs::create_dir_all(&dir).unwrap();

        let target = Target {
            path: dir.join("config.yml"),
        };
        let _guard = lock_config_dir(&target).unwrap();
        let err = lock_config_dir(&target).unwrap_err();
        assert_eq!(err.to_string(), "another forseti-config modify is running");

        drop(_guard);
        // A sibling test forking a child holds a copy of the descriptor until its exec.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let _guard2 = loop {
            match lock_config_dir(&target) {
                Ok(guard) => break guard,
                Err(_) if std::time::Instant::now() < deadline => std::thread::yield_now(),
                Err(e) => panic!("{e}"),
            }
        };

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn is_git_tracked_false_outside_a_repo() {
        let dir = unique_tmp_dir("git-tracked");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.yml");
        fs::write(&file, b"x").unwrap();
        assert!(!is_git_tracked(&file));

        fs::remove_dir_all(&dir).ok();
    }
}
