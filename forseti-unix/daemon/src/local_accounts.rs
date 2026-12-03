//! Local passwd names; read from the file because getpwnam would recurse into this daemon.

use std::collections::HashSet;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

pub const DEFAULT_PASSWD_PATH: &str = "/etc/passwd";

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
}

impl Stamp {
    fn of(m: &std::fs::Metadata) -> Self {
        Self {
            ino: m.ino(),
            size: m.size(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
        }
    }
}

struct State {
    stamp: Option<Stamp>,
    names: Option<Arc<HashSet<String>>>,
    available: bool,
}

pub struct LocalAccounts {
    path: PathBuf,
    state: Mutex<State>,
}

impl LocalAccounts {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            state: Mutex::new(State {
                stamp: None,
                names: None,
                available: true,
            }),
        }
    }

    /// `None` while the file cannot be read or holds no entries.
    pub fn names(&self) -> Option<Arc<HashSet<String>>> {
        // Stat the path each time: useradd/vipw replace the file by rename.
        let current = std::fs::metadata(&self.path).ok().map(|m| Stamp::of(&m));
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if current.is_some() && current == st.stamp && st.names.is_some() {
            return st.names.clone();
        }
        match self.load() {
            Ok((stamp, names)) => {
                if !st.available {
                    tracing::info!(path = %self.path.display(), "local passwd file readable again");
                }
                st.available = true;
                st.stamp = Some(stamp);
                st.names = Some(Arc::new(names));
            }
            Err(e) => {
                if st.available {
                    tracing::warn!(
                        path = %self.path.display(),
                        error = %e,
                        "local passwd file unusable; refusing keys and login for all names"
                    );
                }
                st.available = false;
                st.stamp = None;
                st.names = None;
            }
        }
        st.names.clone()
    }

    fn load(&self) -> std::io::Result<(Stamp, HashSet<String>)> {
        let mut f = std::fs::File::open(&self.path)?;
        let stamp = Stamp::of(&f.metadata()?);
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        let names = parse(&buf);
        if names.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "no passwd entries",
            ));
        }
        Ok((stamp, names))
    }
}

/// Mirrors glibc's `files` backend: leading blanks, `#` lines and lines without `:` are skipped.
fn parse(bytes: &[u8]) -> HashSet<String> {
    bytes
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let line = line.trim_ascii_start();
            if line.first() == Some(&b'#') {
                return None;
            }
            let name = &line[..line.iter().position(|&b| b == b':')?];
            (!name.is_empty()).then(|| String::from_utf8_lossy(name).into_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "root:x:0:0:root:/root:/bin/sh\ncarol:x:1000:1000::/home/carol:/bin/sh\n";

    fn replace(path: &std::path::Path, body: &str) {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, body).unwrap();
        std::fs::rename(&tmp, path).unwrap();
    }

    #[test]
    fn parses_names_and_skips_malformed_lines() {
        let names = parse(
            b"root:x:0:0::/root:/bin/sh\n\ngarbage\n:x:1:1::/:/bin/sh\n \tcarol:x:1000:1000::/home/carol:/bin/sh\n#dave:x:1001:1001::/:/bin/sh\n  #erin:x:1002:1002::/:/bin/sh",
        );
        assert_eq!(names.len(), 2);
        assert!(names.contains("root"));
        assert!(names.contains("carol"));
    }

    #[test]
    fn reloads_after_rename_and_in_place_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("passwd");
        std::fs::write(&path, BASE).unwrap();
        let la = LocalAccounts::new(&path);
        let n = la.names().unwrap();
        assert!(n.contains("carol") && !n.contains("dave"));

        replace(
            &path,
            &format!("{BASE}dave:x:1001:1001::/home/dave:/bin/sh\n"),
        );
        assert!(la.names().unwrap().contains("dave"));

        std::fs::write(&path, "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        let n = la.names().unwrap();
        assert!(!n.contains("carol") && !n.contains("dave"));
    }

    #[test]
    fn unchanged_file_is_not_reparsed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("passwd");
        std::fs::write(&path, BASE).unwrap();
        let la = LocalAccounts::new(&path);
        let a = la.names().unwrap();
        let b = la.names().unwrap();
        assert!(Arc::ptr_eq(&a, &b));
    }

    #[test]
    fn missing_or_empty_file_is_unavailable_until_fixed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("passwd");
        let la = LocalAccounts::new(&path);
        assert!(la.names().is_none());
        std::fs::write(&path, "").unwrap();
        assert!(la.names().is_none());
        replace(&path, BASE);
        assert!(la.names().unwrap().contains("carol"));
        std::fs::remove_file(&path).unwrap();
        assert!(la.names().is_none());
    }
}
