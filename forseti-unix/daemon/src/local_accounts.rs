//! Local passwd and group entries; read from the files because getpwnam/getgrnam would recurse into this daemon.

use std::collections::HashSet;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

pub const DEFAULT_PASSWD_PATH: &str = "/etc/passwd";
pub const DEFAULT_GROUP_PATH: &str = "/etc/group";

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

struct State<T> {
    stamp: Option<Stamp>,
    parsed: Option<Arc<T>>,
    available: bool,
}

/// A colon-separated database file, re-parsed when its stamp changes.
struct LocalFile<T> {
    path: PathBuf,
    parse: fn(&[u8]) -> Option<T>,
    unusable: &'static str,
    state: Mutex<State<T>>,
}

impl<T> LocalFile<T> {
    fn new(path: PathBuf, parse: fn(&[u8]) -> Option<T>, unusable: &'static str) -> Self {
        Self {
            path,
            parse,
            unusable,
            state: Mutex::new(State {
                stamp: None,
                parsed: None,
                available: true,
            }),
        }
    }

    /// `None` while the file cannot be read or holds no entries.
    fn get(&self) -> Option<Arc<T>> {
        // Stat the path each time: useradd/vipw replace the file by rename.
        let current = std::fs::metadata(&self.path).ok().map(|m| Stamp::of(&m));
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if current.is_some() && current == st.stamp && st.parsed.is_some() {
            return st.parsed.clone();
        }
        match self.load() {
            Ok((stamp, parsed)) => {
                if !st.available {
                    tracing::info!(path = %self.path.display(), "local file readable again");
                }
                st.available = true;
                st.stamp = Some(stamp);
                st.parsed = Some(Arc::new(parsed));
            }
            Err(e) => {
                if st.available {
                    tracing::warn!(path = %self.path.display(), error = %e, "{}", self.unusable);
                }
                st.available = false;
                st.stamp = None;
                st.parsed = None;
            }
        }
        st.parsed.clone()
    }

    fn load(&self) -> std::io::Result<(Stamp, T)> {
        let mut f = std::fs::File::open(&self.path)?;
        let stamp = Stamp::of(&f.metadata()?);
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        let parsed = (self.parse)(&buf)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "no entries"))?;
        Ok((stamp, parsed))
    }
}

pub struct LocalAccounts(LocalFile<HashSet<String>>);

impl LocalAccounts {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(LocalFile::new(
            path.into(),
            parse_passwd,
            "local passwd file unusable; refusing keys and login for all names",
        ))
    }

    /// `None` while the file cannot be read or holds no entries.
    pub fn names(&self) -> Option<Arc<HashSet<String>>> {
        self.0.get()
    }
}

#[derive(Debug, Default)]
pub struct GroupSet {
    pub names: HashSet<String>,
    pub gids: HashSet<u32>,
}

pub struct LocalGroups(LocalFile<GroupSet>);

impl LocalGroups {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(LocalFile::new(
            path.into(),
            parse_group,
            "local group file unusable; serving no central groups",
        ))
    }

    /// `None` while the file cannot be read or holds no entries.
    pub fn get(&self) -> Option<Arc<GroupSet>> {
        self.0.get()
    }
}

/// Mirrors glibc's `files` backend: leading blanks, `#` lines and lines without `:` are skipped.
fn fields(bytes: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    bytes.split(|&b| b == b'\n').filter_map(|line| {
        let line = line.trim_ascii_start();
        if line.first() == Some(&b'#') {
            return None;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let name = &line[..colon];
        (!name.is_empty()).then(|| (name, &line[colon + 1..]))
    })
}

fn parse_passwd(bytes: &[u8]) -> Option<HashSet<String>> {
    let names: HashSet<String> = fields(bytes)
        .map(|(name, _)| String::from_utf8_lossy(name).into_owned())
        .collect();
    (!names.is_empty()).then_some(names)
}

/// `name:passwd:gid:members`; a line with an unparsable gid still reserves its name.
fn parse_group(bytes: &[u8]) -> Option<GroupSet> {
    let mut set = GroupSet::default();
    for (name, rest) in fields(bytes) {
        set.names.insert(String::from_utf8_lossy(name).into_owned());
        let gid = rest.split(|&b| b == b':').nth(1).unwrap_or_default();
        if let Some(gid) = std::str::from_utf8(gid).ok().and_then(|g| g.parse().ok()) {
            set.gids.insert(gid);
        }
    }
    (!set.names.is_empty()).then_some(set)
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
        let names = parse_passwd(
            b"root:x:0:0::/root:/bin/sh\n\ngarbage\n:x:1:1::/:/bin/sh\n \tcarol:x:1000:1000::/home/carol:/bin/sh\n#dave:x:1001:1001::/:/bin/sh\n  #erin:x:1002:1002::/:/bin/sh",
        )
        .unwrap();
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

    const GROUPS: &str = "root:x:0:\nwheel:x:10:root\n";

    #[test]
    fn parses_group_names_and_gids() {
        let set =
            parse_group(b"root:x:0:\n#sudo:x:27:\nwheel:x:10:root,carol\nodd:x:nope:\n").unwrap();
        assert_eq!(
            set.names,
            HashSet::from(["root".into(), "wheel".into(), "odd".into()])
        );
        assert_eq!(set.gids, HashSet::from([0, 10]));
        assert!(parse_group(b"# empty\n").is_none());
    }

    #[test]
    fn local_groups_reload_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group");
        let lg = LocalGroups::new(&path);
        assert!(lg.get().is_none());

        std::fs::write(&path, GROUPS).unwrap();
        let g = lg.get().unwrap();
        assert!(g.names.contains("wheel") && g.gids.contains(&10) && !g.gids.contains(&27));
        assert!(Arc::ptr_eq(&g, &lg.get().unwrap()));

        replace(&path, &format!("{GROUPS}sudo:x:27:carol\n"));
        let g = lg.get().unwrap();
        assert!(g.names.contains("sudo") && g.gids.contains(&27));

        std::fs::write(&path, "root:x:0:\n").unwrap();
        let g = lg.get().unwrap();
        assert!(!g.names.contains("wheel") && !g.gids.contains(&10));

        std::fs::remove_file(&path).unwrap();
        assert!(lg.get().is_none());
    }
}
