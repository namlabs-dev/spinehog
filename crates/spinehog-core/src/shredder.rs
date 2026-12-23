//! Data Shredder: overwrite then delete files so they cannot be recovered with undelete tools.
//!
//! Honest limitation: on SSDs / APFS (copy-on-write, wear levelling) an overwrite is not
//! guaranteed to hit the original physical blocks. FileVault (full-disk encryption) is what
//! really protects deleted data there; the UI says so.

use crate::paths::AppPaths;
use serde::{Deserialize, Serialize};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ShredResult {
    pub files: u64,
    pub bytes: u64,
    pub failed: Vec<String>,
}

/// Paths that must never be shredded: system locations, the home folder itself, Spinehog's data.
fn is_protected(path: &Path, paths: &AppPaths) -> bool {
    let home = crate::paths::home();
    if path == home || path.starts_with(&paths.data) || path.parent().is_none() {
        return true;
    }
    let allowed_roots: Vec<PathBuf> = {
        let mut v = vec![home.clone()];
        #[cfg(target_os = "macos")]
        {
            v.push(PathBuf::from("/Volumes"));
            v.push(PathBuf::from("/Users/Shared"));
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            v.push(PathBuf::from("/media"));
            v.push(PathBuf::from("/mnt"));
            v.push(PathBuf::from("/tmp"));
        }
        #[cfg(windows)]
        {
            if let Some(t) = std::env::var_os("TEMP") {
                v.push(PathBuf::from(t));
            }
        }
        v
    };
    if !allowed_roots.iter().any(|r| path.starts_with(r)) {
        return true;
    }
    // The standard home folders themselves (Documents, Desktop, Library…) are kept; their contents can be shredded.
    const KEEP: &[&str] = &[
        "Desktop",
        "Documents",
        "Downloads",
        "Pictures",
        "Movies",
        "Music",
        "Public",
        "Applications",
        "Library",
        "OneDrive",
        "iCloud Drive",
    ];
    let top_level_standard = path.parent() == Some(home.as_path())
        && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| KEEP.contains(&n));
    top_level_standard || path.starts_with(home.join("Library"))
}

/// xorshift64* stream: overwrite data only needs to be unpredictable-looking, not cryptographic.
struct Noise(u64);
impl Noise {
    fn new() -> Self {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1)
            ^ (std::process::id() as u64) << 32;
        Noise(seed | 1)
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            let v = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn shred_file(path: &Path, noise: &mut Noise) -> std::io::Result<u64> {
    let len = std::fs::symlink_metadata(path)?.len();
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
        let mut buf = vec![0u8; 1 << 20];
        // Pass 1: random data, pass 2: zeros.
        for pass in 0..2 {
            f.seek(SeekFrom::Start(0))?;
            let mut left = len;
            while left > 0 {
                let n = left.min(buf.len() as u64) as usize;
                if pass == 0 {
                    noise.fill(&mut buf[..n]);
                } else {
                    buf[..n].fill(0);
                }
                f.write_all(&buf[..n])?;
                left -= n as u64;
            }
            f.sync_all()?;
        }
        f.set_len(0)?;
        f.sync_all()?;
    }
    // Rename to a meaningless name so the directory entry does not reveal the original name.
    let renamed = path.with_file_name(format!(".{}", uuid::Uuid::new_v4().simple()));
    let target = if std::fs::rename(path, &renamed).is_ok() { renamed } else { path.to_path_buf() };
    std::fs::remove_file(&target)?;
    Ok(len)
}

/// Shred files and folders (recursively). Symlinks are removed, never followed.
pub fn shred(paths: &AppPaths, targets: &[PathBuf]) -> ShredResult {
    let mut res = ShredResult::default();
    let mut noise = Noise::new();
    for t in targets {
        if is_protected(t, paths) {
            res.failed.push(crate::tr!("shred.protected", path = t.display()));
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(t) else {
            res.failed.push(crate::tr!("shred.missing", path = t.display()));
            continue;
        };
        if meta.is_dir() {
            let mut dirs = Vec::new();
            for e in walkdir::WalkDir::new(t).follow_links(false).contents_first(true) {
                let Ok(e) = e else { continue };
                let p = e.path();
                if e.file_type().is_dir() {
                    dirs.push(p.to_path_buf());
                } else if e.file_type().is_symlink() {
                    let _ = std::fs::remove_file(p);
                } else {
                    match shred_file(p, &mut noise) {
                        Ok(n) => {
                            res.files += 1;
                            res.bytes += n;
                        }
                        Err(e) => res.failed.push(format!("{}: {e}", p.display())),
                    }
                }
            }
            for d in dirs {
                let _ = std::fs::remove_dir(&d);
            }
        } else if meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(t);
        } else {
            match shred_file(t, &mut noise) {
                Ok(n) => {
                    res.files += 1;
                    res.bytes += n;
                }
                Err(e) => res.failed.push(format!("{}: {e}", t.display())),
            }
        }
    }
    crate::history::record(
        paths,
        "shredded",
        &targets.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "),
        &crate::tr!("shred.done", files = res.files),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_outside_home_and_home_itself() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::at(dir.path().join("data")).unwrap();
        assert!(is_protected(Path::new("/etc/hosts"), &paths));
        assert!(is_protected(&crate::paths::home(), &paths));
        assert!(is_protected(&crate::paths::home().join("Library/Preferences/x.plist"), &paths));
    }

    #[test]
    fn shreds_files_in_home_scratch() {
        let base = crate::paths::home().join(".spinehog-shred-test");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(base.join("a.txt"), b"secret").unwrap();
        std::fs::write(base.join("sub/b.txt"), vec![7u8; 3_000_000]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::at(dir.path().join("data")).unwrap();
        let r = shred(&paths, std::slice::from_ref(&base));
        assert_eq!(r.files, 2, "{:?}", r.failed);
        assert_eq!(r.bytes, 3_000_006);
        assert!(!base.exists());
    }
}
