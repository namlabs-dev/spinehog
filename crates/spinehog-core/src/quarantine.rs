//! Quarantine: files are moved into a private folder, XOR-encoded (so they cannot run
//! and other AVs do not rescan them), with metadata kept for restoring.

use crate::paths::AppPaths;
use crate::tr;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

// Part of the file format: with another key, files that are already in quarantine could not be restored.
const XOR_KEY: &[u8] = b"SPINEHOG-QUARANTINE";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub detection: String,
    pub quarantined_at: String,
    #[serde(default)]
    pub mode: u32,
    /// macOS "downloaded from the internet" mark, put back on restore so Gatekeeper still checks the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_attr: Option<String>,
}

#[cfg(target_os = "macos")]
const XATTR: (&str, &str) = ("/usr/bin/xattr", "com.apple.quarantine");

fn read_quarantine_attr(_file: &Path) -> Option<String> {
    #[cfg(target_os = "macos")]
    if let Some((0, out, _)) =
        crate::util::run_cmd(XATTR.0, &["-p", XATTR.1, &_file.to_string_lossy()], std::time::Duration::from_secs(3))
    {
        return Some(out.trim().to_string()).filter(|s| !s.is_empty());
    }
    None
}

fn write_quarantine_attr(_file: &Path, _value: &str) {
    #[cfg(target_os = "macos")]
    let _ = crate::util::run_cmd(
        XATTR.0,
        &["-w", XATTR.1, _value, &_file.to_string_lossy()],
        std::time::Duration::from_secs(3),
    );
}

fn xor_stream(input: &mut impl Read, output: &mut impl Write) -> Result<u64> {
    let mut buf = vec![0u8; 1 << 16];
    let mut pos = 0usize;
    let mut total = 0u64;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        for b in &mut buf[..n] {
            *b ^= XOR_KEY[pos % XOR_KEY.len()];
            pos += 1;
        }
        output.write_all(&buf[..n])?;
        total += n as u64;
    }
    Ok(total)
}

pub fn quarantine(paths: &AppPaths, file: &Path, detection: &str) -> Result<QuarantineItem> {
    let file = file.canonicalize().with_context(|| tr!("err.not_found", path = file.display()))?;
    let meta = std::fs::symlink_metadata(&file)?;
    if !meta.is_file() {
        bail!(tr!("err.quarantine_regular_only"));
    }
    if file.starts_with(&paths.data) {
        bail!(tr!("err.quarantine_own_data"));
    }
    let sha256 = crate::util::sha256_file(&file).with_context(|| tr!("err.read", path = file.display()))?;
    let id = uuid::Uuid::new_v4().to_string();
    let blob = paths.quarantine.join(format!("{id}.bin"));
    {
        let mut src = std::fs::File::open(&file).with_context(|| tr!("err.open", path = file.display()))?;
        let mut dst = std::fs::File::create(&blob).with_context(|| tr!("err.create", path = blob.display()))?;
        xor_stream(&mut src, &mut dst).context(tr!("err.write_quarantine"))?;
        dst.sync_all()?;
    }
    crate::util::restrict_permissions(&blob);
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    };
    #[cfg(not(unix))]
    let mode = 0u32;
    let item = QuarantineItem {
        id: id.clone(),
        original_path: file.to_string_lossy().into_owned(),
        sha256,
        size: meta.len(),
        detection: detection.to_string(),
        quarantined_at: crate::util::now_rfc3339(),
        mode,
        quarantine_attr: read_quarantine_attr(&file),
    };
    std::fs::write(paths.quarantine.join(format!("{id}.json")), serde_json::to_vec_pretty(&item)?)
        .context(tr!("err.write_quarantine_meta"))?;
    if let Err(e) = std::fs::remove_file(&file) {
        // Could not delete the original → undo the quarantine so there are not two copies.
        let _ = std::fs::remove_file(&blob);
        let _ = std::fs::remove_file(paths.quarantine.join(format!("{id}.json")));
        bail!(tr!("err.delete_original", error = e));
    }
    crate::history::record(paths, "quarantined", &item.original_path, &item.detection);
    Ok(item)
}

pub fn list(paths: &AppPaths) -> Vec<QuarantineItem> {
    let mut v: Vec<QuarantineItem> = std::fs::read_dir(&paths.quarantine)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().map(|x| x == "json").unwrap_or(false))
        .filter_map(|e| std::fs::read(e.path()).ok())
        .filter_map(|b| serde_json::from_slice(&b).ok())
        .collect();
    v.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at));
    v
}

fn get(paths: &AppPaths, id: &str) -> Result<QuarantineItem> {
    if !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        bail!(tr!("err.invalid_id"));
    }
    let b = std::fs::read(paths.quarantine.join(format!("{id}.json"))).context(tr!("err.quarantine_item_missing"))?;
    Ok(serde_json::from_slice(&b)?)
}

/// Restore to the original location. An existing file is never overwritten: a free name is used instead.
pub fn restore(paths: &AppPaths, id: &str) -> Result<PathBuf> {
    restore_with(paths, id, false)
}

/// Restore; with `trust` the file also joins the allowlist, so real-time protection does not
/// quarantine it again a moment later.
pub fn restore_with(paths: &AppPaths, id: &str, trust: bool) -> Result<PathBuf> {
    let item = get(paths, id)?;
    let original = PathBuf::from(&item.original_path);
    if let Some(parent) = original.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let blob = paths.quarantine.join(format!("{id}.bin"));
    let mut src = std::fs::File::open(&blob).context(tr!("err.open_quarantine"))?;
    if trust {
        // Before the file reappears: the agent must already know about it.
        let mut cfg = crate::config::Config::load(paths);
        if !cfg.allowlist.iter().any(|h| h.eq_ignore_ascii_case(&item.sha256)) {
            cfg.allowlist.push(item.sha256.clone());
            cfg.save(paths)?;
        }
    }
    let (target, mut dst) = create_free(&original)?;
    let written = xor_stream(&mut src, &mut dst).and_then(|_| Ok(dst.sync_all()?));
    drop(dst);
    let intact = written.is_ok() && crate::util::sha256_file(&target).map(|h| h == item.sha256).unwrap_or(false);
    if !intact {
        // Keep the quarantined copy: it is the only complete one.
        let _ = std::fs::remove_file(&target);
        written?;
        bail!(tr!("err.restore_damaged"));
    }
    if let Some(v) = &item.quarantine_attr {
        write_quarantine_attr(&target, v);
    }
    #[cfg(unix)]
    if item.mode != 0 {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(item.mode & 0o7777));
    }
    std::fs::remove_file(&blob)?;
    std::fs::remove_file(paths.quarantine.join(format!("{id}.json")))?;
    crate::history::record(paths, "restored", &target.to_string_lossy(), &item.detection);
    if trust {
        crate::history::record(paths, "allowlisted", &target.to_string_lossy(), &item.sha256);
    }
    Ok(target)
}

/// Create a new file at `wanted`, or next to it as "name (restored).ext", "name (restored 2).ext"…
fn create_free(wanted: &Path) -> Result<(PathBuf, std::fs::File)> {
    let stem = wanted.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let ext = wanted.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    let suffix = tr!("quarantine.restored_suffix");
    for n in 0..10_000 {
        let target = match n {
            0 => wanted.to_path_buf(),
            1 => wanted.with_file_name(format!("{stem} ({suffix}){ext}")),
            n => wanted.with_file_name(format!("{stem} ({suffix} {n}){ext}")),
        };
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&target) {
            Ok(f) => return Ok((target, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| tr!("err.create", path = target.display())),
        }
    }
    bail!(tr!("err.create", path = wanted.display()))
}

pub fn delete(paths: &AppPaths, id: &str) -> Result<()> {
    let item = get(paths, id)?;
    std::fs::remove_file(paths.quarantine.join(format!("{id}.bin"))).ok();
    std::fs::remove_file(paths.quarantine.join(format!("{id}.json")))?;
    crate::history::record(paths, "deleted", &item.original_path, &item.detection);
    Ok(())
}
