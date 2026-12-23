use anyhow::Result;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    // Unique per call: two threads may save the same file at once.
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp-{}-{n}", std::process::id()));
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Owner-only read/write (config holding API keys, quarantine).
pub fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if path.is_dir() { 0o700 } else { 0o600 };
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// "1.4 MB" style size for notifications and history.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn md5_bytes(data: &[u8]) -> String {
    use md5::Md5;
    hex::encode(Md5::digest(data))
}

/// Hash a file as a stream (no need to load it all into RAM).
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// SHA-256 and MD5 of `start` followed by everything left in `rest`, plus the number of bytes read from `rest`.
pub fn hash_stream(start: &[u8], mut rest: impl Read) -> std::io::Result<(String, String, u64)> {
    let mut sha = Sha256::new_with_prefix(start);
    let mut md5 = md5::Md5::new_with_prefix(start);
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let n = rest.read(&mut buf)?;
        if n == 0 {
            return Ok((hex::encode(sha.finalize()), hex::encode(md5.finalize()), total));
        }
        sha.update(&buf[..n]);
        md5.update(&buf[..n]);
        total += n as u64;
    }
}

/// Shannon entropy (0–8 bits/byte). Compressed/encrypted/packed files are usually > 7.2.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

pub fn now_rfc3339() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

/// Run a system command and return (exit code, stdout, stderr), with a timeout.
/// stdout/stderr are read on separate threads so the child does not block on a full pipe.
pub fn run_cmd(program: &str, args: &[&str], timeout: std::time::Duration) -> Option<(i32, String, String)> {
    run_cmd_env(program, args, &[], timeout)
}

/// Like `run_cmd` but with extra environment variables (used to pass paths into scripts
/// without string concatenation, which prevents command injection via file names).
pub fn run_cmd_env(
    program: &str,
    args: &[&str],
    envs: &[(&str, &std::ffi::OsStr)],
    timeout: std::time::Duration,
) -> Option<(i32, String, String)> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(program);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn().ok()?;
    let mut so = child.stdout.take()?;
    let mut se = child.stderr.take()?;
    let t_out = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = so.read_to_end(&mut v);
        v
    });
    let t_err = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = se.read_to_end(&mut v);
        v
    });
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
            Err(_) => return None,
        }
    };
    let out = t_out.join().unwrap_or_default();
    let err = t_err.join().unwrap_or_default();
    Some((
        status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    ))
}

/// Result of trying to become the only running copy.
pub enum InstanceLock {
    /// We are the only one, as long as the file stays open. `None`: locks are not supported here.
    Held(Option<std::fs::File>),
    Busy,
}

/// The system releases the lock when the process ends, even after a crash.
pub fn instance_lock(path: &std::path::Path) -> InstanceLock {
    let Ok(f) = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path) else {
        return InstanceLock::Held(None);
    };
    match f.try_lock() {
        Ok(()) => InstanceLock::Held(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => InstanceLock::Busy,
        Err(_) => InstanceLock::Held(None),
    }
}
