//! Code-signature checks.
//! - macOS: `codesign` (valid / ad-hoc / modified / signer, Team ID) + `spctl` (notarization, revoked certificates).
//! - Windows: Authenticode via PowerShell `Get-AuthenticodeSignature`.
//! - Linux: no unified signing scheme → returns None.

use crate::tr;
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", windows))]
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignStatus {
    Valid,
    Unsigned,
    AdHoc,
    Invalid,
    Revoked,
    Untrusted,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignInfo {
    pub status: SignStatus,
    pub signer: Option<String>,
    pub team_id: Option<String>,
    pub is_platform: bool,
    pub notarized: Option<bool>,
    pub detail: Option<String>,
}

impl SignInfo {
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    fn simple(status: SignStatus) -> Self {
        Self { status, signer: None, team_id: None, is_platform: false, notarized: None, detail: None }
    }

    /// Localized one-line summary of the signature state.
    pub fn summary(&self) -> String {
        let base = match self.status {
            SignStatus::Valid if self.is_platform => tr!("sign.platform"),
            SignStatus::Valid => match &self.signer {
                Some(s) => tr!("sign.valid_by", signer = s),
                None => tr!("sign.valid"),
            },
            SignStatus::Unsigned => tr!("sign.unsigned"),
            SignStatus::AdHoc => tr!("sign.adhoc"),
            SignStatus::Invalid => tr!("sign.invalid"),
            SignStatus::Revoked => tr!("sign.revoked"),
            SignStatus::Untrusted => tr!("sign.untrusted"),
            SignStatus::Unknown => tr!("sign.unknown"),
        };
        match self.notarized {
            Some(true) => format!("{base} · {}", tr!("sign.notarized")),
            Some(false) if self.status == SignStatus::Valid && !self.is_platform => {
                format!("{base} · {}", tr!("sign.not_notarized"))
            }
            _ => base,
        }
    }

    /// `detail` holds either raw codesign output or an i18n key (`sign.note.*`); this renders it.
    pub fn detail_text(&self) -> Option<String> {
        self.detail.as_deref().map(|d| if d.starts_with("sign.note.") { crate::i18n::t(d, &[]) } else { d.to_string() })
    }
}

type CacheKey = (PathBuf, u64, i64);
static CACHE: Lazy<Mutex<HashMap<CacheKey, Option<SignInfo>>>> = Lazy::new(|| Mutex::new(HashMap::new()));

pub fn check(path: &Path) -> Option<SignInfo> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let key = (path.to_path_buf(), meta.len(), mtime);
    if let Some(v) = CACHE.lock().get(&key) {
        return v.clone();
    }
    let v = check_uncached(path);
    let mut c = CACHE.lock();
    if c.len() > 20_000 {
        c.clear();
    }
    c.insert(key, v.clone());
    v
}

#[cfg(target_os = "macos")]
fn check_uncached(path: &Path) -> Option<SignInfo> {
    let p = path.to_str()?;
    let t = Duration::from_secs(20);
    // -vv makes codesign list added/modified files inside the bundle (needed to classify failures).
    // codesign prints the "file added/modified" list to stdout and the verdict line to stderr.
    let (code, vout, verr) = crate::util::run_cmd("/usr/bin/codesign", &["--verify", "--strict", "-vv", p], t)?;
    let verr = format!("{vout}\n{verr}");
    if verr.contains("not signed at all") {
        return Some(SignInfo::simple(SignStatus::Unsigned));
    }
    // File readable by root only (e.g. /Library/PrivilegedHelperTools): no conclusion possible.
    if code != 0 && (verr.contains("Permission denied") || verr.contains("Operation not permitted")) {
        let mut i = SignInfo::simple(SignStatus::Unknown);
        i.detail = Some("sign.note.root_only".into());
        return Some(i);
    }
    let (_c, _o, dv) = crate::util::run_cmd("/usr/bin/codesign", &["-dv", "--verbose=2", p], t)?;
    let mut benign = if code == 0 { None } else { benign_verify_failure(&verr) };
    // --strict also rejects harmless bundle layout quirks (symlinks, obsolete resource envelopes
    // in Apple's own graft volumes). If the non-strict check passes, the code itself is intact.
    if code != 0 && benign.is_none() && !verr.contains("revoked") {
        if let Some((0, _, _)) = crate::util::run_cmd("/usr/bin/codesign", &["--verify", "--no-strict", p], t) {
            benign = Some("sign.note.non_strict");
        }
    }
    let mut info =
        SignInfo::simple(if code == 0 || benign.is_some() { SignStatus::Valid } else { SignStatus::Invalid });
    let mut authorities = Vec::new();
    for line in dv.lines() {
        if let Some(a) = line.strip_prefix("Authority=") {
            authorities.push(a.trim().to_string());
        } else if let Some(t) = line.strip_prefix("TeamIdentifier=") {
            if t != "not set" {
                info.team_id = Some(t.trim().into());
            }
        } else if line.starts_with("Signature=adhoc") && info.status == SignStatus::Valid {
            info.status = SignStatus::AdHoc;
        }
    }
    info.signer = authorities.first().cloned();
    info.is_platform = matches!(
        info.signer.as_deref(),
        Some("Software Signing")
            | Some("macOS Software Signing")
            | Some("Apple Mac OS Application Signing")
            | Some("Apple iPhone OS Application Signing")
    );
    if let Some(b) = benign {
        info.detail = Some(b.to_string());
    } else if code != 0 {
        info.detail = verr
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("file modified") || l.starts_with("file missing"))
            .map(String::from)
            .or_else(|| verr.lines().last().map(|s| s.trim().to_string()));
    }
    // Notarization + certificate revocation only matter for Developer ID.
    if info.status == SignStatus::Valid
        && !info.is_platform
        && info.signer.as_deref().is_some_and(|s| s.starts_with("Developer ID"))
    {
        if let Some((_c, so, se)) =
            crate::util::run_cmd("/usr/sbin/spctl", &["--assess", "-vv", "--type", "execute", p], t)
        {
            let all = format!("{so}{se}");
            if all.contains("CSSMERR_TP_CERT_REVOKED") || all.contains("revoked") {
                info.status = SignStatus::Revoked;
            }
            info.notarized = Some(all.contains("Notarized Developer ID"));
        }
    }
    Some(info)
}

/// Some `codesign --verify` failures are not signs of tampering:
/// - leftover Finder xattrs ("detritus"), usually from copying/updating — the code is intact;
/// - only *added* Python cache files (`__pycache__/*.pyc`) — apps embedding Python write them at runtime.
///
/// Returns the i18n key of the explanation when the failure is benign.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn benign_verify_failure(verr: &str) -> Option<&'static str> {
    let lines: Vec<&str> = verr
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("--")
                && !l.ends_with("valid on disk")
                && !l.ends_with("satisfies its Designated Requirement")
                && !l.starts_with("In architecture")
        })
        .collect();
    let is_detritus = |l: &str| l.contains("detritus") || l.contains("Disallowed xattr") || l.ends_with(": accepted");
    if !lines.is_empty() && lines.iter().all(|l| is_detritus(l)) {
        return Some("sign.note.finder_xattr");
    }
    let changes: Vec<&&str> = lines.iter().filter(|l| l.starts_with("file ")).collect();
    let only_pyc = !changes.is_empty()
        && changes.iter().all(|l| l.starts_with("file added:") && (l.contains("/__pycache__/") || l.ends_with(".pyc")))
        && lines.iter().all(|l| {
            l.starts_with("file added:") || l.contains("sealed resource is missing or invalid") || is_detritus(l)
        });
    if only_pyc {
        return Some("sign.note.pyc_cache");
    }
    None
}

#[cfg(target_os = "windows")]
fn check_uncached(path: &Path) -> Option<SignInfo> {
    let script = "$s = Get-AuthenticodeSignature -LiteralPath $env:SPINEHOG_SIG_PATH; \
                  Write-Output ($s.Status.ToString() + '|' + $s.SignerCertificate.Subject + '|' + $s.IsOSBinary)";
    let (_c, out, _e) = crate::util::run_cmd_env(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        &[("SPINEHOG_SIG_PATH", path.as_os_str())],
        Duration::from_secs(20),
    )?;
    let line = out.lines().find(|l| l.contains('|'))?.trim().to_string();
    let mut parts = line.splitn(3, '|');
    let status = parts.next().unwrap_or("");
    let subject = parts.next().unwrap_or("").trim();
    let is_os = parts.next().unwrap_or("").eq_ignore_ascii_case("true");
    let st = match status {
        "Valid" => SignStatus::Valid,
        "NotSigned" => SignStatus::Unsigned,
        "HashMismatch" => SignStatus::Invalid,
        "NotTrusted" => SignStatus::Untrusted,
        _ => SignStatus::Unknown,
    };
    let cn = subject.split(',').find_map(|p| p.trim().strip_prefix("CN=")).map(|s| s.trim_matches('"').to_string());
    let is_platform = is_os || cn.as_deref().is_some_and(|c| c.starts_with("Microsoft Windows"));
    Some(SignInfo { status: st, signer: cn, team_id: None, is_platform, notarized: None, detail: None })
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn check_uncached(_path: &Path) -> Option<SignInfo> {
    None
}

/// Whether the file was downloaded from the Internet (macOS: com.apple.quarantine attribute).
/// Returns the name of the downloading application when known.
pub fn download_origin(path: &Path) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let v = xattr::get(path, "com.apple.quarantine").ok()??;
        let s = String::from_utf8_lossy(&v).into_owned();
        let agent = s.split(';').nth(2).unwrap_or("").to_string();
        return Some(if agent.is_empty() { "Internet".into() } else { agent });
    }
    #[cfg(target_os = "windows")]
    {
        // Mark-of-the-Web: the Zone.Identifier alternate data stream
        let mut ads = path.as_os_str().to_owned();
        ads.push(":Zone.Identifier");
        let s = std::fs::read_to_string(PathBuf::from(ads)).ok()?;
        if s.contains("ZoneId=3") || s.contains("ZoneId=4") {
            return Some("Internet".into());
        }
        return None;
    }
    #[allow(unreachable_code)]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::benign_verify_failure as b;

    #[test]
    fn classifies_codesign_failures() {
        assert!(b("/A.app: resource fork, Finder information, or similar detritus not allowed\nfile with invalid attached data: Disallowed xattr com.apple.FinderInfo found on /A.app/x").is_some());
        assert!(b("file added: /A.app/Contents/lib/python3.12/re/__pycache__/_parser.cpython-312.pyc\n/A.app: a sealed resource is missing or invalid").is_some());
        assert!(b("file modified: /A.app/Contents/MacOS/A\n/A.app: a sealed resource is missing or invalid").is_none());
        assert!(b("file added: /A.app/Contents/Resources/evil.dylib\n/A.app: a sealed resource is missing or invalid")
            .is_none());
        assert!(b("/A: invalid signature (code or signature have been modified)").is_none());
    }
}
