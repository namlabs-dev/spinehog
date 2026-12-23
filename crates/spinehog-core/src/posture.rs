//! Security Health Check: audits the OS security configuration (firewall, disk encryption,
//! Gatekeeper, SIP, updates, sharing services…) and gives a 0–100 health score.
//! Avast only checks for malware; misconfiguration is how many machines actually get owned.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    /// Could not be determined (missing permission, unsupported OS…).
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureCheck {
    /// Stable id, e.g. "firewall", "filevault", "sip", "gatekeeper".
    pub id: String,
    /// Category id: "system", "network", "updates", "access".
    pub category: String,
    pub status: CheckStatus,
    pub severity: Severity,
    /// Localized title (catalog key `posture.<id>.title`).
    pub title: String,
    /// Localized explanation of the current state (why it matters / what was found).
    pub detail: String,
    /// Localized step-by-step fix, empty when status is Pass.
    pub fix: String,
    /// `x-apple.systempreferences:` (macOS) / `ms-settings:` (Windows) deep link to the relevant settings pane.
    pub settings_url: Option<String>,
    /// Raw evidence (command output excerpt) for experts.
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PostureReport {
    /// 0–100, weighted by severity; Unknown checks are excluded.
    pub score: u32,
    pub checks: Vec<PostureCheck>,
    pub os_name: String,
    pub os_version: String,
    pub checked_at: String,
}

/// Run all checks for the current OS. Must finish in a few seconds and never require root.
pub fn check_all() -> PostureReport {
    let (os_name, os_version) = os_info();
    let checks = run_parallel(platform::probes());
    PostureReport { score: score(&checks), checks, os_name, os_version, checked_at: crate::util::now_rfc3339() }
}

/// Severity weight used by the score.
fn weight(s: Severity) -> u32 {
    match s {
        Severity::Critical => 30,
        Severity::High => 20,
        Severity::Medium => 10,
        Severity::Low => 5,
    }
}

/// 100 × passed weight / total weight over determinable checks; a warning earns half its weight.
pub fn score(checks: &[PostureCheck]) -> u32 {
    let (mut earned, mut total) = (0u32, 0u32);
    for c in checks {
        let w = weight(c.severity) * 2;
        match c.status {
            CheckStatus::Pass => earned += w,
            CheckStatus::Warn => earned += w / 2,
            CheckStatus::Fail => {}
            CheckStatus::Unknown => continue,
        }
        total += w;
    }
    (earned * 100 + total / 2).checked_div(total).unwrap_or(0)
}

/// A group of checks sharing one probe; each runs on its own thread.
type Probe = fn() -> Vec<PostureCheck>;

/// Runs every probe in parallel and keeps the declaration order of the results.
fn run_parallel(probes: Vec<Probe>) -> Vec<PostureCheck> {
    std::thread::scope(|s| {
        let handles: Vec<_> = probes.into_iter().map(|p| s.spawn(p)).collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    })
}

/// Static description of one check.
#[derive(Clone, Copy)]
struct Spec {
    id: &'static str,
    category: &'static str,
    severity: Severity,
    url: Option<&'static str>,
}

impl Spec {
    const fn new(id: &'static str, category: &'static str, severity: Severity, url: Option<&'static str>) -> Self {
        Self { id, category, severity, url }
    }

    /// Builds the result with an explicit detail text.
    fn with(&self, status: CheckStatus, detail: String, evidence: Option<String>) -> PostureCheck {
        let fix = match status {
            CheckStatus::Warn | CheckStatus::Fail => {
                crate::i18n::t(&format!("posture.{}.{}", self.id, FIX_SUFFIX), &[])
            }
            CheckStatus::Pass | CheckStatus::Unknown => String::new(),
        };
        PostureCheck {
            id: self.id.into(),
            category: self.category.into(),
            status,
            severity: self.severity,
            title: crate::i18n::t(&format!("posture.{}.title", self.id), &[]),
            detail,
            fix,
            settings_url: self.url.map(String::from),
            evidence: evidence.map(|e| excerpt(&e)),
        }
    }

    /// Builds the result with the detail key `posture.<id>.<variant>` (no placeholders).
    fn state(&self, status: CheckStatus, variant: &str, evidence: Option<String>) -> PostureCheck {
        self.with(status, crate::i18n::t(&format!("posture.{}.{variant}", self.id), &[]), evidence)
    }

    /// Pass/Fail from a boolean, using the `pass` / `fail` detail keys.
    fn pass_if(&self, ok: bool, evidence: Option<String>) -> PostureCheck {
        if ok {
            self.state(CheckStatus::Pass, "pass", evidence)
        } else {
            self.state(CheckStatus::Fail, "fail", evidence)
        }
    }

    fn unknown(&self, evidence: Option<String>) -> PostureCheck {
        self.with(CheckStatus::Unknown, crate::tr!("posture.unknown"), evidence)
    }
}

/// Fix instructions are OS-specific: `posture.<id>.fix` (macOS, Android), `fix_windows`, `fix_linux`.
#[cfg(target_os = "windows")]
const FIX_SUFFIX: &str = "fix_windows";
#[cfg(all(unix, not(any(target_os = "macos", target_os = "android"))))]
const FIX_SUFFIX: &str = "fix_linux";
#[cfg(any(target_os = "macos", target_os = "android", not(any(unix, windows))))]
const FIX_SUFFIX: &str = "fix";

/// Keeps evidence short: trimmed, blank lines dropped, at most ~240 characters.
fn excerpt(s: &str) -> String {
    let joined = s.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" | ");
    if joined.chars().count() > 240 {
        format!("{}…", joined.chars().take(240).collect::<String>())
    } else {
        joined
    }
}

const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

/// stdout + stderr of a command (several macOS tools print their answer to stderr).
fn cmd_output(program: &str, args: &[&str]) -> Option<(i32, String)> {
    crate::util::run_cmd(program, args, TIMEOUT).map(|(code, out, err)| (code, format!("{out}{err}")))
}

// ---------------------------------------------------------------------------------------------
// Output parsers (pure functions, unit-tested with captured outputs).
// ---------------------------------------------------------------------------------------------

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod parse {
    /// `csrutil status` → Some(enabled). "enabled (Custom Configuration)" counts as disabled-ish → None.
    pub fn sip(out: &str) -> Option<bool> {
        let line = out.lines().find(|l| l.contains("System Integrity Protection status"))?;
        let state = line.split(':').nth(1)?.trim().trim_end_matches('.');
        if state.starts_with("enabled") && !out.contains("Custom Configuration") {
            Some(true)
        } else if state.starts_with("disabled") || out.contains("Custom Configuration") {
            Some(false)
        } else {
            None
        }
    }

    /// `spctl --status` → "assessments enabled" / "assessments disabled".
    pub fn gatekeeper(out: &str) -> Option<bool> {
        if out.contains("assessments enabled") {
            Some(true)
        } else if out.contains("assessments disabled") {
            Some(false)
        } else {
            None
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum FileVault {
        On,
        Off,
        Encrypting,
        Decrypting,
    }

    /// `fdesetup status`.
    pub fn filevault(out: &str) -> Option<FileVault> {
        if out.contains("Encryption in progress") {
            Some(FileVault::Encrypting)
        } else if out.contains("Decryption in progress") {
            Some(FileVault::Decrypting)
        } else if out.contains("FileVault is On") {
            Some(FileVault::On)
        } else if out.contains("FileVault is Off") {
            Some(FileVault::Off)
        } else {
            None
        }
    }

    /// `socketfilterfw --getglobalstate` → "Firewall is enabled. (State = 1)"; 2 = block all.
    pub fn firewall(out: &str) -> Option<bool> {
        if let Some(rest) = out.split("State = ").nth(1) {
            let n: u32 = rest.chars().take_while(char::is_ascii_digit).collect::<String>().parse().ok()?;
            return Some(n >= 1);
        }
        if out.contains("Firewall is enabled") {
            Some(true)
        } else if out.contains("Firewall is disabled") {
            Some(false)
        } else {
            None
        }
    }

    /// `socketfilterfw --getstealthmode` → "Firewall stealth mode is on" / "… is off" (older: "Stealth mode enabled").
    pub fn stealth(out: &str) -> Option<bool> {
        let l = out.to_ascii_lowercase();
        if l.contains("stealth mode is on") || l.contains("stealth mode enabled") {
            Some(true)
        } else if l.contains("stealth mode is off") || l.contains("stealth mode disabled") {
            Some(false)
        } else {
            None
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum ScreenLock {
        Off,
        /// Delay in seconds before a password is required (0 = immediately).
        Delay(u64),
    }

    /// `sysadminctl -screenLock status` (stderr, prefixed by a timestamp):
    /// "screenLock is off", "screenLock delay is immediate", "screenLock delay is 300 seconds".
    pub fn screen_lock(out: &str) -> Option<ScreenLock> {
        let line = out.lines().find(|l| l.contains("screenLock"))?;
        let tail = &line[line.find("screenLock")?..];
        if tail.contains("is off") {
            return Some(ScreenLock::Off);
        }
        if tail.contains("immediate") {
            return Some(ScreenLock::Delay(0));
        }
        let after = tail.split("delay is").nth(1)?;
        let n = after.split_whitespace().next()?.parse().ok()?;
        Some(ScreenLock::Delay(n))
    }

    /// Ports with a TCP listener, from `netstat -anv -p tcp` (local address like `*.22`, `127.0.0.1.22`, `::1.22`).
    pub fn listening_ports(out: &str) -> Vec<u16> {
        let mut ports: Vec<u16> = out
            .lines()
            .filter(|l| l.contains("LISTEN"))
            .filter_map(|l| l.split_whitespace().nth(3))
            .filter_map(|addr| addr.rsplit(['.', ':']).next()?.parse().ok())
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    /// `xprotect version` (macOS 15+): "Version: 5347 Installed: 2026-06-03 13:51:56 +0000".
    pub fn xprotect_version(out: &str) -> Option<(String, chrono::DateTime<chrono::FixedOffset>)> {
        let version = out.split("Version:").nth(1)?.split_whitespace().next()?.to_string();
        let installed = out.split("Installed:").nth(1)?.trim();
        let date = chrono::DateTime::parse_from_str(installed, "%Y-%m-%d %H:%M:%S %z").ok()?;
        Some((version, date))
    }

    /// `dscl . -read /Groups/admin GroupMembership` → member names.
    pub fn group_members(out: &str) -> Vec<String> {
        out.split("GroupMembership:")
            .nth(1)
            .map(|s| s.split_whitespace().map(String::from).collect())
            .unwrap_or_default()
    }

    /// Display version of a pending macOS update in the Software Update cache, if any.
    pub fn pending_os_update(prefs: &plist::Dictionary) -> Option<String> {
        prefs.get("RecommendedUpdates")?.as_array()?.iter().filter_map(|u| u.as_dictionary()).find_map(|u| {
            let name = u.get("Display Name").and_then(|v| v.as_string()).unwrap_or("");
            let is_os = u.get("MobileSoftwareUpdate").and_then(|v| v.as_boolean()).unwrap_or(false)
                || name.starts_with("macOS");
            is_os.then(|| u.get("Display Version").and_then(|v| v.as_string()).unwrap_or(name).to_string())
        })
    }

    /// Boolean preference; plists store them as bool or integer. Missing → None.
    pub fn pref_bool(prefs: &plist::Dictionary, key: &str) -> Option<bool> {
        match prefs.get(key)? {
            plist::Value::Boolean(b) => Some(*b),
            plist::Value::Integer(i) => Some(i.as_signed().unwrap_or(1) != 0),
            plist::Value::String(s) => Some(!matches!(s.as_str(), "0" | "false" | "NO" | "no")),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// macOS
// ---------------------------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod platform {
    use super::parse::{self, FileVault, ScreenLock};
    use super::{cmd_output, CheckStatus, PostureCheck, Probe, Severity, Spec};
    use crate::tr;

    const PRIVACY: &str = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension";
    const FILEVAULT: &str = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?FileVault";
    const FIREWALL: &str = "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall";
    const UPDATES: &str = "x-apple.systempreferences:com.apple.Software-Update-Settings.extension";
    const SHARING: &str = "x-apple.systempreferences:com.apple.Sharing-Settings.extension";
    const USERS: &str = "x-apple.systempreferences:com.apple.Users-Groups-Settings.extension";
    const LOCK: &str = "x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension";
    const TIME_MACHINE: &str = "x-apple.systempreferences:com.apple.Time-Machine-Settings.extension";
    const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    const XPROTECT_BUNDLES: [&str; 2] = [
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle",
        "/private/var/protected/xprotect/XProtect.bundle",
    ];
    /// XProtect definitions older than this are considered stale.
    const XPROTECT_MAX_AGE_DAYS: i64 = 60;

    pub(super) fn probes() -> Vec<Probe> {
        vec![
            sip,
            gatekeeper,
            filevault,
            xprotect,
            backup,
            firewall,
            sharing,
            updates,
            os_version,
            login_window,
            screen_lock,
            admin_user,
        ]
    }

    fn sip() -> Vec<PostureCheck> {
        let spec = Spec::new("sip", "system", Severity::Critical, None);
        let out = cmd_output("/usr/bin/csrutil", &["status"]);
        vec![match out.as_ref().and_then(|(_, o)| parse::sip(o)) {
            Some(ok) => spec.pass_if(ok, out.map(|o| o.1)),
            None => spec.unknown(out.map(|o| o.1)),
        }]
    }

    fn gatekeeper() -> Vec<PostureCheck> {
        let spec = Spec::new("gatekeeper", "system", Severity::High, Some(PRIVACY));
        let out = cmd_output("/usr/sbin/spctl", &["--status"]);
        vec![match out.as_ref().and_then(|(_, o)| parse::gatekeeper(o)) {
            Some(ok) => spec.pass_if(ok, out.map(|o| o.1)),
            None => spec.unknown(out.map(|o| o.1)),
        }]
    }

    fn filevault() -> Vec<PostureCheck> {
        let spec = Spec::new("filevault", "system", Severity::High, Some(FILEVAULT));
        let out = cmd_output("/usr/bin/fdesetup", &["status"]);
        let ev = out.as_ref().map(|o| o.1.clone());
        vec![match out.as_ref().and_then(|(_, o)| parse::filevault(o)) {
            Some(FileVault::On) => spec.state(CheckStatus::Pass, "pass", ev),
            Some(FileVault::Encrypting) => spec.state(CheckStatus::Warn, "encrypting", ev),
            Some(FileVault::Decrypting) => spec.state(CheckStatus::Fail, "decrypting", ev),
            Some(FileVault::Off) => spec.state(CheckStatus::Fail, "fail", ev),
            None => spec.unknown(ev),
        }]
    }

    fn firewall() -> Vec<PostureCheck> {
        let fw = Spec::new("firewall", "network", Severity::High, Some(FIREWALL));
        let stealth = Spec::new("firewall_stealth", "network", Severity::Low, Some(FIREWALL));
        let state = cmd_output(SOCKETFILTERFW, &["--getglobalstate"]);
        let st = cmd_output(SOCKETFILTERFW, &["--getstealthmode"]);
        let a = match state.as_ref().and_then(|(_, o)| parse::firewall(o)) {
            Some(ok) => fw.pass_if(ok, state.map(|o| o.1)),
            None => fw.unknown(state.map(|o| o.1)),
        };
        let b = match st.as_ref().and_then(|(_, o)| parse::stealth(o)) {
            Some(true) => stealth.state(CheckStatus::Pass, "pass", st.map(|o| o.1)),
            Some(false) => stealth.state(CheckStatus::Warn, "warn", st.map(|o| o.1)),
            None => stealth.unknown(st.map(|o| o.1)),
        };
        vec![a, b]
    }

    /// Sharing services: a listening port is authoritative (netstat shows root listeners too,
    /// including launchd sockets of on-demand services); a loaded launchd job is a second signal.
    fn sharing() -> Vec<PostureCheck> {
        let netstat = cmd_output("/usr/sbin/netstat", &["-anv", "-p", "tcp"]);
        let ports = netstat.as_ref().map(|(_, o)| parse::listening_ports(o));
        let job_loaded = |label: &str| {
            cmd_output("/bin/launchctl", &["print", &format!("system/{label}")]).map(|(code, _)| code == 0)
        };
        let ard_running = || cmd_output("/usr/bin/pgrep", &["-x", "ARDAgent"]).map(|(code, _)| code == 0);
        let services: [(Spec, &[u16], Option<&str>); 5] = [
            (Spec::new("remote_login", "network", Severity::High, Some(SHARING)), &[22], Some("com.openssh.sshd")),
            (
                Spec::new("screen_sharing", "network", Severity::High, Some(SHARING)),
                &[5900],
                Some("com.apple.screensharing"),
            ),
            (Spec::new("remote_management", "network", Severity::High, Some(SHARING)), &[3283], None),
            (
                Spec::new("file_sharing", "network", Severity::Medium, Some(SHARING)),
                &[445, 548],
                Some("com.apple.smbd"),
            ),
            (
                Spec::new("remote_apple_events", "network", Severity::Medium, Some(SHARING)),
                &[3031],
                Some("com.apple.AEServer"),
            ),
        ];
        services
            .iter()
            .map(|(spec, svc_ports, label)| {
                let open: Vec<u16> =
                    ports.as_deref().unwrap_or(&[]).iter().copied().filter(|p| svc_ports.contains(p)).collect();
                let loaded = match (spec.id, label) {
                    ("remote_management", _) => ard_running(),
                    (_, Some(l)) => job_loaded(l),
                    _ => None,
                };
                let on = !open.is_empty() || loaded == Some(true);
                let ev = if !open.is_empty() {
                    format!("listening on TCP {}", open.iter().map(u16::to_string).collect::<Vec<_>>().join(", "))
                } else {
                    match (loaded, label) {
                        (Some(true), Some(l)) => format!("launchd job {l} loaded"),
                        (Some(true), None) => "ARDAgent running".to_string(),
                        _ => format!(
                            "no listener on TCP {}",
                            svc_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
                        ),
                    }
                };
                if ports.is_none() && loaded.is_none() {
                    spec.unknown(None)
                } else {
                    spec.pass_if(!on, Some(ev))
                }
            })
            .collect()
    }

    /// Preferences of a domain as seen through cfprefsd (`defaults export` avoids stale plist files),
    /// with configuration-profile values (Managed Preferences) layered on top.
    fn prefs(domain: &str) -> Option<plist::Dictionary> {
        let (code, out, _) = crate::util::run_cmd("/usr/bin/defaults", &["export", domain, "-"], super::TIMEOUT)?;
        let mut dict = if code == 0 {
            plist::Value::from_reader_xml(out.as_bytes()).ok()?.into_dictionary()?
        } else {
            plist::Dictionary::new()
        };
        let name = domain.rsplit('/').next().unwrap_or(domain);
        let managed = format!("/Library/Managed Preferences/{name}.plist");
        if let Some(m) = plist::Value::from_file(managed).ok().and_then(plist::Value::into_dictionary) {
            for (k, v) in m {
                dict.insert(k, v);
            }
        }
        (code == 0 || !dict.is_empty()).then_some(dict)
    }

    fn updates() -> Vec<PostureCheck> {
        let auto = Spec::new("auto_updates", "updates", Severity::Medium, Some(UPDATES));
        let security = Spec::new("security_updates", "updates", Severity::High, Some(UPDATES));
        let apps = Spec::new("app_updates", "updates", Severity::Low, Some(UPDATES));
        let mut out = Vec::new();
        match prefs("/Library/Preferences/com.apple.SoftwareUpdate") {
            Some(p) => {
                // Missing keys mean the macOS default, which is "on" for all of these.
                let flag = |k: &str| parse::pref_bool(&p, k).unwrap_or(true);
                let (check, download) = (flag("AutomaticCheckEnabled"), flag("AutomaticDownload"));
                let ev = format!("AutomaticCheckEnabled={} AutomaticDownload={}", check as u8, download as u8);
                out.push(match (check, download) {
                    (true, true) => auto.state(CheckStatus::Pass, "pass", Some(ev)),
                    (true, false) => auto.state(CheckStatus::Warn, "warn", Some(ev)),
                    (false, _) => auto.state(CheckStatus::Fail, "fail", Some(ev)),
                });
                let (critical, config) = (flag("CriticalUpdateInstall"), flag("ConfigDataInstall"));
                let ev = format!("CriticalUpdateInstall={} ConfigDataInstall={}", critical as u8, config as u8);
                out.push(security.pass_if(critical && config, Some(ev)));
            }
            None => {
                out.push(auto.unknown(None));
                out.push(security.unknown(None));
            }
        }
        out.push(match prefs("/Library/Preferences/com.apple.commerce") {
            Some(p) => {
                let on = parse::pref_bool(&p, "AutoUpdate").unwrap_or(true);
                let ev = format!("AutoUpdate={}", on as u8);
                if on {
                    apps.state(CheckStatus::Pass, "pass", Some(ev))
                } else {
                    apps.state(CheckStatus::Warn, "warn", Some(ev))
                }
            }
            None => apps.unknown(None),
        });
        out
    }

    pub(super) fn sw_vers() -> Option<(String, String, String)> {
        let (_, out) = cmd_output("/usr/bin/sw_vers", &[])?;
        let field = |k: &str| {
            out.lines()
                .find_map(|l| l.strip_prefix(k))
                .map(|v| v.trim_start_matches(':').trim().to_string())
                .unwrap_or_default()
        };
        let name = field("ProductName");
        (!name.is_empty()).then(|| (name, field("ProductVersion"), field("BuildVersion")))
    }

    /// Informational unless the Software Update cache (filled by the OS's own background checks,
    /// so no network call here) lists a pending macOS update.
    fn os_version() -> Vec<PostureCheck> {
        let spec = Spec::new("os_version", "updates", Severity::High, Some(UPDATES));
        let Some((_, version, build)) = sw_vers() else { return vec![spec.unknown(None)] };
        let pending = prefs("/Library/Preferences/com.apple.SoftwareUpdate").and_then(|p| parse::pending_os_update(&p));
        let ev = format!("macOS {version} ({build})");
        vec![match pending {
            Some(available) => spec.with(
                CheckStatus::Warn,
                tr!("posture.os_version.warn", version = version, available = available),
                Some(format!("{ev}; available: {available}")),
            ),
            None => {
                spec.with(CheckStatus::Pass, tr!("posture.os_version.pass", version = version, build = build), Some(ev))
            }
        }]
    }

    fn xprotect() -> Vec<PostureCheck> {
        let spec = Spec::new("xprotect", "updates", Severity::Medium, Some(UPDATES));
        let mut candidates: Vec<(String, chrono::DateTime<chrono::Utc>)> = Vec::new();
        if let Some((v, d)) =
            cmd_output("/usr/bin/xprotect", &["version"]).and_then(|(_, o)| parse::xprotect_version(&o))
        {
            candidates.push((v, d.with_timezone(&chrono::Utc)));
        }
        for bundle in XPROTECT_BUNDLES {
            let info = std::path::Path::new(bundle).join("Contents/Info.plist");
            let version = plist::Value::from_file(&info)
                .ok()
                .and_then(|v| v.into_dictionary())
                .and_then(|d| d.get("CFBundleShortVersionString").and_then(|v| v.as_string()).map(String::from));
            let mtime = std::fs::metadata(&info).and_then(|m| m.modified()).ok();
            if let (Some(v), Some(t)) = (version, mtime) {
                candidates.push((v, t.into()));
            }
        }
        // The newest definitions win; their install date tells how fresh protection is.
        let best = candidates.into_iter().max_by_key(|(v, d)| (v.parse::<u64>().unwrap_or(0), *d));
        let Some((version, installed)) = best else { return vec![spec.unknown(None)] };
        let days = (chrono::Utc::now() - installed).num_days().max(0);
        let ev = format!("XProtect {version}, installed {}", installed.format("%Y-%m-%d"));
        let status = if days > XPROTECT_MAX_AGE_DAYS { CheckStatus::Warn } else { CheckStatus::Pass };
        let key = if status == CheckStatus::Pass { "posture.xprotect.pass" } else { "posture.xprotect.warn" };
        vec![spec.with(status, crate::i18n::t(key, &[("version", &version), ("days", &days)]), Some(ev))]
    }

    fn backup() -> Vec<PostureCheck> {
        let spec = Spec::new("backup", "system", Severity::Medium, Some(TIME_MACHINE));
        let out = cmd_output("/usr/bin/tmutil", &["destinationinfo"]);
        vec![match out {
            Some((_, o)) if o.contains("No destinations configured") => spec.state(CheckStatus::Warn, "warn", Some(o)),
            Some((0, o)) if o.contains("Name") || o.contains("ID") => spec.state(
                CheckStatus::Pass,
                "pass",
                Some(o.lines().filter(|l| l.trim_start().starts_with("Name")).collect::<Vec<_>>().join("\n")),
            ),
            other => spec.unknown(other.map(|o| o.1)),
        }]
    }

    fn login_window() -> Vec<PostureCheck> {
        let guest = Spec::new("guest_account", "access", Severity::Medium, Some(USERS));
        let auto_login = Spec::new("auto_login", "access", Severity::High, Some(USERS));
        let Some(p) = prefs("/Library/Preferences/com.apple.loginwindow") else {
            return vec![guest.unknown(None), auto_login.unknown(None)];
        };
        let guest_on = parse::pref_bool(&p, "GuestEnabled").unwrap_or(false);
        let user = p.get("autoLoginUser").and_then(|v| v.as_string()).map(String::from);
        let kcpassword = std::path::Path::new("/etc/kcpassword").exists();
        let ev = match &user {
            Some(u) => format!("autoLoginUser={u}"),
            None if kcpassword => "/etc/kcpassword present".to_string(),
            None => "autoLoginUser not set".to_string(),
        };
        let al = match &user {
            Some(u) => auto_login.with(CheckStatus::Fail, tr!("posture.auto_login.fail", user = u), Some(ev)),
            None if kcpassword => {
                auto_login.with(CheckStatus::Fail, tr!("posture.auto_login.fail", user = "?"), Some(ev))
            }
            None => auto_login.state(CheckStatus::Pass, "pass", Some(ev)),
        };
        vec![guest.pass_if(!guest_on, Some(format!("GuestEnabled={}", guest_on as u8))), al]
    }

    fn screen_lock() -> Vec<PostureCheck> {
        let spec = Spec::new("screen_lock", "access", Severity::High, Some(LOCK));
        let out = cmd_output("/usr/sbin/sysadminctl", &["-screenLock", "status"]);
        let ev = out
            .as_ref()
            .and_then(|(_, o)| o.lines().find(|l| l.contains("screenLock")))
            .map(|l| l.find("screenLock").map(|i| l[i..].to_string()).unwrap_or_default());
        vec![match out.as_ref().and_then(|(_, o)| parse::screen_lock(o)) {
            Some(ScreenLock::Off) => spec.state(CheckStatus::Fail, "fail", ev),
            Some(ScreenLock::Delay(s)) if s <= 300 => spec.state(CheckStatus::Pass, "pass", ev),
            Some(ScreenLock::Delay(s)) => {
                spec.with(CheckStatus::Warn, tr!("posture.screen_lock.warn", minutes = s / 60), ev)
            }
            None => spec.unknown(ev),
        }]
    }

    fn admin_user() -> Vec<PostureCheck> {
        let spec = Spec::new("admin_user", "access", Severity::Low, Some(USERS));
        let user = std::env::var("USER")
            .ok()
            .filter(|u| !u.is_empty())
            .or_else(|| cmd_output("/usr/bin/id", &["-un"]).map(|(_, o)| o.trim().to_string()));
        let out = cmd_output("/usr/bin/dscl", &[".", "-read", "/Groups/admin", "GroupMembership"]);
        let (Some(user), Some((0, out))) = (user, out) else { return vec![spec.unknown(None)] };
        let admins: Vec<String> = parse::group_members(&out).into_iter().filter(|u| u != "root").collect();
        let ev = format!("admin: {}", admins.join(", "));
        vec![if admins.contains(&user) {
            spec.with(CheckStatus::Warn, tr!("posture.admin_user.warn", user = user, count = admins.len()), Some(ev))
        } else {
            spec.state(CheckStatus::Pass, "pass", Some(ev))
        }]
    }
}

// ---------------------------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod platform {
    use super::{cmd_output, CheckStatus, PostureCheck, Probe, Severity, Spec};

    pub(super) fn probes() -> Vec<Probe> {
        vec![antivirus, firewall, disk_encryption, uac, remote_desktop, os_version]
    }

    fn powershell(script: &str) -> Option<(i32, String)> {
        cmd_output(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        )
    }

    /// `reg query <key> /v <value>` → the REG_DWORD value.
    fn reg_dword(key: &str, value: &str) -> Option<u32> {
        let (code, out) = cmd_output("reg.exe", &["query", key, "/v", value])?;
        if code != 0 {
            return None;
        }
        let line = out.lines().find(|l| l.contains("REG_DWORD"))?;
        let hex = line.split_whitespace().last()?.trim_start_matches("0x");
        u32::from_str_radix(hex, 16).ok()
    }

    fn antivirus() -> Vec<PostureCheck> {
        let spec = Spec::new("antivirus", "system", Severity::Critical, Some("windowsdefender:"));
        let out = powershell(
            "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusEnabled,AntivirusSignatureAge | ConvertTo-Json -Compress",
        );
        let parsed = out.as_ref().and_then(|(_, o)| serde_json::from_str::<serde_json::Value>(o.trim()).ok());
        let ev = out.map(|o| o.1);
        vec![match parsed {
            Some(v) => {
                let rt = v["RealTimeProtectionEnabled"].as_bool().unwrap_or(false)
                    && v["AntivirusEnabled"].as_bool().unwrap_or(false);
                let age = v["AntivirusSignatureAge"].as_u64().unwrap_or(0);
                if !rt {
                    spec.state(CheckStatus::Fail, "fail", ev)
                } else if age > 7 {
                    spec.with(CheckStatus::Warn, crate::tr!("posture.antivirus.warn", days = age), ev)
                } else {
                    spec.state(CheckStatus::Pass, "pass", ev)
                }
            }
            None => spec.unknown(ev),
        }]
    }

    fn firewall() -> Vec<PostureCheck> {
        let spec = Spec::new("firewall", "network", Severity::High, Some("windowsdefender://network"));
        let out = cmd_output("netsh.exe", &["advfirewall", "show", "allprofiles", "state"]);
        let states: Vec<bool> = out
            .as_ref()
            .map(|(_, o)| {
                o.lines()
                    .filter(|l| l.trim_start().starts_with("State"))
                    .filter_map(|l| l.split_whitespace().last())
                    .map(|s| s.eq_ignore_ascii_case("ON"))
                    .collect()
            })
            .unwrap_or_default();
        let ev = out.map(|o| o.1);
        vec![if states.is_empty() { spec.unknown(ev) } else { spec.pass_if(states.iter().all(|&s| s), ev) }]
    }

    fn disk_encryption() -> Vec<PostureCheck> {
        let spec = Spec::new("disk_encryption", "system", Severity::High, Some("ms-settings:deviceencryption"));
        // Usually needs elevation; without it the result is Unknown rather than a false alarm.
        let out = cmd_output("manage-bde.exe", &["-status", "C:"]);
        let line =
            out.as_ref().and_then(|(_, o)| o.lines().find(|l| l.contains("Protection Status")).map(str::to_string));
        let ev = out.map(|o| o.1);
        vec![match line {
            Some(l) if l.contains("Protection On") => spec.state(CheckStatus::Pass, "pass", ev),
            Some(_) => spec.state(CheckStatus::Fail, "fail", ev),
            None => spec.unknown(ev),
        }]
    }

    fn uac() -> Vec<PostureCheck> {
        let spec = Spec::new("uac", "access", Severity::High, None);
        let v = reg_dword(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
        vec![match v {
            Some(v) => spec.pass_if(v != 0, Some(format!("EnableLUA={v}"))),
            None => spec.unknown(None),
        }]
    }

    fn remote_desktop() -> Vec<PostureCheck> {
        let spec = Spec::new("remote_desktop", "network", Severity::High, Some("ms-settings:remotedesktop"));
        let v = reg_dword(r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
        vec![match v {
            Some(v) => spec.pass_if(v != 0, Some(format!("fDenyTSConnections={v}"))),
            None => spec.unknown(None),
        }]
    }

    fn os_version() -> Vec<PostureCheck> {
        let spec = Spec::new("os_version", "updates", Severity::High, Some("ms-settings:windowsupdate"));
        let version = sysinfo::System::long_os_version().unwrap_or_default();
        let build = sysinfo::System::kernel_version().unwrap_or_default();
        vec![spec.with(
            CheckStatus::Pass,
            crate::tr!("posture.os_version.pass", version = version, build = build),
            None,
        )]
    }
}

// ---------------------------------------------------------------------------------------------
// Linux and other Unix
// ---------------------------------------------------------------------------------------------

#[cfg(all(unix, not(any(target_os = "macos", target_os = "android"))))]
mod platform {
    use super::{cmd_output, CheckStatus, PostureCheck, Probe, Severity, Spec};

    pub(super) fn probes() -> Vec<Probe> {
        vec![firewall, auto_updates, remote_login, disk_encryption, os_version]
    }

    fn unit_active(unit: &str) -> Option<bool> {
        cmd_output("systemctl", &["is-active", "--quiet", unit]).map(|(code, _)| code == 0)
    }

    fn unit_enabled(unit: &str) -> Option<bool> {
        cmd_output("systemctl", &["is-enabled", "--quiet", unit]).map(|(code, _)| code == 0)
    }

    fn firewall() -> Vec<PostureCheck> {
        let spec = Spec::new("firewall", "network", Severity::High, None);
        let units = ["ufw", "firewalld", "nftables"];
        let states: Vec<(&str, Option<bool>)> = units.iter().map(|u| (*u, unit_active(u))).collect();
        if states.iter().all(|(_, s)| s.is_none()) {
            return vec![spec.unknown(None)];
        }
        let active: Vec<&str> = states.iter().filter(|(_, s)| *s == Some(true)).map(|(u, _)| *u).collect();
        let ev = if active.is_empty() {
            "ufw/firewalld/nftables inactive".to_string()
        } else {
            format!("active: {}", active.join(", "))
        };
        vec![spec.pass_if(!active.is_empty(), Some(ev))]
    }

    fn auto_updates() -> Vec<PostureCheck> {
        let spec = Spec::new("auto_updates", "updates", Severity::Medium, None);
        let apt = std::fs::read_to_string("/etc/apt/apt.conf.d/20auto-upgrades").ok();
        if let Some(conf) = apt {
            let on = conf.lines().any(|l| l.contains("Unattended-Upgrade") && l.contains("\"1\""));
            return vec![if on {
                spec.state(CheckStatus::Pass, "linux_pass", Some(conf))
            } else {
                spec.state(CheckStatus::Warn, "linux_warn", Some(conf))
            }];
        }
        if std::path::Path::new("/usr/bin/dnf").exists() {
            let on = ["dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer"]
                .iter()
                .any(|t| unit_enabled(t) == Some(true));
            return vec![if on {
                spec.state(CheckStatus::Pass, "linux_pass", None)
            } else {
                spec.state(CheckStatus::Warn, "linux_warn", None)
            }];
        }
        if std::path::Path::new("/usr/bin/apt-get").exists() {
            return vec![spec.state(CheckStatus::Warn, "linux_warn", None)];
        }
        vec![spec.unknown(None)]
    }

    fn remote_login() -> Vec<PostureCheck> {
        let spec = Spec::new("remote_login", "network", Severity::Medium, None);
        let Some((0, out)) = cmd_output("ss", &["-ltnH"]) else { return vec![spec.unknown(None)] };
        let listening = out.lines().filter_map(|l| l.split_whitespace().nth(3)).any(|addr| {
            addr.rsplit(':').next() == Some("22") && !addr.starts_with("127.") && !addr.starts_with("[::1]")
        });
        let ev = if listening { "sshd listening on TCP 22" } else { "no external listener on TCP 22" };
        vec![if listening {
            spec.state(CheckStatus::Warn, "fail", Some(ev.into()))
        } else {
            spec.state(CheckStatus::Pass, "pass", Some(ev.into()))
        }]
    }

    fn disk_encryption() -> Vec<PostureCheck> {
        let spec = Spec::new("disk_encryption", "system", Severity::High, None);
        let Some((0, out)) = cmd_output("lsblk", &["-n", "-o", "TYPE"]) else { return vec![spec.unknown(None)] };
        let crypt = out.lines().any(|l| l.trim() == "crypt");
        vec![spec.pass_if(crypt, Some(if crypt { "dm-crypt volume present" } else { "no dm-crypt volume" }.into()))]
    }

    fn os_version() -> Vec<PostureCheck> {
        let spec = Spec::new("os_version", "updates", Severity::High, None);
        let version = sysinfo::System::long_os_version().unwrap_or_default();
        let build = sysinfo::System::kernel_version().unwrap_or_default();
        vec![spec.with(
            CheckStatus::Pass,
            crate::tr!("posture.os_version.pass", version = version, build = build),
            None,
        )]
    }
}

/// Android: the facts come from the app's Kotlin side (`android::set_device`).
#[cfg(any(target_os = "android", test))]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
mod phone {
    use super::{CheckStatus, PostureCheck, Probe, Severity, Spec};
    use crate::android::DeviceFacts;

    const LOCK: Spec =
        Spec::new("android_lock", "access", Severity::Critical, Some("android-settings:SECURITY_SETTINGS"));
    const ROOT: Spec = Spec::new("android_root", "system", Severity::Critical, None);
    const ENCRYPTION: Spec =
        Spec::new("android_encryption", "system", Severity::High, Some("android-settings:SECURITY_SETTINGS"));
    const PATCH: Spec = Spec::new("android_patch", "updates", Severity::High, Some("android-settings:SETTINGS"));
    const ADB: Spec =
        Spec::new("android_adb", "access", Severity::High, Some("android-settings:APPLICATION_DEVELOPMENT_SETTINGS"));
    const DEVELOPER: Spec = Spec::new(
        "android_developer",
        "access",
        Severity::Low,
        Some("android-settings:APPLICATION_DEVELOPMENT_SETTINGS"),
    );
    const ACCESSIBILITY: Spec =
        Spec::new("android_accessibility", "access", Severity::High, Some("android-settings:ACCESSIBILITY_SETTINGS"));
    const ADMIN: Spec =
        Spec::new("android_admin", "access", Severity::Medium, Some("android-settings:SECURITY_SETTINGS"));

    pub fn probes() -> Vec<Probe> {
        vec![|| crate::android::device().map(|d| checks(&d, chrono::Local::now().date_naive())).unwrap_or_default()]
    }

    pub fn checks(d: &DeviceFacts, today: chrono::NaiveDate) -> Vec<PostureCheck> {
        let good = |spec: &Spec, ok: Option<bool>| match ok {
            Some(ok) => spec.pass_if(ok, None),
            None => spec.unknown(None),
        };
        let none = |spec: &Spec, apps: &[String]| {
            if apps.is_empty() {
                spec.state(CheckStatus::Pass, "pass", None)
            } else {
                let key = format!("posture.{}.warn", spec.id);
                spec.with(CheckStatus::Warn, crate::i18n::t(&key, &[("apps", &apps.join(", "))]), None)
            }
        };
        vec![
            good(&LOCK, d.screen_lock),
            good(&ROOT, d.rooted.map(|r| !r)),
            good(&ENCRYPTION, d.encrypted),
            patch(&d.security_patch, today),
            good(&ADB, d.adb.map(|on| !on)),
            good(&DEVELOPER, d.developer_options.map(|on| !on)),
            none(&ACCESSIBILITY, &d.accessibility_apps),
            none(&ADMIN, &d.admin_apps),
        ]
    }

    /// Google publishes fixes every month; phone makers follow within about three.
    fn patch(level: &str, today: chrono::NaiveDate) -> PostureCheck {
        let Ok(date) = chrono::NaiveDate::parse_from_str(level, "%Y-%m-%d") else { return PATCH.unknown(None) };
        let months = ((today - date).num_days().max(0)) / 30;
        let (status, variant) = match months {
            0..=3 => (CheckStatus::Pass, "pass"),
            4..=11 => (CheckStatus::Warn, "warn"),
            _ => (CheckStatus::Fail, "fail"),
        };
        let key = format!("posture.{}.{variant}", PATCH.id);
        PATCH.with(status, crate::i18n::t(&key, &[("date", &level), ("months", &months)]), None)
    }
}
#[cfg(target_os = "android")]
use phone as platform;

#[cfg(not(any(unix, target_os = "windows")))]
mod platform {
    pub(super) fn probes() -> Vec<super::Probe> {
        Vec::new()
    }
}

/// (OS name, version) for the report header.
fn os_info() -> (String, String) {
    #[cfg(target_os = "macos")]
    if let Some((name, version, build)) = platform::sw_vers() {
        return (name, format!("{version} ({build})"));
    }
    #[cfg(target_os = "android")]
    if let Some(d) = crate::android::device() {
        return ("Android".into(), d.release);
    }
    (
        sysinfo::System::name().unwrap_or_else(|| std::env::consts::OS.to_string()),
        sysinfo::System::os_version().unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use super::parse::*;
    use super::*;

    fn check(id: &str, status: CheckStatus, severity: Severity) -> PostureCheck {
        PostureCheck {
            id: id.into(),
            category: "system".into(),
            status,
            severity,
            title: String::new(),
            detail: String::new(),
            fix: String::new(),
            settings_url: None,
            evidence: None,
        }
    }

    #[test]
    fn score_is_weighted_and_skips_unknown() {
        assert_eq!(score(&[]), 0);
        let all_pass =
            [check("a", CheckStatus::Pass, Severity::Critical), check("b", CheckStatus::Pass, Severity::Low)];
        assert_eq!(score(&all_pass), 100);
        let mixed = [
            check("a", CheckStatus::Pass, Severity::Critical), // 30
            check("b", CheckStatus::Fail, Severity::High),     // 0 / 20
            check("c", CheckStatus::Warn, Severity::Medium),   // 5 / 10
            check("d", CheckStatus::Unknown, Severity::High),  // excluded
        ];
        assert_eq!(score(&mixed), 58); // 35 / 60
    }

    #[test]
    fn judges_a_phone() {
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
        let mut d = crate::android::DeviceFacts {
            security_patch: "2026-11-05".into(),
            screen_lock: Some(true),
            encrypted: Some(true),
            adb: Some(false),
            developer_options: Some(false),
            rooted: Some(false),
            ..Default::default()
        };
        assert_eq!(score(&phone::checks(&d, today)), 100);
        d.security_patch = "2026-06-05".into();
        d.accessibility_apps = vec!["Reader".into()];
        d.adb = None;
        d.screen_lock = Some(false);
        let c = phone::checks(&d, today);
        let of = |id: &str| c.iter().find(|x| x.id == id).unwrap();
        assert_eq!(of("android_patch").status, CheckStatus::Warn);
        assert_eq!(of("android_adb").status, CheckStatus::Unknown);
        assert_eq!(of("android_lock").status, CheckStatus::Fail);
        assert!(of("android_accessibility").detail.contains("Reader"));
        d.security_patch = "2025-06-05".into();
        assert_eq!(phone::checks(&d, today)[3].status, CheckStatus::Fail);
    }

    #[test]
    fn parses_macos_outputs() {
        assert_eq!(sip("System Integrity Protection status: enabled.\n"), Some(true));
        assert_eq!(sip("System Integrity Protection status: disabled.\n"), Some(false));
        assert_eq!(
            sip("System Integrity Protection status: enabled (Custom Configuration).\n\nConfiguration:\n\tKext Signing: disabled"),
            Some(false)
        );
        assert_eq!(gatekeeper("assessments enabled\n"), Some(true));
        assert_eq!(gatekeeper("assessments disabled\n"), Some(false));
        assert_eq!(filevault("FileVault is On.\n"), Some(FileVault::On));
        assert_eq!(filevault("FileVault is Off.\n"), Some(FileVault::Off));
        assert_eq!(
            filevault("FileVault is On.\nEncryption in progress: Percent completed = 12.5\n"),
            Some(FileVault::Encrypting)
        );
        assert_eq!(firewall("Firewall is disabled. (State = 0)\n"), Some(false));
        assert_eq!(firewall("Firewall is enabled. (State = 1)\n"), Some(true));
        assert_eq!(firewall("Firewall is blocking all non-essential incoming connections. (State = 2)"), Some(true));
        assert_eq!(stealth("Firewall stealth mode is off\n"), Some(false));
        assert_eq!(stealth("Firewall stealth mode is on\n"), Some(true));
        assert_eq!(stealth("Stealth mode enabled\n"), Some(true));
    }

    #[test]
    fn parses_screen_lock() {
        assert_eq!(
            screen_lock("2026-12-23 08:57:29.738 sysadminctl[82658:3421658] screenLock is off\n"),
            Some(ScreenLock::Off)
        );
        assert_eq!(
            screen_lock("2026-12-23 08:57:29.738 sysadminctl[1:2] screenLock delay is immediate\n"),
            Some(ScreenLock::Delay(0))
        );
        assert_eq!(
            screen_lock("2026-12-23 08:57:29.738 sysadminctl[1:2] screenLock delay is 300 seconds\n"),
            Some(ScreenLock::Delay(300))
        );
        assert_eq!(screen_lock("garbage"), None);
    }

    #[test]
    fn parses_netstat_listeners() {
        let out = "\
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes
tcp4       0      0  192.168.2.14.64638     160.79.104.10.443      ESTABLISHED        38028
tcp46      0      0  *.3306                 *.*                    LISTEN                 0
tcp4       0      0  127.0.0.1.8021         *.*                    LISTEN                 0
tcp6       0      0  ::1.8021               *.*                    LISTEN                 0
tcp4       0      0  *.22                   *.*                    LISTEN                 0
";
        assert_eq!(listening_ports(out), vec![22, 3306, 8021]);
    }

    #[test]
    fn parses_xprotect_and_dscl() {
        let (v, d) = xprotect_version("Version: 5347 Installed: 2026-06-03 13:51:56 +0000\n").unwrap();
        assert_eq!(v, "5347");
        assert_eq!(d.format("%Y-%m-%d").to_string(), "2026-06-03");
        assert_eq!(group_members("GroupMembership: root vfa\n"), vec!["root", "vfa"]);
        assert!(group_members("No such key: GroupMembership").is_empty());
    }

    #[test]
    fn reads_update_prefs() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AutomaticDownload</key><integer>0</integer>
  <key>CriticalUpdateInstall</key><true/>
  <key>RecommendedUpdates</key><array>
    <dict><key>Display Name</key><string>Command Line Tools for Xcode 27.3</string>
          <key>Display Version</key><string>27.3</string></dict>
    <dict><key>Display Name</key><string>macOS 27.3.1</string><key>Display Version</key><string>27.3.1</string>
          <key>MobileSoftwareUpdate</key><true/></dict>
  </array>
</dict></plist>"#;
        let d = plist::Value::from_reader_xml(xml.as_bytes()).unwrap().into_dictionary().unwrap();
        assert_eq!(pref_bool(&d, "AutomaticDownload"), Some(false));
        assert_eq!(pref_bool(&d, "CriticalUpdateInstall"), Some(true));
        assert_eq!(pref_bool(&d, "AutomaticCheckEnabled"), None);
        assert_eq!(pending_os_update(&d).as_deref(), Some("27.3.1"));
    }

    /// Prints the real report of this machine: `cargo test -p spinehog-core posture -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn print_real_report() {
        let t = std::time::Instant::now();
        let r = check_all();
        println!("{} {} score={} in {:?}", r.os_name, r.os_version, r.score, t.elapsed());
        for c in &r.checks {
            println!("{:<20} {:?}/{:?} {} | {} | {:?}", c.id, c.status, c.severity, c.title, c.detail, c.evidence);
        }
    }
}
