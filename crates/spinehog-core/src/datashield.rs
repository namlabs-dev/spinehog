//! Data Shield: watches how much each process sends to the Internet and alerts when
//! - any process talks to a known malware command server (abuse.ch Feodo Tracker list),
//! - a process that is not trusted (unsigned, ad-hoc, broken signature, or running from a temp,
//!   hidden, Downloads or shared folder) uploads data,
//! - a command-line tool often abused to steal data (curl, nc, python, osascript…) uploads a lot,
//! - a signed app uploads an unusually large amount while receiving little.
//!
//! macOS reads per-process byte counters from `nettop` (no root needed). Elsewhere only the
//! command-server check runs.
//!
//! Limitation (honestly): this watches and alerts; it cannot inspect what is inside encrypted
//! traffic, and it cannot block a connection before it starts (that needs a Network Extension).

use crate::paths::AppPaths;
use crate::signature::{self, SignStatus};
use crate::{history, processes, tr};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Sliding window the upload totals are measured over.
pub const WINDOW: Duration = Duration::from_secs(120);
/// Untrusted programs: any real upload is worth a look.
const UNTRUSTED_LIMIT: u64 = 2 * 1024 * 1024;
/// Command-line tools that are often used to send stolen data out.
const TOOL_LIMIT: u64 = 50 * 1024 * 1024;
/// Signed apps: only very large, upload-heavy bursts.
const SIGNED_LIMIT: u64 = 500 * 1024 * 1024;
/// Do not repeat the same alert for the same program within this time.
const REALERT: Duration = Duration::from_secs(6 * 3600);
const MAX_ALERTS: usize = 100;
const ALERTS_FILE: &str = "data_alerts.json";

/// Built-in tools that can send files anywhere; malware and attackers reuse them to avoid
/// shipping their own (signed by Apple, so a signature check alone would trust them).
const TOOLS: &[&str] = &[
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "osascript",
    "ftp",
    "tftp",
];

/// Apps that legitimately upload a lot (browsers, cloud sync, backup, streaming).
const HEAVY_UPLOADERS: &[&str] = &[
    "Google Chrome",
    "Chromium",
    "Firefox",
    "Microsoft Edge",
    "Brave Browser",
    "Arc.app",
    "Opera",
    "Vivaldi",
    "Dropbox",
    "Google Drive",
    "OneDrive",
    "Box.app",
    "Docker",
    "Backblaze",
    "Arq",
    "Synology",
    "Steam",
    "OBS",
    "zoom.us",
    "Microsoft Teams",
    "Slack",
    "Telegram",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataAlert {
    pub id: String,
    pub time: String,
    /// "danger" | "warning"
    pub level: String,
    /// "c2" | "untrusted_upload" | "tool_upload" | "large_upload"
    pub reason: String,
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub signer: Option<String>,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub window_secs: u64,
    pub remotes: Vec<String>,
    pub suspended: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Trust {
    /// Apple system software (still checked for command servers and abused tools).
    Apple,
    /// Valid Developer ID / App Store signature, from a normal location.
    Signed,
    /// Developer toolchains and build output (ad-hoc signing is normal there).
    Dev,
    Untrusted,
    /// Executable could not be read (other user's process): command-server check only.
    Unknown,
}

struct Proc {
    name: String,
    last: (u64, u64),
    samples: VecDeque<(Instant, u64, u64)>,
    trust: Trust,
    exe: Option<PathBuf>,
    signer: Option<String>,
}

pub struct DataGuard {
    procs: HashMap<u32, Proc>,
    alerted: HashMap<String, Instant>,
    blocklist: HashSet<IpAddr>,
    blocklist_at: Instant,
    last_c2: Instant,
    own_pid: u32,
}

impl Default for DataGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl DataGuard {
    pub fn new() -> Self {
        let long_ago = Instant::now().checked_sub(Duration::from_secs(3600)).unwrap_or_else(Instant::now);
        Self {
            procs: HashMap::new(),
            alerted: HashMap::new(),
            blocklist: HashSet::new(),
            blocklist_at: long_ago,
            last_c2: long_ago,
            own_pid: std::process::id(),
        }
    }

    /// Take one sample and return the new alerts (already recorded and persisted).
    pub fn tick(&mut self, paths: &AppPaths, cfg: &crate::config::Config) -> Vec<DataAlert> {
        let now = Instant::now();
        let rows = sample();
        let mut seen = HashSet::new();
        for (pid, name, inn, out) in rows {
            if pid == self.own_pid || pid == 0 {
                continue;
            }
            seen.insert(pid);
            let fresh = self.procs.get(&pid).is_none_or(|p| p.name != name);
            if fresh {
                let (trust, exe, signer) = classify(pid, &name);
                self.procs.insert(pid, Proc { name, last: (inn, out), samples: VecDeque::new(), trust, exe, signer });
                continue; // the first sample is the baseline
            }
            let p = self.procs.get_mut(&pid).expect("present");
            let din = inn.saturating_sub(p.last.0);
            let dout = out.saturating_sub(p.last.1);
            p.last = (inn, out);
            p.samples.push_back((now, din, dout));
            while p.samples.front().is_some_and(|(t, _, _)| now.duration_since(*t) > WINDOW) {
                p.samples.pop_front();
            }
        }
        self.procs.retain(|pid, _| seen.contains(pid));
        self.alerted.retain(|_, t| now.duration_since(*t) < REALERT);

        let trusted: Vec<&PathBuf> = cfg.data_shield_trusted.iter().collect();
        let is_trusted = |exe: &Option<PathBuf>| exe.as_ref().is_some_and(|e| trusted.iter().any(|t| e.starts_with(t)));

        let mut found: Vec<(u32, &'static str, &'static str)> = Vec::new();
        for (pid, p) in &self.procs {
            if is_trusted(&p.exe) {
                continue;
            }
            let (inn, out) = p.samples.iter().fold((0u64, 0u64), |(a, b), (_, i, o)| (a + i, b + o));
            let tool = TOOLS.contains(&p.name.as_str()) || p.name.starts_with("python3.");
            let hit = match p.trust {
                Trust::Untrusted if out >= UNTRUSTED_LIMIT => Some(("danger", "untrusted_upload")),
                Trust::Apple | Trust::Dev | Trust::Signed if tool && out >= TOOL_LIMIT => {
                    Some(("warning", "tool_upload"))
                }
                Trust::Signed
                    if out >= SIGNED_LIMIT && out >= inn.saturating_mul(4) && !heavy_uploader(p.exe.as_deref()) =>
                {
                    Some(("warning", "large_upload"))
                }
                _ => None,
            };
            if let Some((level, reason)) = hit {
                found.push((*pid, level, reason));
            }
        }

        // Command servers: refresh the list every 10 minutes, look at sockets every 30 seconds.
        if now.duration_since(self.blocklist_at) >= Duration::from_secs(600) {
            self.blocklist_at = now;
            self.blocklist = crate::network::c2_blocklist(paths);
        }
        let mut sockets: Option<HashMap<u32, Vec<(String, u16)>>> = None;
        if !self.blocklist.is_empty() && now.duration_since(self.last_c2) >= Duration::from_secs(30) {
            self.last_c2 = now;
            let socks = crate::network::remotes_by_pid();
            for (pid, remotes) in &socks {
                if *pid == self.own_pid {
                    continue;
                }
                if remotes.iter().any(|(ip, _)| ip.parse::<IpAddr>().is_ok_and(|ip| self.blocklist.contains(&ip))) {
                    found.retain(|(p, _, _)| p != pid);
                    found.push((*pid, "danger", "c2"));
                }
            }
            sockets = Some(socks);
        }

        let mut alerts = Vec::new();
        for (pid, level, reason) in found {
            let (name, exe, signer, trust, inn, out) = match self.procs.get(&pid) {
                Some(p) => {
                    let (i, o) = p.samples.iter().fold((0u64, 0u64), |(a, b), (_, i, o)| (a + i, b + o));
                    (p.name.clone(), p.exe.clone(), p.signer.clone(), p.trust, i, o)
                }
                None => {
                    let exe = processes::exe_path(pid);
                    let name = exe
                        .as_ref()
                        .and_then(|e| e.file_name())
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| format!("pid {pid}"));
                    let (trust, _, signer) = classify(pid, &name);
                    (name, exe, signer, trust, 0, 0)
                }
            };
            if reason == "c2" && is_trusted(&exe) {
                continue;
            }
            let key =
                format!("{reason}:{}", exe.as_ref().map(|e| e.display().to_string()).unwrap_or_else(|| name.clone()));
            if self.alerted.contains_key(&key) {
                continue;
            }
            self.alerted.insert(key, now);
            let socks = sockets.get_or_insert_with(crate::network::remotes_by_pid);
            let mut remotes: Vec<String> = socks
                .get(&pid)
                .into_iter()
                .flatten()
                .filter(|(ip, _)| is_public(ip))
                .map(|(ip, port)| endpoint(ip, *port))
                .collect();
            remotes.sort();
            remotes.dedup();
            remotes.truncate(5);
            // Stop the process only when it is both untrusted and talking to a known command server.
            let mut suspended = false;
            if reason == "c2" && matches!(trust, Trust::Untrusted) && cfg.data_shield_auto_suspend {
                suspended = processes::suspend(pid).is_ok();
            }
            let alert = DataAlert {
                id: format!("{}-{pid}", chrono::Utc::now().timestamp_millis()),
                time: crate::util::now_rfc3339(),
                level: level.into(),
                reason: reason.into(),
                pid,
                name,
                exe: exe.map(|e| e.display().to_string()),
                signer,
                sent_bytes: out,
                received_bytes: inn,
                window_secs: WINDOW.as_secs(),
                remotes,
                suspended,
            };
            let target = alert.exe.clone().unwrap_or_else(|| alert.name.clone());
            history::record(paths, "data_alert", &target, &describe(&alert));
            alerts.push(alert);
        }
        if !alerts.is_empty() {
            let mut all = load_alerts(paths);
            all.splice(0..0, alerts.iter().cloned());
            all.truncate(MAX_ALERTS);
            save_alerts(paths, &all);
        }
        alerts
    }
}

/// One line for history and notifications.
pub fn describe(a: &DataAlert) -> String {
    let what = tr!(&format!("data.reason.{}", a.reason));
    let sent = crate::util::human_bytes(a.sent_bytes);
    let mut s = tr!("data.detail", name = a.name, pid = a.pid, what = what, sent = sent);
    if !a.remotes.is_empty() {
        s.push_str(&tr!("data.detail_to", remotes = a.remotes.join(", ")));
    }
    if a.suspended {
        s.push_str(&tr!("data.detail_suspended"));
    }
    s
}

fn heavy_uploader(exe: Option<&Path>) -> bool {
    exe.is_some_and(|e| {
        let s = e.to_string_lossy();
        HEAVY_UPLOADERS.iter().any(|h| s.contains(h))
    })
}

fn classify(pid: u32, name: &str) -> (Trust, Option<PathBuf>, Option<String>) {
    let Some(exe) = processes::exe_path(pid) else {
        // Apple daemons of other users / root cannot be read; treat by name only.
        return (Trust::Unknown, None, None);
    };
    if processes::is_dev_path(&exe) {
        return (Trust::Dev, Some(exe), None);
    }
    let sign = signature::check(&exe);
    let signer = sign.as_ref().and_then(|s| s.signer.clone());
    let platform = sign.as_ref().is_some_and(|s| s.is_platform);
    if platform || processes::is_system_path(&exe) {
        return (Trust::Apple, Some(exe), signer.or_else(|| Some("Apple".into())));
    }
    if processes::untrusted_location(&exe) {
        return (Trust::Untrusted, Some(exe), signer);
    }
    let _ = name;
    match sign.map(|s| s.status) {
        Some(SignStatus::Valid) | Some(SignStatus::Unknown) | None => (Trust::Signed, Some(exe), signer),
        Some(_) => (Trust::Untrusted, Some(exe), signer),
    }
}

fn is_public(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => {
            !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_multicast())
        }
        Ok(IpAddr::V6(v)) => {
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (v.segments()[0] & 0xfe00) == 0xfc00
                || (v.segments()[0] & 0xffc0) == 0xfe80)
        }
        Err(_) => false,
    }
}

fn endpoint(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

/// Per-process cumulative (bytes_in, bytes_out).
fn sample() -> Vec<(u32, String, u64, u64)> {
    #[cfg(target_os = "macos")]
    {
        let Some((_, out, _)) = crate::util::run_cmd(
            "/usr/bin/nettop",
            &["-P", "-L", "1", "-x", "-J", "bytes_in,bytes_out"],
            Duration::from_secs(10),
        ) else {
            return Vec::new();
        };
        parse_nettop(&out)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// `nettop -P -L 1 -x -J bytes_in,bytes_out`: a header line, then `name.pid,in,out,`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_nettop(text: &str) -> Vec<(u32, String, u64, u64)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.rsplitn(4, ',');
        let _trailing = parts.next();
        let (Some(o), Some(i), Some(id)) = (parts.next(), parts.next(), parts.next()) else { continue };
        let (Ok(o), Ok(i)) = (o.trim().parse::<u64>(), i.trim().parse::<u64>()) else { continue };
        let Some((name, pid)) = id.rsplit_once('.') else { continue };
        let Ok(pid) = pid.parse::<u32>() else { continue };
        out.push((pid, name.to_string(), i, o));
    }
    out
}

fn alerts_path(paths: &AppPaths) -> PathBuf {
    paths.data.join(ALERTS_FILE)
}

pub fn load_alerts(paths: &AppPaths) -> Vec<DataAlert> {
    std::fs::read(alerts_path(paths)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_alerts(paths: &AppPaths, all: &[DataAlert]) {
    if let Ok(v) = serde_json::to_vec_pretty(all) {
        let _ = crate::util::write_atomic(&alerts_path(paths), &v);
    }
}

pub fn clear_alerts(paths: &AppPaths) {
    let _ = std::fs::remove_file(alerts_path(paths));
}

/// Mark an alert's process as suspended / resumed after the user acted on it.
pub fn set_suspended(paths: &AppPaths, pid: u32, suspended: bool) {
    let mut all = load_alerts(paths);
    let mut changed = false;
    for a in all.iter_mut().filter(|a| a.pid == pid) {
        a.suspended = suspended;
        changed = true;
    }
    if changed {
        save_alerts(paths, &all);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nettop() {
        let t = ",bytes_in,bytes_out,\nkernel_task.0,66880,45892,\nGoogle Chrome He.812,10,20,\nweird.name.v2.4242,5,6,\nbad line\n";
        let r = parse_nettop(t);
        assert_eq!(
            r,
            vec![
                (0, "kernel_task".into(), 66880, 45892),
                (812, "Google Chrome He".into(), 10, 20),
                (4242, "weird.name.v2".into(), 5, 6)
            ]
        );
    }

    #[test]
    fn public_addresses() {
        assert!(is_public("8.8.8.8"));
        assert!(!is_public("192.168.1.4"));
        assert!(!is_public("127.0.0.1"));
        assert!(!is_public("fe80::1"));
        assert!(is_public("2606:4700::1111"));
        assert_eq!(endpoint("2606:4700::1111", 443), "[2606:4700::1111]:443");
    }

    #[test]
    fn heavy_uploaders_are_known() {
        assert!(heavy_uploader(Some(Path::new("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))));
        assert!(!heavy_uploader(Some(Path::new("/Users/u/Library/.x/agent"))));
    }
}
