//! Ransomware Shield: protects chosen folders (Documents, Desktop, Pictures… by default).
//! - Decoy "canary" files are placed in each protected folder; ransomware that touches them trips the alarm.
//! - Burst detection: many files rewritten with high-entropy content / renamed to unknown extensions
//!   / ransom notes appearing within a short window.
//! - Response: the process doing the heaviest disk writes that is not Apple-signed is SUSPENDED
//!   (SIGSTOP, reversible from the app), the user is alerted and an incident is recorded.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suspect {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub written_bytes: u64,
    pub suspended: bool,
    /// Was caught with one of the affected files open.
    #[serde(default)]
    pub holds_files: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub time: String,
    /// "canary" | "burst" | "ransom_note"
    pub trigger: String,
    /// Localized explanation.
    pub reason: String,
    pub folder: String,
    pub files: Vec<String>,
    pub suspects: Vec<Suspect>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ShieldStatus {
    pub enabled: bool,
    pub auto_suspend: bool,
    pub folders: Vec<FolderState>,
    pub incidents: Vec<Incident>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderState {
    pub path: String,
    pub exists: bool,
    /// Canary files present and untouched.
    pub canaries_ok: bool,
}

use crate::config::Config;
use crate::paths::AppPaths;
use crate::processes;
use crate::{history, tr};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Decoy files placed in every protected folder. Names sort first and last so that ransomware
/// walking a folder in order hits one early. They are hidden in Finder (`chflags hidden`)
/// but still returned by directory listings, which is what ransomware uses.
const CANARY_NAMES: &[&str] = &["000-spinehog-decoy.docx", "zzz-spinehog-decoy.txt"];

/// Typical ransom-note file names (lowercase, matched as substrings of the file name).
const RANSOM_NOTE_PATTERNS: &[&str] = &[
    "decrypt",
    "how_to_recover",
    "how-to-recover",
    "how_to_restore",
    "restore_files",
    "restore-my-files",
    "recover_files",
    "your_files",
    "readme_for_decrypt",
    "_readme.txt",
    "ransom",
    "!!!readme",
    "read_me_now",
];

/// Window and thresholds for burst detection.
const BURST_WINDOW: Duration = Duration::from_secs(20);
const BURST_MISMATCH_THRESHOLD: usize = 8;
const BURST_UNKNOWN_EXT_THRESHOLD: usize = 15;
const INCIDENT_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct State {
    /// canary path → sha256 of its original content
    canaries: HashMap<String, String>,
    incidents: Vec<Incident>,
}

fn state_path(paths: &AppPaths) -> PathBuf {
    paths.data.join("ransomware.json")
}

fn load_state(paths: &AppPaths) -> State {
    std::fs::read(state_path(paths)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_state(paths: &AppPaths, st: &State) {
    if let Ok(v) = serde_json::to_vec_pretty(st) {
        let _ = crate::util::write_atomic(&state_path(paths), &v);
    }
}

/// Deterministic, plausible-looking decoy content (low entropy, like a real document draft).
fn canary_content(name: &str) -> Vec<u8> {
    let mut s = String::from("Quarterly budget and invoices – draft\n\n");
    for i in 1..=60 {
        s.push_str(&format!(
            "Item {i:02}: supplier payment {} EUR, due {:02}/{:02}, approved: pending\n",
            1000 + i * 37,
            (i % 28) + 1,
            (i % 12) + 1
        ));
    }
    s.push_str(&format!("\n[{name}] This file is a Spinehog Ransomware Shield decoy. Do not edit or delete it.\n"));
    s.into_bytes()
}

fn hide_in_finder(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        let _ = crate::util::run_cmd("chflags", &["hidden", &path.to_string_lossy()], Duration::from_secs(3));
    }
    #[cfg(windows)]
    {
        let _ = crate::util::run_cmd("attrib", &["+h", &path.to_string_lossy()], Duration::from_secs(3));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = path;
}

pub fn is_canary(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).map(|n| CANARY_NAMES.contains(&n)).unwrap_or(false)
}

/// Make the decoys match the configuration: create them in every protected folder when the
/// shield is enabled, remove all of ours when it is disabled. Idempotent.
pub fn apply(paths: &AppPaths, cfg: &Config) -> ShieldStatus {
    let mut st = load_state(paths);
    let wanted: HashSet<PathBuf> = if cfg.ransomware_shield {
        cfg.protected_folders
            .iter()
            .filter(|f| f.is_dir())
            .flat_map(|f| CANARY_NAMES.iter().map(move |n| f.join(n)))
            .collect()
    } else {
        HashSet::new()
    };
    // Remove decoys that are no longer wanted (only files we created: name + recorded hash).
    st.canaries.retain(|p, hash| {
        let pb = PathBuf::from(p);
        if wanted.contains(&pb) {
            return true;
        }
        if crate::util::sha256_file(&pb).map(|h| &h == hash).unwrap_or(false) {
            let _ = std::fs::remove_file(&pb);
        }
        false
    });
    for p in &wanted {
        let key = p.to_string_lossy().into_owned();
        let content = canary_content(&p.file_name().unwrap_or_default().to_string_lossy());
        let hash = crate::util::sha256_bytes(&content);
        let intact = crate::util::sha256_file(p).map(|h| h == hash).unwrap_or(false);
        if !intact && std::fs::write(p, &content).is_ok() {
            hide_in_finder(p);
        }
        if p.exists() {
            st.canaries.insert(key, hash);
        }
    }
    save_state(paths, &st);
    status(paths, cfg)
}

pub fn status(paths: &AppPaths, cfg: &Config) -> ShieldStatus {
    let st = load_state(paths);
    let folders = cfg
        .protected_folders
        .iter()
        .map(|f| {
            let canaries_ok = CANARY_NAMES.iter().all(|n| {
                let p = f.join(n);
                st.canaries
                    .get(&*p.to_string_lossy())
                    .map(|h| crate::util::sha256_file(&p).map(|x| &x == h).unwrap_or(false))
                    .unwrap_or(false)
            });
            FolderState {
                path: f.display().to_string(),
                exists: f.is_dir(),
                canaries_ok: cfg.ransomware_shield && canaries_ok,
            }
        })
        .collect();
    let mut incidents = st.incidents;
    incidents.reverse();
    ShieldStatus { enabled: cfg.ransomware_shield, auto_suspend: cfg.ransomware_auto_suspend, folders, incidents }
}

pub fn clear_incidents(paths: &AppPaths) {
    let mut st = load_state(paths);
    st.incidents.clear();
    save_state(paths, &st);
}

/// Extensions whose files start with a well-known signature; a rewrite that breaks the
/// signature is what in-place encryption looks like.
fn magic_ok(ext: &str, head: &[u8]) -> Option<bool> {
    let ok = match ext {
        "pdf" => head.starts_with(b"%PDF"),
        "docx" | "xlsx" | "pptx" | "zip" | "odt" | "ods" | "key" | "pages" | "numbers" | "epub" => {
            head.starts_with(b"PK")
        }
        "doc" | "xls" | "ppt" => head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]),
        "jpg" | "jpeg" => head.starts_with(&[0xFF, 0xD8, 0xFF]),
        "png" => head.starts_with(&[0x89, b'P', b'N', b'G']),
        "gif" => head.starts_with(b"GIF8"),
        "heic" | "mov" | "mp4" | "m4a" => head.len() >= 8 && &head[4..8] == b"ftyp",
        "rtf" => head.starts_with(b"{\\rtf"),
        "txt" | "md" | "csv" | "json" | "xml" | "html" | "log" => crate::util::entropy(head) < 7.0,
        _ => return None,
    };
    Some(ok)
}

/// Extensions that legitimately appear in bulk (photo imports, builds, caches…).
fn is_common_ext(ext: &str) -> bool {
    const COMMON: &[&str] = &[
        "",
        "txt",
        "md",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "csv",
        "json",
        "xml",
        "html",
        "htm",
        "css",
        "js",
        "ts",
        "rs",
        "py",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "heic",
        "webp",
        "tiff",
        "raw",
        "cr2",
        "nef",
        "dng",
        "mov",
        "mp4",
        "m4a",
        "mp3",
        "wav",
        "aac",
        "zip",
        "gz",
        "tar",
        "dmg",
        "pkg",
        "app",
        "log",
        "tmp",
        "swp",
        "ds_store",
        "plist",
        "db",
        "sqlite",
        "lock",
        "pages",
        "numbers",
        "key",
        "rtf",
        "odt",
        "ods",
        "epub",
        "svg",
        "psd",
        "ai",
        "sketch",
        "fig",
        "aae",
        "xmp",
        "icloud",
        "crdownload",
        "download",
        "part",
    ];
    COMMON.contains(&ext)
}

fn read_head(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = vec![0u8; 4096];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

/// Real-time detector fed by the agent's file-system events.
pub struct Guard {
    paths: AppPaths,
    folders: Vec<PathBuf>,
    auto_suspend: bool,
    canaries: HashMap<PathBuf, String>,
    mismatches: VecDeque<(Instant, PathBuf)>,
    unknown_ext: VecDeque<(Instant, PathBuf, String)>,
    last_incident: Option<Instant>,
    sys: sysinfo::System,
}

impl Guard {
    pub fn new(paths: &AppPaths, cfg: &Config) -> Option<Self> {
        if !cfg.ransomware_shield {
            return None;
        }
        apply(paths, cfg);
        let st = load_state(paths);
        let mut sys = sysinfo::System::new();
        refresh_disk(&mut sys);
        Some(Self {
            paths: paths.clone(),
            folders: cfg.protected_folders.iter().filter(|f| f.is_dir()).cloned().collect(),
            auto_suspend: cfg.ransomware_auto_suspend,
            canaries: st.canaries.into_iter().map(|(p, h)| (PathBuf::from(p), h)).collect(),
            mismatches: VecDeque::new(),
            unknown_ext: VecDeque::new(),
            last_incident: None,
            sys,
        })
    }

    /// Folders the agent must watch for this guard.
    pub fn folders(&self) -> &[PathBuf] {
        &self.folders
    }

    pub fn covers(&self, path: &Path) -> bool {
        self.folders.iter().any(|f| path.starts_with(f))
    }

    /// Feed one changed path (create / modify / rename / remove). Returns an incident when the
    /// shield fires.
    pub fn on_change(&mut self, path: &Path) -> Option<Incident> {
        let now = Instant::now();
        let folder = self.folders.iter().find(|f| path.starts_with(f))?.clone();

        // 1. Decoy touched
        if let Some(hash) = self.canaries.get(path).cloned() {
            let intact = crate::util::sha256_file(path).map(|h| h == hash).unwrap_or(false);
            if !intact {
                let modified = path.exists();
                let reason = if modified {
                    tr!("ransomware.reason.canary_modified")
                } else {
                    tr!("ransomware.reason.canary_removed")
                };
                let suspects = self.suspects(&[path.to_path_buf()]);
                // A deleted decoy alone may be the user tidying up: alert but never suspend.
                return self.raise("canary", reason, &folder, vec![path.display().to_string()], suspects, modified);
            }
            return None;
        }

        // 2. Ransom note
        let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        if path.is_file() && RANSOM_NOTE_PATTERNS.iter().any(|p| name.contains(p)) && !name.contains("spinehog") {
            let ext = crate::filetype::ext_lower(path);
            if matches!(ext.as_str(), "txt" | "html" | "htm" | "hta" | "rtf" | "url" | "") {
                let reason = tr!("ransomware.reason.ransom_note", name = name);
                let suspects = self.suspects(&[path.to_path_buf()]);
                // A note-like name alone is weak evidence: alert, never suspend.
                return self.raise("ransom_note", reason, &folder, vec![path.display().to_string()], suspects, false);
            }
        }

        // 3. Burst of broken file signatures / unknown extensions
        if !path.is_file() {
            return None;
        }
        let ext = crate::filetype::ext_lower(path);
        if let Some(head) = read_head(path) {
            if head.len() >= 64 {
                if magic_ok(&ext, &head) == Some(false) {
                    self.mismatches.push_back((now, path.to_path_buf()));
                } else if !is_common_ext(&ext) && ext.len() <= 24 && crate::util::entropy(&head) > 7.5 {
                    self.unknown_ext.push_back((now, path.to_path_buf(), ext.clone()));
                }
            }
        }
        while self.mismatches.front().is_some_and(|(t, _)| now.duration_since(*t) > BURST_WINDOW) {
            self.mismatches.pop_front();
        }
        while self.unknown_ext.front().is_some_and(|(t, _, _)| now.duration_since(*t) > BURST_WINDOW) {
            self.unknown_ext.pop_front();
        }
        let distinct_mismatch: HashSet<&PathBuf> = self.mismatches.iter().map(|(_, p)| p).collect();
        if distinct_mismatch.len() >= BURST_MISMATCH_THRESHOLD {
            let files: Vec<PathBuf> = distinct_mismatch.into_iter().cloned().collect();
            self.mismatches.clear();
            let reason = tr!("ransomware.reason.burst_mismatch", count = files.len(), seconds = BURST_WINDOW.as_secs());
            let suspects = self.suspects(&files);
            return self.raise(
                "burst",
                reason,
                &folder,
                files.iter().map(|p| p.display().to_string()).collect(),
                suspects,
                true,
            );
        }
        // Many high-entropy files sharing one unfamiliar extension (e.g. ".locked", ".encrypted")
        let mut by_ext: HashMap<&str, HashSet<&PathBuf>> = HashMap::new();
        for (_, p, e) in &self.unknown_ext {
            by_ext.entry(e.as_str()).or_default().insert(p);
        }
        if let Some((e, set)) = by_ext.into_iter().find(|(_, s)| s.len() >= BURST_UNKNOWN_EXT_THRESHOLD) {
            let ext = e.to_string();
            let files: Vec<PathBuf> = set.into_iter().cloned().collect();
            self.unknown_ext.clear();
            let reason = tr!(
                "ransomware.reason.burst_extension",
                count = files.len(),
                ext = ext,
                seconds = BURST_WINDOW.as_secs()
            );
            let suspects = self.suspects(&files);
            return self.raise(
                "burst",
                reason,
                &folder,
                files.iter().map(|p| p.display().to_string()).collect(),
                suspects,
                true,
            );
        }
        None
    }

    /// Keep per-process write counters warm so a burst can be attributed (call every few seconds).
    pub fn tick(&mut self) {
        refresh_disk(&mut self.sys);
    }

    /// Candidate culprits: processes holding the files open (lsof) plus the heaviest disk
    /// writers since the last tick, excluding Apple platform binaries and Spinehog itself.
    fn suspects(&mut self, files: &[PathBuf]) -> Vec<Suspect> {
        let mut pids: HashMap<u32, u64> = HashMap::new();
        #[allow(unused_mut)]
        let mut holders: HashSet<u32> = HashSet::new();
        #[cfg(unix)]
        {
            let args: Vec<String> =
                files.iter().take(20).filter(|p| p.exists()).map(|p| p.to_string_lossy().into_owned()).collect();
            if !args.is_empty() {
                let mut a: Vec<&str> = vec!["-nP", "-t", "--"];
                a.extend(args.iter().map(|s| s.as_str()));
                if let Some((_, out, _)) = crate::util::run_cmd("lsof", &a, Duration::from_secs(4)) {
                    for pid in out.lines().filter_map(|l| l.trim().parse::<u32>().ok()) {
                        pids.entry(pid).or_insert(0);
                        holders.insert(pid);
                    }
                }
            }
        }
        refresh_disk(&mut self.sys);
        let me = std::process::id();
        let mut writers: Vec<(u32, u64)> = self
            .sys
            .processes()
            .iter()
            .map(|(pid, p)| (pid.as_u32(), p.disk_usage().written_bytes))
            .filter(|(_, w)| *w > 256 * 1024)
            .collect();
        writers.sort_by_key(|w| std::cmp::Reverse(w.1));
        for (pid, w) in writers.into_iter().take(3) {
            *pids.entry(pid).or_insert(0) = w;
        }
        let mut out = Vec::new();
        for (pid, mut written) in pids {
            if pid <= 1 || pid == me {
                continue;
            }
            let Some(p) = self.sys.process(sysinfo::Pid::from_u32(pid)) else { continue };
            if written == 0 {
                // File holders are looked up by lsof; add what they wrote since the last tick.
                written = p.disk_usage().written_bytes;
            }
            if is_session_process(&p.name().to_string_lossy()) {
                continue;
            }
            let exe = p.exe().map(|e| e.to_path_buf());
            if let Some(e) = &exe {
                if is_trusted_system_binary(e) {
                    continue;
                }
            }
            out.push(Suspect {
                pid,
                name: p.name().to_string_lossy().into_owned(),
                exe: exe.map(|e| e.display().to_string()),
                written_bytes: written,
                suspended: false,
                holds_files: holders.contains(&pid),
            });
        }
        out.sort_by(|a, b| b.holds_files.cmp(&a.holds_files).then(b.written_bytes.cmp(&a.written_bytes)));
        out.truncate(5);
        out
    }

    fn raise(
        &mut self,
        trigger: &str,
        reason: String,
        folder: &Path,
        mut files: Vec<String>,
        mut suspects: Vec<Suspect>,
        may_suspend: bool,
    ) -> Option<Incident> {
        if self.last_incident.is_some_and(|t| t.elapsed() < INCIDENT_COOLDOWN) {
            return None;
        }
        self.last_incident = Some(Instant::now());
        if self.auto_suspend && may_suspend {
            // Only one suspect, and only on solid evidence: freezing an innocent app (or the
            // desktop itself) would be worse than the alert alone.
            if let Some(i) = pick_culprit(&suspects) {
                suspects[i].suspended = processes::suspend(suspects[i].pid).is_ok();
            }
        }
        files.truncate(50);
        let inc = Incident {
            id: uuid::Uuid::new_v4().to_string(),
            time: crate::util::now_rfc3339(),
            trigger: trigger.into(),
            reason,
            folder: folder.display().to_string(),
            files,
            suspects,
        };
        let mut st = load_state(&self.paths);
        st.incidents.push(inc.clone());
        let excess = st.incidents.len().saturating_sub(100);
        st.incidents.drain(..excess);
        save_state(&self.paths, &st);
        let who = inc.suspects.first().map(|s| format!("{} (pid {})", s.name, s.pid)).unwrap_or_else(|| "?".into());
        history::record(&self.paths, "ransomware", &inc.folder, &format!("{} · {}", inc.reason, who));
        Some(inc)
    }
}

fn refresh_disk(sys: &mut sysinfo::System) {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, UpdateKind};
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_disk_usage().with_exe(UpdateKind::OnlyIfNotSet),
    );
}

fn is_trusted_system_binary(exe: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if exe.starts_with("/System")
            || exe.starts_with("/usr/libexec")
            || exe.starts_with("/usr/sbin")
            || exe.starts_with("/sbin")
        {
            return true;
        }
    }
    #[cfg(windows)]
    {
        let s = exe.to_string_lossy().to_lowercase();
        // Script hosts and living-off-the-land tools ship with Windows but do whatever they are told.
        const TOOLS: &[&str] = &[
            "powershell.exe",
            "pwsh.exe",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "cipher.exe",
        ];
        if s.starts_with(r"c:\windows\") && !TOOLS.iter().any(|t| s.ends_with(&format!("\\{t}"))) {
            return true;
        }
    }
    let _ = exe;
    false
}

/// Processes the login session depends on: freezing one of them locks the user out.
fn is_session_process(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "init",
        "login",
        "dockerd",
        "containerd",
        "explorer.exe",
        "csrss.exe",
        "winlogon.exe",
        "lsass.exe",
        "services.exe",
        "dwm.exe",
        "svchost.exe",
        "loginwindow",
        "windowserver",
        "finder",
        "dock",
        "launchd",
        "sshd",
        "cinnamon",
        "sway",
        "hyprland",
        "weston",
        "networkmanager",
        "wpa_supplicant",
        "polkitd",
    ];
    const PREFIX: &[&str] = &[
        "systemd",
        "gnome-shell",
        "gnome-session",
        "gdm",
        "sddm",
        "lightdm",
        "xorg",
        "xwayland",
        "mutter",
        "dbus-",
        "plasmashell",
        "kwin",
        "ksmserver",
        "xfwm",
        "xfce4-session",
        "pipewire",
        "wireplumber",
        "pulseaudio",
        "sshd-",
        "tracker-",
        "localsearch",
        "jbd2",
        "kworker",
    ];
    let n = name.to_ascii_lowercase();
    EXACT.contains(&n.as_str()) || PREFIX.iter().any(|p| n.starts_with(p))
}

/// The suspect it is safe to freeze: the only one holding an affected file open, or a writer
/// far ahead of everyone else. `None` = not sure enough, alert only.
fn pick_culprit(suspects: &[Suspect]) -> Option<usize> {
    let holders: Vec<usize> = (0..suspects.len()).filter(|&i| suspects[i].holds_files).collect();
    let writing: Vec<usize> = holders.iter().copied().filter(|&i| suspects[i].written_bytes > 0).collect();
    match (writing.as_slice(), holders.as_slice()) {
        ([one], _) => return Some(*one),
        ([], [one]) if suspects.len() == 1 => return Some(*one),
        _ => {}
    }
    let mut order: Vec<usize> = (0..suspects.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(suspects[i].written_bytes));
    let top = suspects[*order.first()?].written_bytes;
    let next = order.get(1).map(|&i| suspects[i].written_bytes).unwrap_or(0);
    (top >= 1024 * 1024 && top >= next.saturating_mul(4)).then(|| order[0])
}

/// Mark a suspect as resumed in the stored incidents (after the user resumed the process).
pub fn mark_resumed(paths: &AppPaths, pid: u32) {
    let mut st = load_state(paths);
    for inc in &mut st.incidents {
        for s in &mut inc.suspects {
            if s.pid == pid {
                s.suspended = false;
            }
        }
    }
    save_state(paths, &st);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, AppPaths, Config, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::at(dir.path().join("data")).unwrap();
        let folder = dir.path().join("Documents");
        std::fs::create_dir_all(&folder).unwrap();
        let cfg = Config {
            ransomware_shield: true,
            ransomware_auto_suspend: false,
            protected_folders: vec![folder.clone()],
            ..Config::default()
        };
        (dir, paths, cfg, folder)
    }

    #[test]
    fn canaries_deploy_and_remove() {
        let (_d, paths, mut cfg, folder) = setup();
        let st = apply(&paths, &cfg);
        assert!(st.folders[0].canaries_ok);
        assert!(CANARY_NAMES.iter().all(|n| folder.join(n).exists()));
        cfg.ransomware_shield = false;
        apply(&paths, &cfg);
        assert!(CANARY_NAMES.iter().all(|n| !folder.join(n).exists()));
    }

    #[test]
    fn canary_modification_raises_incident() {
        let (_d, paths, cfg, folder) = setup();
        let mut g = Guard::new(&paths, &cfg).unwrap();
        let c = folder.join(CANARY_NAMES[0]);
        std::fs::write(&c, b"encrypted garbage").unwrap();
        let inc = g.on_change(&c).expect("incident");
        assert_eq!(inc.trigger, "canary");
        assert_eq!(status(&paths, &cfg).incidents.len(), 1);
    }

    #[test]
    fn burst_of_broken_signatures_raises_incident() {
        let (_d, paths, cfg, folder) = setup();
        let mut g = Guard::new(&paths, &cfg).unwrap();
        let noise: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let mut fired = None;
        for i in 0..BURST_MISMATCH_THRESHOLD {
            let p = folder.join(format!("report-{i}.pdf"));
            std::fs::write(&p, &noise).unwrap();
            fired = fired.or(g.on_change(&p));
        }
        assert_eq!(fired.expect("incident").trigger, "burst");
    }

    #[test]
    fn culprit_needs_solid_evidence() {
        let s = |written_bytes, holds_files| Suspect {
            pid: 9,
            name: "x".into(),
            exe: None,
            written_bytes,
            suspended: false,
            holds_files,
        };
        const MB: u64 = 1024 * 1024;
        assert_eq!(pick_culprit(&[]), None);
        // Two apps writing about the same amount: nobody is frozen.
        assert_eq!(pick_culprit(&[s(5 * MB, false), s(4 * MB, false)]), None);
        assert_eq!(pick_culprit(&[s(40 * MB, false), s(4 * MB, false)]), Some(0));
        // A viewer holds the file but writes nothing; the writer that holds it is the culprit.
        assert_eq!(pick_culprit(&[s(0, true), s(3 * MB, true), s(50 * MB, false)]), Some(1));
        assert_eq!(pick_culprit(&[s(300 * 1024, false)]), None);
        assert!(is_session_process("gnome-shell") && is_session_process("Xwayland") && !is_session_process("python3"));
    }

    #[test]
    fn normal_documents_do_not_fire() {
        let (_d, paths, cfg, folder) = setup();
        let mut g = Guard::new(&paths, &cfg).unwrap();
        for i in 0..30 {
            let p = folder.join(format!("note-{i}.pdf"));
            std::fs::write(&p, format!("%PDF-1.7\n{}", "hello world ".repeat(20))).unwrap();
            assert!(g.on_change(&p).is_none());
        }
    }
}
