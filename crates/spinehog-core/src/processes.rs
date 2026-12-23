//! Process Inspector: every running process with its binary, code signature, resource use and
//! network activity; flags processes running from temp/Downloads/hidden folders, deleted
//! binaries, unsigned binaries, likely miners (sustained high CPU + unsigned). Processes can be
//! scanned, suspended (reversible), resumed or killed.

use crate::embedded::hidden;
use crate::scanner::Engine;
use crate::signature::{SignInfo, SignStatus};
use crate::{tr, Finding, Verdict};
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, Signal, System, UpdateKind, Users};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: String,
    pub user: Option<String>,
    /// Percent of one core.
    pub cpu: f32,
    pub memory_bytes: u64,
    pub started_at: Option<String>,
    pub signature: Option<SignInfo>,
    pub connections: usize,
    /// Process is stopped (SIGSTOP / suspended).
    pub suspended: bool,
    pub findings: Vec<Finding>,
    pub score: u32,
    pub verdict: Verdict,
}

const ENGINE: &str = "process";
/// How long a listing waits for first-time signature checks; the rest finish in the
/// background and show up on the next refresh.
const SIGNATURE_BUDGET: Duration = Duration::from_millis(4000);
const CPU_SAMPLE: Duration = Duration::from_millis(250);

fn finding(name: &str, args: &[(&str, &dyn std::fmt::Display)], score: i32) -> Finding {
    Finding::localized(ENGINE, name, args, score)
}

// ---------------------------------------------------------------------------------------------
// Caches (signature + hashes per binary, keyed by size + mtime)
// ---------------------------------------------------------------------------------------------

type Stamp = (u64, i64);
type SigCache = HashMap<PathBuf, (Stamp, Option<SignInfo>)>;
type HashCache = HashMap<PathBuf, (Stamp, Option<(String, String)>)>;
static SIG_CACHE: Lazy<Mutex<SigCache>> = Lazy::new(|| Mutex::new(HashMap::new()));
static SIG_IN_FLIGHT: Lazy<Mutex<HashSet<PathBuf>>> = Lazy::new(|| Mutex::new(HashSet::new()));
static HASH_CACHE: Lazy<Mutex<HashCache>> = Lazy::new(|| Mutex::new(HashMap::new()));

fn stamp(path: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(path).ok()?;
    let mtime = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Some((m.len(), mtime))
}

/// Apple platform binary on the read-only Signed System Volume (/System, /usr except
/// /usr/local, /bin, /sbin): sealed by the OS, so codesign need not be run on it.
fn sealed_system_path(p: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let s = p.to_string_lossy();
    // /System/Volumes/{Data,Update,…} are writable volumes, not the sealed system.
    (s.starts_with("/System/") && !s.starts_with("/System/Volumes/"))
        || s.starts_with("/bin/")
        || s.starts_with("/sbin/")
        || (s.starts_with("/usr/") && !s.starts_with("/usr/local/"))
}

fn sealed_system_sign() -> SignInfo {
    SignInfo {
        status: SignStatus::Valid,
        signer: Some("Software Signing".into()),
        team_id: None,
        is_platform: true,
        notarized: None,
        detail: None,
    }
}

/// Operating-system binary locations (used for masquerading checks and kill protection).
pub(crate) fn is_system_path(p: &Path) -> bool {
    let s = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    if cfg!(target_os = "windows") {
        return s.contains(":/windows/");
    }
    if cfg!(target_os = "macos") {
        return sealed_system_path(p) || s.starts_with("/library/apple/");
    }
    ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/", "/usr/libexec/", "/lib64/"]
        .iter()
        .any(|d| s.starts_with(d))
}

/// Code signatures for many binaries at once: cached per path (size + mtime), checked in
/// parallel. Waits at most `budget` for uncached ones; those still running are returned as
/// `None` and land in the cache for the next call.
pub(crate) fn signatures(paths: &[PathBuf], budget: Duration) -> HashMap<PathBuf, Option<SignInfo>> {
    let mut out = HashMap::new();
    let mut missing: Vec<(PathBuf, Stamp)> = Vec::new();
    {
        let cache = SIG_CACHE.lock();
        for p in paths {
            if sealed_system_path(p) {
                out.insert(p.clone(), Some(sealed_system_sign()));
                continue;
            }
            match stamp(p) {
                None => {
                    out.insert(p.clone(), None);
                }
                Some(st) => match cache.get(p) {
                    Some((s, v)) if *s == st => {
                        out.insert(p.clone(), v.clone());
                    }
                    _ => missing.push((p.clone(), st)),
                },
            }
        }
    }
    if missing.is_empty() {
        return out;
    }
    let todo: Vec<(PathBuf, Stamp)> = {
        let mut f = SIG_IN_FLIGHT.lock();
        missing.iter().filter(|(p, _)| f.insert(p.clone())).cloned().collect()
    };
    if !todo.is_empty() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            // codesign is mostly waiting on I/O: use more workers than cores.
            let run = || {
                todo.par_iter().for_each(|(p, st)| {
                    let v = relax_strict(p, crate::signature::check(p));
                    SIG_CACHE.lock().insert(p.clone(), (*st, v));
                    SIG_IN_FLIGHT.lock().remove(p);
                })
            };
            match rayon::ThreadPoolBuilder::new().num_threads(16).build() {
                Ok(pool) => pool.install(run),
                Err(_) => run(),
            }
            let _ = tx.send(());
        });
        let _ = rx.recv_timeout(budget);
    }
    let cache = SIG_CACHE.lock();
    for (p, st) in missing {
        let v = cache.get(&p).filter(|(s, _)| *s == st).and_then(|(_, v)| v.clone());
        out.insert(p, v);
    }
    out
}

/// `codesign --strict` also rejects some bundle layouts (e.g. a symlink pointing outside the
/// bundle, obsolete resource envelopes in Apple grafts) although the code and sealed
/// resources are intact. Such binaries pass the
/// regular verification and are treated as validly signed.
fn relax_strict(path: &Path, info: Option<SignInfo>) -> Option<SignInfo> {
    #[cfg(target_os = "macos")]
    if let Some(mut i) = info {
        if i.status == SignStatus::Invalid {
            if let Some(p) = path.to_str() {
                if let Some((0, _, _)) =
                    crate::util::run_cmd("/usr/bin/codesign", &["--verify", "--no-strict", p], Duration::from_secs(20))
                {
                    i.status = SignStatus::Valid;
                    i.detail = None;
                }
            }
        }
        // OS components shipped outside the sealed volume (cryptexes, MobileAsset grafts).
        if i.status == SignStatus::Valid && i.signer.as_deref() == Some("macOS Software Signing") {
            i.is_platform = true;
        }
        return Some(i);
    }
    let _ = path;
    info
}

/// (sha256, md5) of the binaries, cached; skips sealed system binaries and files over `max`.
fn hashes(paths: &[PathBuf], max: u64) -> HashMap<PathBuf, (String, String)> {
    paths
        .par_iter()
        .filter(|p| !sealed_system_path(p))
        .filter_map(|p| {
            let st = stamp(p)?;
            if st.0 > max {
                return None;
            }
            if let Some((s, v)) = HASH_CACHE.lock().get(p) {
                if *s == st {
                    return v.clone().map(|h| (p.clone(), h));
                }
            }
            let v = hash_file(p);
            HASH_CACHE.lock().insert(p.clone(), (st, v.clone()));
            v.map(|h| (p.clone(), h))
        })
        .collect()
}

fn hash_file(path: &Path) -> Option<(String, String)> {
    use md5::{Digest as _, Md5};
    use sha2::Sha256;
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut sha = Sha256::new();
    let mut md = Md5::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        md.update(&buf[..n]);
    }
    Some((hex::encode(sha.finalize()), hex::encode(md.finalize())))
}

// ---------------------------------------------------------------------------------------------
// Developer-toolchain and location heuristics
// ---------------------------------------------------------------------------------------------

/// Binaries from package managers, language toolchains and local build output: commonly
/// ad-hoc signed (or unsigned) by design, so signature-based findings are not raised for them.
pub(crate) fn is_dev_path(p: &Path) -> bool {
    let s = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "/opt/homebrew/",
        "/usr/local/cellar/",
        "/usr/local/homebrew/",
        "/usr/local/opt/",
        "/usr/local/bin/",
        "/opt/local/",
        "/nix/store/",
        "/applications/xcode",
    ];
    const PARTS: &[&str] = &[
        "/.cargo/",
        "/.rustup/",
        "/node_modules/",
        "/.nvm/",
        "/.npm/",
        "/.volta/",
        "/.bun/",
        "/.deno/",
        "/.pyenv/",
        "/.rbenv/",
        "/.sdkman/",
        "/.gradle/",
        "/.m2/",
        "/deriveddata/",
        "/target/debug/",
        "/target/release/",
        "/go-build",
        "/go/bin/",
        "/go/pkg/",
        "/.local/bin/",
        "/.local/share/",
        "/.vscode/",
        "/.vscode-server/",
        "/.cursor/",
        "/.orbstack/",
        "/library/developer/",
        "/.conda/",
        "/miniconda",
        "/anaconda",
        "/.venv/",
        "/venv/",
        "/site-packages/",
        "/.dotnet/",
        "/.jenv/",
        "/.asdf/",
        "/.local/share/mise/",
        "/.pub-cache/",
        "/flutter/bin/",
        "/android/sdk/",
        "/.android/",
        "/library/android/sdk/",
        "/caskroom/",
        "/.claude/",
        "/.codex/",
    ];
    PREFIXES.iter().any(|x| s.starts_with(x)) || PARTS.iter().any(|x| s.contains(x))
}

/// Dot-directories that are normal homes of tools, not hiding places.
const KNOWN_DOT_DIRS: &[&str] = &[
    ".cargo",
    ".rustup",
    ".nvm",
    ".npm",
    ".volta",
    ".bun",
    ".deno",
    ".pyenv",
    ".rbenv",
    ".sdkman",
    ".gradle",
    ".m2",
    ".local",
    ".config",
    ".cache",
    ".vscode",
    ".vscode-server",
    ".cursor",
    ".orbstack",
    ".docker",
    ".conda",
    ".venv",
    ".dotnet",
    ".asdf",
    ".pub-cache",
    ".jenv",
    ".claude",
    ".codex",
    ".git",
    ".oh-my-zsh",
    ".nix-profile",
    ".android",
    ".ollama",
    ".lmstudio",
    ".colima",
    ".kube",
    ".minikube",
    ".vagrant.d",
    ".tmux",
    ".zinit",
];

#[derive(Debug, PartialEq)]
enum Location {
    Temp,
    Downloads,
    Shared,
    Hidden,
}

/// Executable in a temp, Downloads, shared or hidden folder (where installed software does not live).
pub(crate) fn untrusted_location(exe: &Path) -> bool {
    risky_location(exe, crate::paths::downloads().as_deref()).is_some()
}

fn risky_location(exe: &Path, downloads: Option<&Path>) -> Option<Location> {
    let s = exe.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    // Gatekeeper App Translocation runs quarantined apps from a random read-only path.
    if s.contains("/apptranslocation/") {
        return None;
    }
    let temp = [
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/private/var/tmp/",
        "/dev/shm/",
        "/appdata/local/temp/",
        "/windows/temp/",
    ]
    .iter()
    .any(|d| s.starts_with(d) || s.contains(d))
        || ((s.starts_with("/var/folders/") || s.starts_with("/private/var/folders/"))
            && s.split('/').any(|c| c == "t"));
    if temp {
        return Some(Location::Temp);
    }
    if let Some(dl) = downloads {
        if exe.starts_with(dl) {
            return Some(Location::Downloads);
        }
    }
    if s.starts_with("/users/shared/") {
        return Some(Location::Shared);
    }
    let hidden = exe
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .any(|c| c.starts_with('.') && c.len() > 1 && c != ".." && !KNOWN_DOT_DIRS.contains(&c));
    if hidden {
        return Some(Location::Hidden);
    }
    None
}

static MINER_MARKERS: once_cell::sync::Lazy<Vec<String>> = once_cell::sync::Lazy::new(|| {
    vec![
        hidden!("xmrig"),
        hidden!("minerd"),
        hidden!("cpuminer"),
        hidden!("stratum+tcp://"),
        hidden!("stratum+ssl://"),
        hidden!("stratum2+tcp://"),
        hidden!("cryptonight"),
        hidden!("randomx"),
        hidden!("--donate-level"),
        hidden!("nicehash"),
        hidden!("ethminer"),
        hidden!("nbminer"),
        hidden!("t-rex"),
        hidden!("phoenixminer"),
        hidden!("lolminer"),
    ]
});

/// Names of core OS processes that malware likes to borrow.
const SYSTEM_NAMES: &[&str] = &[
    "kernel_task",
    "launchd",
    "WindowServer",
    "loginwindow",
    "Finder",
    "Dock",
    "SystemUIServer",
    "mds",
    "mds_stores",
    "mdworker",
    "syslogd",
    "cfprefsd",
    "coreaudiod",
    "securityd",
    "trustd",
    "opendirectoryd",
    "configd",
    "notifyd",
    "distnoted",
    "fseventsd",
    "kextd",
    "powerd",
    "logd",
    "sshd",
    "cron",
    "systemd",
    "init",
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
    "explorer.exe",
    "wininit.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "dwm.exe",
];

struct Facts<'a> {
    name: &'a str,
    cmdline: &'a str,
    exe: Option<&'a Path>,
    exe_missing: bool,
    cpu: f32,
    sign: Option<&'a SignInfo>,
    malware: Option<&'a str>,
    downloads: Option<&'a Path>,
}

fn analyze(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    let dev = f.exe.is_some_and(is_dev_path);

    if let Some(m) = f.malware {
        out.push(finding("Known-Malware-Process", &[("name", &m)], 100));
    }

    if let Some(exe) = f.exe {
        let path = exe.display();
        if f.exe_missing {
            // Updates (apps, Homebrew) replace binaries under running processes; keep it low there.
            let s = exe.to_string_lossy();
            let benign = dev
                || is_system_path(exe)
                || s.starts_with("/Applications/")
                || s.contains("/Applications/")
                || s.contains("Program Files");
            out.push(finding("Deleted-Binary", &[("path", &path)], if benign { 5 } else { 35 }));
        }
        if !dev && !f.sign.is_some_and(|s| s.is_platform) {
            match risky_location(exe, f.downloads) {
                Some(Location::Temp) => out.push(finding("Temp-Process", &[("path", &path)], 25)),
                Some(Location::Downloads) => out.push(finding("Downloads-Process", &[("path", &path)], 15)),
                Some(Location::Shared) => out.push(finding("Shared-Folder-Process", &[("path", &path)], 20)),
                Some(Location::Hidden) => out.push(finding("Hidden-Folder-Process", &[("path", &path)], 20)),
                None => {}
            }
        }
        if SYSTEM_NAMES.iter().any(|n| n.eq_ignore_ascii_case(f.name))
            && !is_system_path(exe)
            && !f.sign.is_some_and(|s| s.is_platform)
        {
            out.push(finding("Masquerading-Process", &[("name", &f.name), ("path", &path)], 70));
        }
    }

    if let Some(sig) = f.sign {
        match sig.status {
            SignStatus::Unsigned if !dev => out.push(finding("Unsigned-Process", &[], 25)),
            SignStatus::AdHoc if !dev => out.push(finding("AdHoc-Process", &[], 15)),
            SignStatus::Untrusted if !dev => out.push(finding("Untrusted-Process", &[], 20)),
            SignStatus::Invalid => out.push(finding("Invalid-Signature-Process", &[], if dev { 5 } else { 35 })),
            SignStatus::Revoked => out.push(finding("Revoked-Signature-Process", &[], 70)),
            _ => {}
        }
    }

    let hay = format!("{} {}", f.name, f.cmdline).to_ascii_lowercase();
    if let Some(m) = MINER_MARKERS.iter().find(|m| hay.contains(m.as_str())) {
        out.push(finding("Miner-Indicator", &[("marker", m)], 70));
    } else if f.cpu > 80.0
        && !dev
        && f.sign.is_some_and(|s| {
            matches!(s.status, SignStatus::Unsigned | SignStatus::AdHoc | SignStatus::Invalid | SignStatus::Untrusted)
        })
    {
        out.push(finding("High-CPU-Unsigned", &[("cpu", &format!("{:.0}", f.cpu))], 25));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------------

fn refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet)
        .with_user(UpdateKind::OnlyIfNotSet)
}

fn exe_of(p: &sysinfo::Process) -> Option<PathBuf> {
    p.exe().filter(|e| !e.as_os_str().is_empty()).map(|e| {
        // Linux reports "/path (deleted)" for unlinked binaries.
        let s = e.to_string_lossy();
        match s.strip_suffix(" (deleted)") {
            Some(base) => PathBuf::from(base),
            None => e.to_path_buf(),
        }
    })
}

fn exe_missing(p: &Path) -> bool {
    matches!(std::fs::symlink_metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// List processes. Signature checks are cached per binary path; must finish in a few seconds.
pub fn list(engine: Option<&Engine>) -> Vec<ProcessInfo> {
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind());

    let mut exes: Vec<PathBuf> =
        sys.processes().values().filter_map(exe_of).collect::<HashSet<_>>().into_iter().collect();
    exes.sort();

    // Signatures, hashes and socket counts run while the CPU usage is being sampled.
    let (sigs, hashes, conns) = std::thread::scope(|s| {
        let sig_h = s.spawn(|| signatures(&exes, SIGNATURE_BUDGET));
        let hash_h = s.spawn(|| match engine {
            Some(e) if !e.hashdb.is_empty() => hashes(&exes, e.config.max_bytes()),
            _ => HashMap::new(),
        });
        let conn_h = s.spawn(crate::network::connection_counts);
        std::thread::sleep(CPU_SAMPLE);
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind());
        (sig_h.join().unwrap_or_default(), hash_h.join().unwrap_or_default(), conn_h.join().unwrap_or_default())
    });

    let users = Users::new_with_refreshed_list();
    let downloads = crate::paths::downloads();
    let me = std::process::id();
    let mut out = Vec::with_capacity(sys.processes().len());
    for (pid, p) in sys.processes() {
        if p.thread_kind() == Some(sysinfo::ThreadKind::Userland) {
            continue; // Linux threads are listed as tasks
        }
        let pid = pid.as_u32();
        let exe = exe_of(p);
        let name = p.name().to_string_lossy().into_owned();
        let mut cmdline = p.cmd().iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" ");
        if cmdline.len() > 4096 {
            let mut cut = 4096;
            while !cmdline.is_char_boundary(cut) {
                cut -= 1;
            }
            cmdline.truncate(cut);
        }
        let sign = exe.as_ref().and_then(|e| sigs.get(e).cloned().flatten());
        let malware = exe
            .as_ref()
            .and_then(|e| hashes.get(e))
            .and_then(|(sha, md)| engine.and_then(|en| en.hashdb.lookup(sha, md)));
        let findings = if pid == me {
            Vec::new()
        } else {
            analyze(&Facts {
                name: &name,
                cmdline: &cmdline,
                exe: exe.as_deref(),
                exe_missing: exe.as_deref().is_some_and(exe_missing),
                cpu: p.cpu_usage(),
                sign: sign.as_ref(),
                malware,
                downloads: downloads.as_deref(),
            })
        };
        let score = crate::aggregate_score(&findings);
        out.push(ProcessInfo {
            pid,
            ppid: p.parent().map(|x| x.as_u32()),
            name,
            exe: exe.map(|e| e.to_string_lossy().into_owned()),
            cmdline,
            user: p.user_id().and_then(|u| users.get_user_by_id(u)).map(|u| u.name().to_string()),
            cpu: p.cpu_usage(),
            memory_bytes: p.memory(),
            started_at: Some(p.start_time())
                .filter(|t| *t > 0)
                .and_then(|t| chrono::DateTime::from_timestamp(t as i64, 0))
                .map(|d| d.with_timezone(&chrono::Local).to_rfc3339_opts(chrono::SecondsFormat::Secs, false)),
            signature: sign,
            connections: conns.get(&pid).copied().unwrap_or(0),
            suspended: p.status() == ProcessStatus::Stop,
            findings,
            score,
            verdict: Verdict::from_score(score),
        });
    }
    out.sort_by(|a, b| {
        b.verdict
            .cmp(&a.verdict)
            .then(b.score.cmp(&a.score))
            .then(b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal))
            .then(a.pid.cmp(&b.pid))
    });
    out
}

/// Looks the process up and refuses PIDs that must never be signalled.
fn target(pid: u32, protect_system: bool) -> anyhow::Result<System> {
    if pid <= 1 {
        anyhow::bail!(tr!("process.err.protected_pid", pid = pid));
    }
    if pid == std::process::id() {
        anyhow::bail!(tr!("process.err.self"));
    }
    let mut sys = System::new();
    let p = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[p]),
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
    );
    let Some(proc_) = sys.process(p) else { anyhow::bail!(tr!("process.err.not_found", pid = pid)) };
    if protect_system {
        let name = proc_.name().to_string_lossy().into_owned();
        match exe_of(proc_) {
            Some(exe) => {
                let platform = is_system_path(&exe)
                    || signatures(std::slice::from_ref(&exe), Duration::from_secs(20))
                        .get(&exe)
                        .cloned()
                        .flatten()
                        .is_some_and(|s| s.is_platform);
                if platform {
                    anyhow::bail!(tr!("process.err.system_process", name = name));
                }
            }
            // Path not readable → usually a process of another user / the system.
            None => anyhow::bail!(tr!("process.err.system_process", name = name)),
        }
    }
    Ok(sys)
}

fn send(pid: u32, signal: Signal, protect_system: bool) -> anyhow::Result<()> {
    let sys = target(pid, protect_system)?;
    let p = sys.process(Pid::from_u32(pid)).ok_or_else(|| anyhow::anyhow!(tr!("process.err.not_found", pid = pid)))?;
    let name = p.name().to_string_lossy().into_owned();
    match p.kill_with(signal) {
        Some(true) => Ok(()),
        Some(false) => anyhow::bail!(tr!("process.err.signal_failed", name = name, pid = pid)),
        None => anyhow::bail!(tr!("process.err.unsupported")),
    }
}

#[cfg(not(windows))]
pub fn suspend(pid: u32) -> anyhow::Result<()> {
    send(pid, Signal::Stop, true)
}

#[cfg(not(windows))]
pub fn resume(pid: u32) -> anyhow::Result<()> {
    send(pid, Signal::Continue, false)
}

#[cfg(windows)]
pub fn suspend(pid: u32) -> anyhow::Result<()> {
    target(pid, true)?;
    win::set_suspended(pid, true)
}

#[cfg(windows)]
pub fn resume(pid: u32) -> anyhow::Result<()> {
    target(pid, false)?;
    win::set_suspended(pid, false)
}

/// Windows has no SIGSTOP: ntdll can freeze and thaw a whole process.
#[cfg(windows)]
mod win {
    use crate::tr;
    type Handle = *mut core::ffi::c_void;
    const PROCESS_SUSPEND_RESUME: u32 = 0x0800;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(h: Handle) -> i32;
        fn NtResumeProcess(h: Handle) -> i32;
    }

    pub fn set_suspended(pid: u32, on: bool) -> anyhow::Result<()> {
        // SAFETY: plain Win32 calls; the handle is checked before use and closed exactly once.
        let status = unsafe {
            let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if h.is_null() {
                anyhow::bail!(tr!("process.err.signal_failed", name = "", pid = pid));
            }
            let st = if on { NtSuspendProcess(h) } else { NtResumeProcess(h) };
            CloseHandle(h);
            st
        };
        if status < 0 {
            anyhow::bail!(tr!("process.err.signal_failed", name = "", pid = pid));
        }
        Ok(())
    }
}

/// Fails when `pid` no longer belongs to the program the user was looking at: process IDs are
/// reused, and acting on a stale row would hit an unrelated program.
pub fn verify_identity(pid: u32, name: &str) -> anyhow::Result<()> {
    let mut sys = System::new();
    let p = Pid::from_u32(pid);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[p]), true, ProcessRefreshKind::nothing());
    let Some(now) = sys.process(p) else { anyhow::bail!(tr!("process.err.not_found", pid = pid)) };
    let now = now.name().to_string_lossy();
    // The kernel may cut names (15 characters on Linux), so compare the shorter length.
    let n = now.chars().count().min(name.chars().count());
    if n == 0 || !now.chars().take(n).eq(name.chars().take(n)) {
        anyhow::bail!(tr!("process.err.changed", pid = pid, name = now));
    }
    Ok(())
}

pub fn kill(pid: u32) -> anyhow::Result<()> {
    let sys = target(pid, true)?;
    let p = sys.process(Pid::from_u32(pid)).ok_or_else(|| anyhow::anyhow!(tr!("process.err.not_found", pid = pid)))?;
    let name = p.name().to_string_lossy().into_owned();
    // Graceful SIGTERM where supported (Unix); Windows only offers TerminateProcess.
    let r = p.kill_with(Signal::Term).or_else(|| p.kill_with(Signal::Kill));
    match r {
        Some(true) => Ok(()),
        Some(false) => anyhow::bail!(tr!("process.err.signal_failed", name = name, pid = pid)),
        None => anyhow::bail!(tr!("process.err.unsupported")),
    }
}

/// Executable path of a running process (to scan it with the file engine).
pub fn exe_path(pid: u32) -> Option<std::path::PathBuf> {
    // The kernel's own record is absolute even when the program was started as "./name".
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; 4096];
        // SAFETY: buf is a valid writable buffer of the given size; proc_pidpath writes at most that many bytes.
        let n = unsafe { libc::proc_pidpath(pid as libc::c_int, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n > 0 {
            buf.truncate(n as usize);
            let p = std::path::PathBuf::from(String::from_utf8_lossy(&buf).into_owned());
            if !exe_missing(&p) {
                return Some(p);
            }
        }
    }
    let mut sys = System::new();
    let p = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[p]),
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
    );
    sys.process(p).and_then(exe_of).filter(|e| !exe_missing(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts<'a>(name: &'a str, exe: &'a Path, sign: Option<&'a SignInfo>) -> Facts<'a> {
        Facts {
            name,
            cmdline: "",
            exe: Some(exe),
            exe_missing: false,
            cpu: 1.0,
            sign,
            malware: None,
            downloads: Some(Path::new("/Users/u/Downloads")),
        }
    }

    fn sig(status: SignStatus) -> SignInfo {
        SignInfo { status, signer: None, team_id: None, is_platform: false, notarized: None, detail: None }
    }

    #[test]
    fn dev_tools_are_not_flagged() {
        let adhoc = sig(SignStatus::AdHoc);
        for p in [
            "/Users/u/.cargo/bin/cargo",
            "/opt/homebrew/bin/node",
            "/Users/u/proj/target/debug/app",
            "/Users/u/proj/node_modules/.bin/esbuild",
            "/Users/u/.rustup/toolchains/x/bin/rustc",
        ] {
            let f = analyze(&facts("x", Path::new(p), Some(&adhoc)));
            assert!(f.is_empty(), "{p}: {f:?}");
        }
        let mut hot = facts("rustc", Path::new("/Users/u/.rustup/toolchains/x/bin/rustc"), Some(&adhoc));
        hot.cpu = 400.0;
        assert!(analyze(&hot).is_empty());
    }

    #[test]
    fn suspicious_traits_are_flagged() {
        let unsigned = sig(SignStatus::Unsigned);
        let f = analyze(&facts("upd", Path::new("/private/tmp/.x/upd"), Some(&unsigned)));
        assert!(f.iter().any(|x| x.name == "Temp-Process"));
        assert!(crate::aggregate_score(&f) >= crate::SUSPICIOUS_THRESHOLD);
        let f = analyze(&facts("launchd", Path::new("/Users/u/Library/launchd"), Some(&unsigned)));
        assert!(f.iter().any(|x| x.name == "Masquerading-Process"));
        assert_eq!(Verdict::from_score(crate::aggregate_score(&f)), Verdict::Malicious);
        let mut m = facts("helper", Path::new("/Users/u/Library/helper"), None);
        m.cmdline = "helper -o stratum+tcp://pool:3333";
        assert!(analyze(&m).iter().any(|x| x.name == "Miner-Indicator"));
        let f = analyze(&facts("x", Path::new("/Users/u/Downloads/x"), None));
        assert!(f.iter().any(|x| x.name == "Downloads-Process"));
        let f = analyze(&facts("x", Path::new("/Users/u/.hidden/x"), None));
        assert!(f.iter().any(|x| x.name == "Hidden-Folder-Process"));
        assert!(
            analyze(&facts("Finder", Path::new("/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"), None))
                .is_empty()
                || !cfg!(target_os = "macos")
        );
        assert_eq!(
            risky_location(
                Path::new("/private/var/folders/ab/xyz/T/AppTranslocation/1/d/A.app/Contents/MacOS/A"),
                None
            ),
            None
        );
        assert_eq!(risky_location(Path::new("/private/var/folders/ab/xyz/T/payload"), None), Some(Location::Temp));
    }

    #[test]
    fn refuses_protected_pids() {
        assert!(suspend(0).is_err());
        assert!(kill(1).is_err());
        assert!(kill(std::process::id()).is_err());
    }
}
