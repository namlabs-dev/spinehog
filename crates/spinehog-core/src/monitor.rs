//! Real-time protection (runs inside the background service).
//! - Watches the file system (FSEvents / inotify / ReadDirectoryChangesW via the `notify` crate).
//! - Waits until a file is fully written (stable size), then scans it; quarantines it when "Malicious".
//! - Periodically compares persistence items with the baseline and alerts on new ones.
//!
//! Limitation (honestly): this is user-mode monitoring that detects RIGHT AFTER a file is
//! written; it cannot block opening a file the way a kernel driver (Windows minifilter) or
//! Endpoint Security (macOS, requires an Apple-granted entitlement) can.

use crate::paths::AppPaths;
use crate::scanner::Engine;
use crate::{datashield, history, persistence, quarantine, ransomware, tr, Verdict};
use notify::{EventKind, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentStatus {
    pub pid: u32,
    pub version: String,
    pub started_at: String,
    pub heartbeat: String,
    #[serde(default)]
    pub heartbeat_unix: u64,
    pub watching: Vec<String>,
    pub files_checked: u64,
    pub threats: u64,
    pub persistence_items: usize,
    #[serde(default)]
    pub running: bool,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn status(paths: &AppPaths) -> AgentStatus {
    let mut s: AgentStatus =
        std::fs::read(&paths.agent_status).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    s.running = s.heartbeat_unix > 0 && unix_now().saturating_sub(s.heartbeat_unix) < 20;
    s
}

fn stop_file(paths: &AppPaths) -> PathBuf {
    paths.data.join("agent.stop")
}

/// Ask the background service to stop (it checks every second and exits with code 0).
pub fn request_stop(paths: &AppPaths) {
    let _ = std::fs::write(stop_file(paths), b"stop");
}

/// Longest time spent collecting events before the rest of the loop runs again. A program that writes
/// without pause (a log, a build) must not delay scanning, the heartbeat or the stop request.
const DRAIN_BUDGET: Duration = Duration::from_millis(500);
/// A file that keeps growing is scanned anyway after this time.
const MAX_WAIT: Duration = Duration::from_secs(60);
/// Files scanned per round, so that one huge copy does not block the other duties.
const MAX_BATCH: usize = 200;
/// The main loop is considered stuck (protection reported as off) after this time without progress.
const STUCK_AFTER: Duration = Duration::from_secs(180);

const PARTIAL_EXT: &[&str] = &["crdownload", "download", "part", "partial", "tmp", "opdownload", "swp"];

fn notify_user(title: &str, body: &str) {
    let _ = notify_rust::Notification::new().summary(title).body(body).appname("Spinehog").show();
}

pub fn run_agent(paths: AppPaths, stop: &AtomicBool) -> anyhow::Result<()> {
    // One agent at a time. An older one may still be shutting down, so give it a moment.
    let lock_file = paths.data.join("agent.lock");
    let mut tries = 0;
    let _lock = loop {
        match crate::util::instance_lock(&lock_file) {
            crate::util::InstanceLock::Held(f) => break f,
            crate::util::InstanceLock::Busy if tries < 40 && !stop.load(Ordering::Relaxed) => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(500));
            }
            crate::util::InstanceLock::Busy => return Ok(()),
        }
    };
    let _ = std::fs::remove_file(stop_file(&paths));
    #[cfg(target_os = "macos")]
    {
        let _ = notify_rust::set_application("app.spinehog.desktop");
    }

    let mut engine = Engine::load(paths.clone());
    let mut config_mtime = mtime(&paths.config);
    let started_at = crate::util::now_rfc3339();
    let mut st = AgentStatus {
        pid: std::process::id(),
        version: crate::VERSION.into(),
        started_at: started_at.clone(),
        ..Default::default()
    };

    let (tx, rx) = mpsc::channel::<notify::Result<notify::Event>>();
    let mut watcher = notify::recommended_watcher(tx)?;
    let mut watched: Vec<PathBuf> = Vec::new();
    let mut aliases: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut guard = ransomware::Guard::new(&paths, &engine.config);
    let rewatch = |engine: &Engine,
                   guard: &Option<ransomware::Guard>,
                   watcher: &mut notify::RecommendedWatcher,
                   watched: &mut Vec<PathBuf>,
                   aliases: &mut Vec<(PathBuf, PathBuf)>| {
        for w in watched.drain(..) {
            let _ = watcher.unwatch(&w);
        }
        let mut dirs: Vec<PathBuf> = engine.config.watch_paths.clone();
        if let Some(g) = guard {
            dirs.extend(g.folders().iter().cloned());
        }
        dirs.sort();
        dirs.dedup();
        *aliases = resolved_folders(&dirs);
        // Drop folders already covered by a watched parent.
        let roots: Vec<PathBuf> =
            dirs.iter().filter(|d| !dirs.iter().any(|o| o != *d && d.starts_with(o))).cloned().collect();
        for p in roots {
            if p.exists() && watcher.watch(&p, RecursiveMode::Recursive).is_ok() {
                watched.push(p);
            }
        }
    };
    rewatch(&engine, &guard, &mut watcher, &mut watched, &mut aliases);
    st.watching = watched.iter().map(|p| p.display().to_string()).collect();
    history::record(&paths, "agent_started", &format!("pid {}", st.pid), &st.watching.join(", "));

    // path → (last change, size, first seen)
    let mut pending: HashMap<PathBuf, (Instant, u64, Instant)> = HashMap::new();
    let heartbeat = Heartbeat::start(&paths, &st);
    let mut wanted = existing_watch_paths(&engine.config);
    let mut last_persist = Instant::now() - Duration::from_secs(3600);
    let mut last_cfg_check = Instant::now();
    let mut last_guard_tick = Instant::now();
    let mut last_schedule_check = Instant::now() - Duration::from_secs(3600);
    let scheduled_running = std::sync::Arc::new(AtomicBool::new(false));
    // Detection data refresh: hash DB from MalwareBazaar (when an Auth-Key is set) and XProtect rules (updated by macOS).
    let mut last_defs_check = Instant::now() - Duration::from_secs(3600);
    let mut last_list_try: Option<Instant> = None;
    let defs_updating = std::sync::Arc::new(AtomicBool::new(false));
    let defs_updated = std::sync::Arc::new(AtomicBool::new(false));
    // Data Shield (uploads by untrusted programs, command-server connections).
    let mut data_guard = datashield::DataGuard::new();
    let mut last_data = Instant::now();
    // Disk images: scanned as soon as they are mounted.
    let mut last_volumes = Instant::now() - Duration::from_secs(60);
    let mut seen_volumes: HashSet<PathBuf> = HashSet::new();
    let mut volume_names: Vec<std::ffi::OsString> = Vec::new();

    let mut reload = false;
    loop {
        if stop.load(Ordering::Relaxed) || stop_file(&paths).exists() {
            break;
        }
        heartbeat.update(&st);
        // Collect events
        let drain_until = Instant::now() + DRAIN_BUDGET;
        while let Ok(ev) = rx.recv_timeout(drain_until.saturating_duration_since(Instant::now())) {
            let Ok(mut ev) = ev else { continue };
            for p in &mut ev.paths {
                if let Some(q) = as_configured(p, &aliases) {
                    *p = q;
                }
            }
            let changed = matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(_));
            if let Some(g) = guard.as_mut() {
                if changed || matches!(ev.kind, EventKind::Remove(_)) {
                    for p in &ev.paths {
                        if !g.covers(p) {
                            continue;
                        }
                        if let Some(inc) = g.on_change(p) {
                            st.threats += 1;
                            if engine.config.notifications {
                                notify_incident(&inc);
                            }
                        }
                    }
                }
            }
            if !changed {
                continue;
            }
            for p in ev.paths {
                if p.starts_with(&paths.data)
                    || is_partial_download(&p)
                    || ransomware::is_canary(&p)
                    || !engine.config.watch_paths.iter().any(|w| p.starts_with(w))
                {
                    continue;
                }
                let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                let now = Instant::now();
                let first = pending.get(&p).map(|v| v.2).unwrap_or(now);
                pending.insert(p, (now, size, first));
            }
            if pending.len() > 5000 || Instant::now() >= drain_until {
                break;
            }
        }

        // Process files that have "cooled down" (size unchanged for ≥ 1.5s)
        let ready: Vec<PathBuf> = pending
            .iter()
            .filter(|(p, (t, sz, first))| {
                first.elapsed() >= MAX_WAIT
                    || t.elapsed() >= Duration::from_millis(1500)
                        && std::fs::metadata(p).map(|m| m.len() == *sz).unwrap_or(true)
            })
            .map(|(p, _)| p.clone())
            .take(MAX_BATCH)
            .collect();
        for p in &ready {
            pending.remove(p);
        }
        // The file is still being written → refresh its timestamp
        for (p, (t, sz, _)) in pending.iter_mut() {
            if let Ok(m) = std::fs::metadata(p) {
                if m.len() != *sz {
                    *sz = m.len();
                    *t = Instant::now();
                }
            }
        }
        if !ready.is_empty() {
            // Pick up a new allowlist entry first ("restore and trust" writes it just before the file).
            if mtime(&paths.config) != config_mtime {
                config_mtime = mtime(&paths.config);
                engine.config = crate::config::Config::load(&paths);
                reload = true;
            }
            let mut sc = engine.new_scanner();
            for p in ready {
                if stop.load(Ordering::Relaxed) || stop_file(&paths).exists() {
                    break;
                }
                heartbeat.update(&st);
                if !p.is_file() {
                    continue;
                }
                let Some(rep) = engine.scan_file(&mut sc, &p, false) else { continue };
                st.files_checked += 1;
                if rep.verdict == Verdict::Clean {
                    continue;
                }
                st.threats += 1;
                let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let what = rep.headline();
                history::record(
                    &paths,
                    "detected",
                    &rep.path,
                    &tr!("monitor.detected_detail", verdict = rep.verdict.label(), what = what, score = rep.score),
                );
                if rep.verdict == Verdict::Malicious && engine.config.auto_quarantine {
                    match quarantine::quarantine(&paths, &p, &what) {
                        Ok(_) => {
                            if engine.config.notifications {
                                notify_user(
                                    &tr!("monitor.blocked_title"),
                                    &tr!("monitor.blocked_body", name = name, what = what),
                                );
                            }
                        }
                        Err(e) => {
                            history::record(&paths, "error", &rep.path, &tr!("monitor.quarantine_failed", error = e));
                            if engine.config.notifications {
                                notify_user(
                                    &tr!("monitor.malware_title"),
                                    &tr!("monitor.malware_body", name = name, what = what),
                                );
                            }
                        }
                    }
                } else if engine.config.notifications {
                    notify_user(
                        &tr!("monitor.file_title", verdict = rep.verdict.label()),
                        &tr!("monitor.file_body", name = name, what = what, score = rep.score),
                    );
                }
            }
        }

        // Persistence items
        if engine.config.watch_persistence && last_persist.elapsed() >= Duration::from_secs(45) {
            last_persist = Instant::now();
            let items = persistence::enumerate(Some(&engine));
            st.persistence_items = items.len();
            match persistence::load_baseline(&paths) {
                None => persistence::save_baseline(&paths, &items),
                Some(base) => {
                    // The baseline belongs to the user ("mark as known"): the agent only remembers what it already
                    // announced, so new items stay listed as new in the app until they are reviewed.
                    let announced = persistence::load_announced(&paths);
                    let new: Vec<_> = persistence::diff(&base, &items)
                        .into_iter()
                        .filter(|i| !announced.as_ref().is_some_and(|a| persistence::is_known(a, i)))
                        .collect();
                    for it in &new {
                        history::record(
                            &paths,
                            "persistence_new",
                            &it.location,
                            &tr!(
                                "monitor.persistence_detail",
                                kind = it.kind,
                                name = it.name,
                                verdict = it.verdict.label(),
                                score = it.score
                            ),
                        );
                        if engine.config.notifications {
                            let title = if it.verdict == Verdict::Clean {
                                tr!("monitor.persistence_new_title")
                            } else {
                                tr!("monitor.persistence_suspicious_title")
                            };
                            notify_user(&title, &format!("{} - {}", it.kind, it.name));
                        }
                    }
                    if !new.is_empty() {
                        persistence::save_announced(&paths, &items);
                    }
                }
            }
        }

        // Data Shield: sample per-process upload counters every 10 seconds.
        if engine.config.data_shield && last_data.elapsed() >= Duration::from_secs(10) {
            last_data = Instant::now();
            for a in data_guard.tick(&paths, &engine.config) {
                st.threats += 1;
                if engine.config.notifications {
                    let title = if a.level == "danger" { tr!("data.title_danger") } else { tr!("data.title_warning") };
                    notify_user(&title, &datashield::describe(&a));
                }
            }
        }

        // Newly mounted disk images (.dmg): scan their content, eject and quarantine when malicious.
        if engine.config.scan_disk_images && last_volumes.elapsed() >= Duration::from_secs(3) {
            last_volumes = Instant::now();
            let names = volume_list();
            if names != volume_names {
                volume_names = names;
                let images = disk_images();
                seen_volumes.retain(|m| images.contains_key(m));
                for (mount, image) in images {
                    if seen_volumes.insert(mount.clone()) {
                        let p2 = paths.clone();
                        std::thread::spawn(move || scan_disk_image(p2, mount, image));
                    }
                }
            }
        }

        // Reload configuration/rules (and the UI language) when they change
        if last_cfg_check.elapsed() >= Duration::from_secs(5) {
            last_cfg_check = Instant::now();
            let m = mtime(&paths.config);
            let now_wanted = existing_watch_paths(&engine.config);
            if m != config_mtime || reload || now_wanted != wanted {
                config_mtime = m;
                reload = false;
                engine = Engine::load(paths.clone());
                crate::i18n::set_lang(crate::i18n::Lang::resolve(&engine.config.language));
                guard = ransomware::Guard::new(&paths, &engine.config);
                rewatch(&engine, &guard, &mut watcher, &mut watched, &mut aliases);
                st.watching = watched.iter().map(|p| p.display().to_string()).collect();
                wanted = existing_watch_paths(&engine.config);
            }
        }

        // Keep per-process write counters fresh so ransomware can be attributed to a process.
        if let Some(g) = guard.as_mut() {
            if last_guard_tick.elapsed() >= Duration::from_secs(3) {
                last_guard_tick = Instant::now();
                g.tick();
            }
        }

        // Pick up new detection data without restarting the agent.
        if defs_updated.swap(false, Ordering::SeqCst) {
            engine.hashdb = crate::hashdb::HashDb::load(&paths);
        }
        if last_defs_check.elapsed() >= Duration::from_secs(600) {
            last_defs_check = Instant::now();
            engine.rules = crate::rules::load(&paths); // cheap when XProtect and user rules did not change
            if engine.config.auto_update_lists
                && last_list_try.is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(3600))
                && crate::network::blocklist_due(&paths)
            {
                last_list_try = Some(Instant::now());
                let (p2, key) = (paths.clone(), engine.config.abusech_auth_key.clone());
                std::thread::spawn(move || {
                    if let Err(e) = crate::network::update_blocklist(&p2, &key) {
                        eprintln!("Spinehog agent: {e:#}");
                    }
                });
            }
            if !defs_updating.load(Ordering::SeqCst) && hashdb_update_due(&paths, &engine.config) {
                defs_updating.store(true, Ordering::SeqCst);
                let (p2, key) = (paths.clone(), engine.config.abusech_auth_key.clone());
                let (busy, done) = (defs_updating.clone(), defs_updated.clone());
                std::thread::spawn(move || {
                    match crate::hashdb::update_from_malwarebazaar(&p2, &key) {
                        Ok(added) => {
                            history::record(
                                &p2,
                                "hashdb_updated",
                                "MalwareBazaar",
                                &tr!("monitor.hashdb_added", added = added),
                            );
                            done.store(true, Ordering::SeqCst);
                        }
                        Err(e) => history::record(&p2, "hashdb_update_failed", "MalwareBazaar", &e.to_string()),
                    }
                    busy.store(false, Ordering::SeqCst);
                });
            }
        }

        // Scheduled quick scan (runs in its own thread so real-time protection keeps going).
        if last_schedule_check.elapsed() >= Duration::from_secs(60) {
            last_schedule_check = Instant::now();
            if !scheduled_running.load(Ordering::SeqCst) && schedule_due(&paths, &engine.config) {
                scheduled_running.store(true, Ordering::SeqCst);
                let (p2, flag) = (paths.clone(), scheduled_running.clone());
                std::thread::spawn(move || {
                    run_scheduled_scan(p2);
                    flag.store(false, Ordering::SeqCst);
                });
            }
        }
    }

    let _ = std::fs::remove_file(stop_file(&paths));
    heartbeat.stop();
    st.heartbeat_unix = 0;
    if let Ok(v) = serde_json::to_vec_pretty(&st) {
        let _ = crate::util::write_atomic(&paths.agent_status, &v);
    }
    history::record(&paths, "agent_stopped", &format!("pid {}", st.pid), "");
    Ok(())
}

/// Folders with their real location, most specific first.
fn resolved_folders(dirs: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    let mut v: Vec<_> = dirs.iter().filter_map(|d| Some((d.canonicalize().ok()?, d.clone()))).collect();
    v.sort_by_key(|(real, _)| std::cmp::Reverse(real.components().count()));
    v
}

/// macOS reports changes with links resolved (`/private/var/…` for `/var/…`). Returns the path as the user
/// configured it, or `None` when it already has that form or is outside every folder.
fn as_configured(path: &Path, folders: &[(PathBuf, PathBuf)]) -> Option<PathBuf> {
    if folders.iter().any(|(_, configured)| path.starts_with(configured)) {
        return None;
    }
    folders.iter().find_map(|(real, configured)| {
        let rest = path.strip_prefix(real).ok()?;
        // `join` with an empty path would add a trailing separator.
        Some(if rest.as_os_str().is_empty() { configured.clone() } else { configured.join(rest) })
    })
}

/// Configured folders that exist right now. A folder created later (or a drive plugged in) gets watched too.
fn existing_watch_paths(cfg: &crate::config::Config) -> Vec<PathBuf> {
    cfg.watch_paths.iter().filter(|p| p.exists()).cloned().collect()
}

/// Writes the status file every few seconds from its own thread: a long scan is not "protection off".
struct Heartbeat {
    shared: std::sync::Arc<parking_lot::Mutex<(AgentStatus, Instant, bool)>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Heartbeat {
    fn start(paths: &AppPaths, st: &AgentStatus) -> Self {
        let shared = std::sync::Arc::new(parking_lot::Mutex::new((st.clone(), Instant::now(), false)));
        let (s, file) = (shared.clone(), paths.agent_status.clone());
        let thread = std::thread::spawn(move || {
            let mut last: Option<Instant> = None;
            loop {
                {
                    let g = s.lock();
                    if g.2 {
                        return;
                    }
                    if g.1.elapsed() < STUCK_AFTER && last.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
                        last = Some(Instant::now());
                        let mut st = g.0.clone();
                        st.heartbeat = crate::util::now_rfc3339();
                        st.heartbeat_unix = unix_now();
                        if let Ok(v) = serde_json::to_vec_pretty(&st) {
                            let _ = crate::util::write_atomic(&file, &v);
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        });
        Self { shared, thread: Some(thread) }
    }

    /// Called by the main loop: new figures, and proof that it is still running.
    fn update(&self, st: &AgentStatus) {
        let mut g = self.shared.lock();
        g.0 = st.clone();
        g.1 = Instant::now();
    }

    fn stop(mut self) {
        self.shared.lock().2 = true;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Entry names under /Volumes (cheap change detection before asking hdiutil).
fn volume_list() -> Vec<std::ffi::OsString> {
    let mut v: Vec<_> =
        std::fs::read_dir("/Volumes").map(|r| r.flatten().map(|e| e.file_name()).collect()).unwrap_or_default();
    v.sort();
    v
}

/// Mounted disk images: mount point → image file.
fn disk_images() -> HashMap<PathBuf, PathBuf> {
    #[cfg(target_os = "macos")]
    {
        if let Some((0, out, _)) = crate::util::run_cmd("/usr/bin/hdiutil", &["info"], Duration::from_secs(15)) {
            return parse_hdiutil_info(&out);
        }
    }
    HashMap::new()
}

/// `hdiutil info`: blocks with `image-path : …` followed by `/dev/diskNsM <tab> … <tab> /Volumes/X`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_hdiutil_info(text: &str) -> HashMap<PathBuf, PathBuf> {
    let mut out = HashMap::new();
    let mut image: Option<PathBuf> = None;
    for line in text.lines() {
        if line.starts_with("====") {
            image = None;
        } else if let Some(rest) = line.strip_prefix("image-path") {
            image = rest.split_once(':').map(|(_, p)| PathBuf::from(p.trim()));
        } else if line.starts_with("/dev/") {
            if let (Some(img), Some(mount)) = (image.as_ref(), line.split('\t').next_back()) {
                let mount = mount.trim();
                if mount.starts_with("/Volumes/") {
                    out.insert(PathBuf::from(mount), img.clone());
                }
            }
        }
    }
    out
}

fn scan_disk_image(paths: AppPaths, mount: PathBuf, image: PathBuf) {
    let engine = Engine::load(paths.clone());
    let cancel = AtomicBool::new(false);
    let summary = engine.run_scan(crate::scanner::ScanProfile::Custom(vec![mount.clone()]), &cancel, |_| {}, |_| {});
    let name = image.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let target = image.display().to_string();
    if let Some(bad) = summary.threats.iter().find(|r| r.verdict == Verdict::Malicious) {
        let what = bad.headline();
        #[cfg(target_os = "macos")]
        let _ = crate::util::run_cmd(
            "/usr/bin/hdiutil",
            &["detach", &mount.to_string_lossy(), "-force"],
            Duration::from_secs(30),
        );
        let quarantined =
            engine.config.auto_quarantine && image.exists() && quarantine::quarantine(&paths, &image, &what).is_ok();
        let detail = if quarantined {
            tr!("monitor.dmg_blocked_q", what = what)
        } else {
            tr!("monitor.dmg_blocked", what = what)
        };
        history::record(&paths, "detected", &target, &detail);
        if engine.config.notifications {
            notify_user(&tr!("monitor.dmg_title"), &format!("{name}: {detail}"));
        }
    } else if let Some(sus) = summary.threats.first() {
        let what = sus.headline();
        history::record(&paths, "detected", &target, &tr!("monitor.dmg_suspicious", what = what, file = sus.path));
        if engine.config.notifications {
            notify_user(&tr!("monitor.dmg_suspicious_title"), &format!("{name}: {what}"));
        }
    } else {
        history::record(&paths, "dmg_scanned", &target, &tr!("monitor.dmg_clean", files = summary.files_scanned));
    }
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn notify_incident(inc: &ransomware::Incident) {
    let suspended: Vec<String> =
        inc.suspects.iter().filter(|s| s.suspended).map(|s| format!("{} (pid {})", s.name, s.pid)).collect();
    if suspended.is_empty() {
        notify_user(&tr!("ransomware.alert_title_warn"), &tr!("ransomware.alert_body", reason = inc.reason));
    } else {
        notify_user(
            &tr!("ransomware.alert_title"),
            &tr!("ransomware.alert_suspended", reason = inc.reason, process = suspended.join(", ")),
        );
    }
}

#[derive(Serialize, Deserialize, Default)]
struct ScheduleState {
    last_run_unix: u64,
}

fn schedule_path(paths: &AppPaths) -> PathBuf {
    paths.data.join("schedule.json")
}

/// Whether the scheduled scan should run now: the configured interval has elapsed since the
/// last run and the local time is at or past the configured hour.
fn schedule_due(paths: &AppPaths, cfg: &crate::config::Config) -> bool {
    use chrono::Timelike;
    let interval = match cfg.scheduled_scan.as_str() {
        "daily" => 86_400,
        "weekly" => 7 * 86_400,
        _ => return false,
    };
    let last = std::fs::read(schedule_path(paths))
        .ok()
        .and_then(|b| serde_json::from_slice::<ScheduleState>(&b).ok())
        .unwrap_or_default()
        .last_run_unix;
    let hour_ok = chrono::Local::now().hour() >= u32::from(cfg.scheduled_hour.min(23));
    // One hour of slack so a daily scan does not drift later every day.
    hour_ok && unix_now().saturating_sub(last) + 3600 >= interval
}

/// How often the agent refreshes the hash database. MalwareBazaar's "recent" export covers the last
/// 48 hours, so refreshing well within that window keeps the local database gap-free.
pub const HASHDB_REFRESH_SECS: i64 = 6 * 3600;

/// Whether the hash database should be refreshed now (an Auth-Key is set and the last refresh is old).
/// Browsers write downloads under a temporary name first; the finished file is scanned after
/// the rename. A `.tmp` that already is a program gets scanned: malware runs from such names too.
fn is_partial_download(p: &Path) -> bool {
    if !PARTIAL_EXT.contains(&crate::filetype::ext_lower(p).as_str()) {
        return false;
    }
    if crate::filetype::ext_lower(p) != "tmp" {
        return true;
    }
    let mut head = [0u8; 512];
    let n = std::fs::File::open(p).and_then(|mut f| std::io::Read::read(&mut f, &mut head)).unwrap_or(0);
    !crate::filetype::detect(&head[..n], p).is_executable()
}

fn hashdb_update_due(paths: &AppPaths, cfg: &crate::config::Config) -> bool {
    if cfg.abusech_auth_key.trim().is_empty() {
        return false;
    }
    let last = crate::hashdb::read_meta(paths)
        .updated_at
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(&t).ok())
        .map(|t| t.timestamp());
    match last {
        Some(t) => chrono::Utc::now().timestamp() - t >= HASHDB_REFRESH_SECS,
        None => true,
    }
}

fn run_scheduled_scan(paths: AppPaths) {
    if let Ok(v) = serde_json::to_vec(&ScheduleState { last_run_unix: unix_now() }) {
        let _ = crate::util::write_atomic(&schedule_path(&paths), &v);
    }
    let engine = Engine::load(paths.clone());
    let cancel = AtomicBool::new(false);
    let summary = engine.run_scan(crate::scanner::ScanProfile::Quick, &cancel, |_| {}, |_| {});
    let mut quarantined = 0;
    if engine.config.auto_quarantine {
        for r in summary.threats.iter().filter(|r| r.verdict == Verdict::Malicious) {
            if quarantine::quarantine(&paths, Path::new(&r.path), &r.headline()).is_ok() {
                quarantined += 1;
            }
        }
    }
    history::record(
        &paths,
        "scheduled_scan",
        &tr!("monitor.scheduled_target"),
        &tr!(
            "monitor.scheduled_detail",
            files = summary.files_scanned,
            threats = summary.threats.len(),
            quarantined = quarantined
        ),
    );
    if engine.config.notifications && !summary.threats.is_empty() {
        notify_user(
            &tr!("monitor.scheduled_title"),
            &tr!(
                "monitor.scheduled_detail",
                files = summary.files_scanned,
                threats = summary.threats.len(),
                quarantined = quarantined
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn resolved_event_paths_match_linked_folders() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let (real, link) = (root.join("real"), root.join("link"));
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let folders = resolved_folders(std::slice::from_ref(&link));
        assert_eq!(as_configured(&real.join("a/b.txt"), &folders), Some(link.join("a/b.txt")));
        assert_eq!(as_configured(&real, &folders), Some(link.clone()));
        assert_eq!(as_configured(&link.join("b.txt"), &folders), None);
        assert_eq!(as_configured(&root.join("real2/b.txt"), &folders), None);
    }

    #[test]
    fn parses_hdiutil_info() {
        let t = "framework       : 600\n================================================\nimage-path      : /Users/u/Downloads/Setup Tool.dmg\nshadow-path     : <none>\n/dev/disk4\tGUID_partition_scheme\t\n/dev/disk4s1\t41504653-0000-11AA-AA11-00306543ECAC\t/Volumes/Setup Tool\n================================================\nimage-path      : /Users/u/x.dmg\n/dev/disk5\t\t\n";
        let m = parse_hdiutil_info(t);
        assert_eq!(m.len(), 1);
        assert_eq!(m.get(Path::new("/Volumes/Setup Tool")), Some(&PathBuf::from("/Users/u/Downloads/Setup Tool.dmg")));
    }
}
