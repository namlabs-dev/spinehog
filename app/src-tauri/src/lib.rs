//! Spinehog app backend: Tauri commands that call into spinehog-core.

use parking_lot::Mutex;
use serde::Serialize;
use spinehog_core::config::Config;
use spinehog_core::i18n::{self, Lang};
use spinehog_core::paths::AppPaths;
use spinehog_core::scanner::{Engine, FileReport, ScanProfile, ScanProgress, ScanSummary};
use spinehog_core::{
    hashdb, history, monitor, network, online, persistence, posture, privacy, processes, quarantine, ransomware,
    service, shredder, tr, util,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::ipc::Channel;
#[cfg(target_os = "android")]
use tauri::Manager;
use tauri::{AppHandle, State};

#[cfg(target_os = "android")]
mod android;
#[cfg(desktop)]
mod desktop;

type CmdResult<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    format!("{e:#}")
}

/// Run disk or system work off the main thread, so the window never freezes while it runs.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(err)
}

struct AppState {
    paths: AppPaths,
    cancel: Arc<AtomicBool>,
    scanning: Arc<AtomicBool>,
    last_persistence: Mutex<Vec<persistence::PersistenceItem>>,
    #[cfg(desktop)]
    tray_items: Mutex<Option<desktop::TrayItems>>,
}

impl AppState {
    fn new(paths: AppPaths) -> Self {
        i18n::set_lang(Lang::resolve(&Config::load(&paths).language));
        Self {
            paths,
            cancel: Arc::new(AtomicBool::new(false)),
            scanning: Arc::new(AtomicBool::new(false)),
            last_persistence: Mutex::new(vec![]),
            #[cfg(desktop)]
            tray_items: Mutex::new(None),
        }
    }
}

#[derive(Serialize, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ScanEvent {
    Progress(ScanProgress),
    Threat(FileReport),
    Done(ScanSummary),
}

#[derive(Serialize)]
struct Overview {
    version: String,
    protection: monitor::AgentStatus,
    service: service::ServiceStatus,
    rules: usize,
    rule_warnings: Vec<String>,
    hashes: usize,
    hashdb_updated: Option<String>,
    quarantined: usize,
    last_scan: Option<ScanSummary>,
    recent: Vec<history::Event>,
    data_dir: String,
    os: String,
    online_configured: bool,
    definitions: Definitions,
}

/// Where the detection data comes from and how fresh it is.
#[derive(Serialize)]
struct Definitions {
    builtin_rules: usize,
    user_rules: usize,
    xprotect_version: Option<String>,
    xprotect_rules: usize,
    total_rules: usize,
    hashes: usize,
    hashdb_updated: Option<String>,
    /// The background agent refreshes the hash database itself (needs an abuse.ch Auth-Key).
    auto_update: bool,
}

#[tauri::command]
async fn get_overview(state: State<'_, AppState>) -> CmdResult<Overview> {
    let paths = state.paths.clone();
    blocking(move || overview(&paths)).await
}

fn overview(p: &AppPaths) -> Overview {
    let rules = spinehog_core::rules::load(p);
    let meta = hashdb::read_meta(p);
    let cfg = Config::load(p);
    let hashes = hashdb::HashDb::load(p).len();
    let definitions = Definitions {
        builtin_rules: rules.info.builtin_rules,
        user_rules: rules.info.user_files,
        xprotect_version: rules.info.xprotect_version.clone(),
        xprotect_rules: rules.info.xprotect_rules,
        total_rules: rules.info.total_rules,
        hashes,
        hashdb_updated: meta.updated_at.clone(),
        auto_update: !cfg.abusech_auth_key.trim().is_empty(),
    };
    Overview {
        version: spinehog_core::VERSION.into(),
        protection: monitor::status(p),
        service: service::status(),
        rules: rules.info.total_rules,
        rule_warnings: rules.info.warnings.clone(),
        hashes,
        hashdb_updated: meta.updated_at,
        quarantined: quarantine::list(p).len(),
        last_scan: history::recent_scans(p, 1).into_iter().next(),
        recent: history::recent(p, 12),
        data_dir: p.data.display().to_string(),
        os: std::env::consts::OS.into(),
        online_configured: !cfg.virustotal_api_key.is_empty() || !cfg.abusech_auth_key.is_empty(),
        definitions,
    }
}

#[tauri::command]
async fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    profile: ScanProfile,
    on_event: Channel<ScanEvent>,
) -> CmdResult<ScanSummary> {
    if state.scanning.swap(true, Ordering::SeqCst) {
        return Err(tr!("app.err.scan_running"));
    }
    state.cancel.store(false, Ordering::SeqCst);
    #[cfg(target_os = "android")]
    android::before_scan(&app).await;
    let paths = state.paths.clone();
    let cancel = state.cancel.clone();
    let scanning = state.scanning.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        let engine = Engine::load(paths);
        let last = Mutex::new(Instant::now() - Duration::from_secs(1));
        let ch = on_event.clone();
        let summary = engine.run_scan(
            profile,
            &cancel,
            |p| {
                let mut l = last.lock();
                if l.elapsed() >= Duration::from_millis(120) {
                    *l = Instant::now();
                    let _ = ch.send(ScanEvent::Progress(p.clone()));
                }
            },
            |t| {
                let _ = ch.send(ScanEvent::Threat(t.clone()));
            },
        );
        let _ = on_event.send(ScanEvent::Done(summary.clone()));
        summary
    })
    .await;
    scanning.store(false, Ordering::SeqCst);
    #[cfg(target_os = "android")]
    android::after_scan(&app).await;
    let _ = app;
    res.map_err(err)
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) {
    state.cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
fn is_scanning(state: State<'_, AppState>) -> bool {
    state.scanning.load(Ordering::SeqCst)
}

#[derive(Serialize)]
struct PersistenceView {
    items: Vec<persistence::PersistenceItem>,
    new_ids: Vec<String>,
    has_baseline: bool,
}

#[tauri::command]
async fn list_persistence(state: State<'_, AppState>) -> CmdResult<PersistenceView> {
    let paths = state.paths.clone();
    let (items, new_ids, has_baseline) = tauri::async_runtime::spawn_blocking(move || {
        let engine = Engine::load(paths.clone());
        let items = persistence::enumerate(Some(&engine));
        let base = persistence::load_baseline(&paths);
        let new_ids: Vec<String> = match &base {
            Some(b) => persistence::diff(b, &items).into_iter().map(|i| i.id.clone()).collect(),
            None => vec![],
        };
        (items, new_ids, base.is_some())
    })
    .await
    .map_err(err)?;
    *state.last_persistence.lock() = items.clone();
    Ok(PersistenceView { items, new_ids, has_baseline })
}

/// Turn off a startup item found by the last check. Nothing is deleted; it can be turned on again.
#[tauri::command]
async fn disable_startup(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    let item = state.last_persistence.lock().iter().find(|i| i.id == id).cloned();
    let item = item.ok_or_else(|| tr!("app.err.scan_persistence_first"))?;
    let paths = state.paths.clone();
    blocking(move || persistence::control::disable(&paths, &item).map(|_| ()).map_err(err)).await?
}

#[tauri::command]
async fn enable_startup(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    let paths = state.paths.clone();
    blocking(move || persistence::control::enable(&paths, &id).map_err(err)).await?
}

#[tauri::command]
async fn list_disabled_startup(state: State<'_, AppState>) -> CmdResult<Vec<persistence::control::DisabledItem>> {
    let paths = state.paths.clone();
    blocking(move || persistence::control::list(&paths)).await
}

/// Mark the current list as "known" (the baseline used to detect new items).
#[tauri::command]
fn accept_persistence_baseline(state: State<'_, AppState>) -> CmdResult<()> {
    let items = state.last_persistence.lock().clone();
    if items.is_empty() {
        return Err(tr!("app.err.scan_persistence_first"));
    }
    persistence::save_baseline(&state.paths, &items);
    history::record(&state.paths, "baseline", "persistence", &tr!("app.history.baseline_items", count = items.len()));
    Ok(())
}

#[tauri::command]
async fn scan_single(state: State<'_, AppState>, path: String) -> CmdResult<Option<FileReport>> {
    let paths = state.paths.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let engine = Engine::load(paths);
        let mut sc = engine.new_scanner();
        engine.scan_file(&mut sc, Path::new(&path), false)
    })
    .await
    .map_err(err)
}

#[tauri::command]
async fn quarantine_file(
    state: State<'_, AppState>,
    path: String,
    detection: String,
) -> CmdResult<quarantine::QuarantineItem> {
    let paths = state.paths.clone();
    blocking(move || {
        let path = Path::new(&path);
        if spinehog_core::android::installed_app(path).is_some() {
            return Err(tr!("app.err.app_uninstall"));
        }
        quarantine::quarantine(&paths, path, &detection).map_err(err)
    })
    .await?
}

#[tauri::command]
async fn list_quarantine(state: State<'_, AppState>) -> CmdResult<Vec<quarantine::QuarantineItem>> {
    let paths = state.paths.clone();
    blocking(move || quarantine::list(&paths)).await
}

#[tauri::command]
async fn restore_quarantine(state: State<'_, AppState>, id: String, trust: bool) -> CmdResult<String> {
    let paths = state.paths.clone();
    blocking(move || quarantine::restore_with(&paths, &id, trust).map(|p| p.display().to_string()).map_err(err)).await?
}

#[tauri::command]
async fn delete_quarantine(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    let paths = state.paths.clone();
    blocking(move || quarantine::delete(&paths, &id).map_err(err)).await?
}

/// Trust a file (by SHA-256) so it is no longer reported.
#[tauri::command]
fn allow_file(state: State<'_, AppState>, sha256: String, path: String) -> CmdResult<()> {
    let mut cfg = Config::load(&state.paths);
    if !cfg.allowlist.contains(&sha256) {
        cfg.allowlist.push(sha256.clone());
        cfg.save(&state.paths).map_err(err)?;
    }
    history::record(&state.paths, "allowlisted", &path, &sha256);
    Ok(())
}

#[derive(Serialize)]
struct LookupView {
    sha256: String,
    results: Vec<online::OnlineResult>,
    errors: Vec<String>,
}

#[tauri::command]
async fn lookup_hash(state: State<'_, AppState>, target: String) -> CmdResult<LookupView> {
    let paths = state.paths.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let t = target.trim();
        let sha =
            if Path::new(t).is_file() { util::sha256_file(Path::new(t)).map_err(err)? } else { t.to_ascii_lowercase() };
        if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(tr!("app.err.need_sha256"));
        }
        let cfg = Config::load(&paths);
        if cfg.virustotal_api_key.is_empty() && cfg.abusech_auth_key.is_empty() {
            return Err(tr!("app.err.no_lookup_keys"));
        }
        let mut v = LookupView { sha256: sha.clone(), results: vec![], errors: vec![] };
        if !cfg.virustotal_api_key.is_empty() {
            match online::virustotal(&cfg.virustotal_api_key, &sha) {
                Ok(r) => v.results.push(r),
                Err(e) => v.errors.push(format!("VirusTotal: {e:#}")),
            }
        }
        if !cfg.abusech_auth_key.is_empty() {
            match online::malwarebazaar(&cfg.abusech_auth_key, &sha) {
                Ok(r) => v.results.push(r),
                Err(e) => v.errors.push(format!("MalwareBazaar: {e:#}")),
            }
        }
        history::record(&paths, "lookup", &sha, &tr!("app.history.lookup_sources", count = v.results.len()));
        Ok(v)
    })
    .await
    .map_err(err)?
}

#[tauri::command]
fn get_config(state: State<'_, AppState>) -> Config {
    Config::load(&state.paths)
}

#[tauri::command]
fn save_config(state: State<'_, AppState>, config: Config) -> CmdResult<()> {
    config.save(&state.paths).map_err(err)
}

#[tauri::command]
async fn update_db(state: State<'_, AppState>) -> CmdResult<String> {
    let paths = state.paths.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = Config::load(&paths);
        let added = hashdb::update_from_malwarebazaar(&paths, &cfg.abusech_auth_key).map_err(err)?;
        Ok(tr!("cli.hashes_added", added = added, total = hashdb::read_meta(&paths).count))
    })
    .await
    .map_err(err)?
}

#[tauri::command]
async fn import_hashes(state: State<'_, AppState>, path: String) -> CmdResult<String> {
    let paths = state.paths.clone();
    blocking(move || {
        let r = hashdb::import_file(&paths, Path::new(&path)).map_err(err)?;
        let mut msg = tr!("cli.hashes_added", added = r.added, total = hashdb::read_meta(&paths).count);
        if r.skipped_sha1 > 0 {
            msg = format!("{msg} {}", tr!("import.skipped_sha1", count = r.skipped_sha1));
        }
        Ok(msg)
    })
    .await?
}

#[tauri::command]
async fn history_events(state: State<'_, AppState>, limit: usize) -> CmdResult<Vec<history::Event>> {
    let paths = state.paths.clone();
    blocking(move || history::recent(&paths, limit)).await
}

#[tauri::command]
async fn history_scans(state: State<'_, AppState>, limit: usize) -> CmdResult<Vec<ScanSummary>> {
    let paths = state.paths.clone();
    blocking(move || history::recent_scans(&paths, limit)).await
}

/// Turn on real-time protection. Installs the background service; when that is impossible a
/// detached agent is started and the returned text says that it will not survive a restart.
#[tauri::command]
async fn start_protection(state: State<'_, AppState>) -> CmdResult<Option<String>> {
    let paths = state.paths.clone();
    blocking(move || {
        if monitor::status(&paths).running {
            return Ok(None);
        }
        let exe = service::stable_exe().map_err(err)?;
        if service::is_temporary_location(&exe) {
            return Err(tr!("err.temporary_location"));
        }
        // Prefer the login service, so protection survives quitting the app and restarting the computer.
        #[cfg(not(windows))]
        let note = match service::install(&exe, &["--agent"], &paths.data) {
            Ok(_) => return Ok(None),
            Err(e) => Some(tr!("app.protection_not_permanent", error = err(e))),
        };
        #[cfg(windows)]
        let note = None;
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("--agent")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000 | 0x0000_0008); // CREATE_NO_WINDOW | DETACHED_PROCESS
        }
        cmd.spawn().map_err(err)?;
        Ok(note)
    })
    .await?
}

#[tauri::command]
async fn stop_protection(state: State<'_, AppState>) -> CmdResult<()> {
    let paths = state.paths.clone();
    blocking(move || {
        if service::status().installed {
            service::uninstall().map_err(err)?;
        }
        monitor::request_stop(&paths);
        Ok(())
    })
    .await?
}

#[tauri::command]
fn data_alerts(state: State<'_, AppState>) -> Vec<spinehog_core::datashield::DataAlert> {
    spinehog_core::datashield::load_alerts(&state.paths)
}

#[tauri::command]
fn clear_data_alerts(state: State<'_, AppState>) {
    spinehog_core::datashield::clear_alerts(&state.paths);
}

/// Stop warning about one program's uploads (matched by its full path).
#[tauri::command]
fn trust_data_process(state: State<'_, AppState>, path: String) -> CmdResult<()> {
    let p = PathBuf::from(path.trim());
    if !p.is_absolute() {
        return Err(tr!("app.err.no_exe"));
    }
    let mut cfg = Config::load(&state.paths);
    if !cfg.data_shield_trusted.contains(&p) {
        cfg.data_shield_trusted.push(p.clone());
        cfg.save(&state.paths).map_err(err)?;
    }
    history::record(&state.paths, "data_trusted", &p.display().to_string(), "");
    Ok(())
}

#[tauri::command]
fn protection_status(state: State<'_, AppState>) -> monitor::AgentStatus {
    monitor::status(&state.paths)
}

#[tauri::command]
async fn install_service(state: State<'_, AppState>) -> CmdResult<service::ServiceStatus> {
    let paths = state.paths.clone();
    blocking(move || {
        let exe = service::stable_exe().map_err(err)?;
        if service::is_temporary_location(&exe) {
            return Err(tr!("err.temporary_location"));
        }
        // Stop any ad-hoc agent so the system service can take over.
        if monitor::status(&paths).running {
            monitor::request_stop(&paths);
            std::thread::sleep(Duration::from_millis(1500));
        }
        service::install(&exe, &["--agent"], &paths.data).map_err(err)
    })
    .await?
}

#[tauri::command]
async fn uninstall_service(state: State<'_, AppState>) -> CmdResult<()> {
    let paths = state.paths.clone();
    blocking(move || {
        service::uninstall().map_err(err)?;
        monitor::request_stop(&paths);
        Ok(())
    })
    .await?
}

#[tauri::command]
fn reveal_path(path: String) -> CmdResult<()> {
    let p = PathBuf::from(&path);
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg("-R").arg(&p).spawn();
    #[cfg(target_os = "windows")]
    let r = std::process::Command::new("explorer").arg(format!("/select,{}", p.display())).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(p.parent().unwrap_or(&p)).spawn();
    r.map(|_| ()).map_err(err)
}

/// Switch the backend language ("" = follow the OS) and relabel the tray menu.
/// Returns the resolved language code.
#[tauri::command]
fn set_language(app: AppHandle, state: State<'_, AppState>, lang: String) -> String {
    let resolved = Lang::resolve(&lang);
    i18n::set_lang(resolved);
    #[cfg(desktop)]
    if let Some(items) = state.tray_items.lock().as_ref() {
        desktop::relabel_tray(&app, items);
    }
    let _ = (app, state);
    resolved.code().to_string()
}

// ---------- Security health, privacy, network, processes ----------

#[tauri::command]
async fn get_posture(app: AppHandle) -> CmdResult<posture::PostureReport> {
    #[cfg(target_os = "android")]
    android::refresh_device(&app).await;
    let _ = app;
    tauri::async_runtime::spawn_blocking(posture::check_all).await.map_err(err)
}

/// Open a system settings deep link. Only settings URL schemes are accepted.
#[tauri::command]
async fn open_settings(app: AppHandle, url: String) -> CmdResult<()> {
    let allowed = ["x-apple.systempreferences:", "ms-settings:", "android-settings:"];
    if !allowed.iter().any(|p| url.starts_with(p)) || url.chars().any(|c| c.is_whitespace() || c == '"') {
        return Err(tr!("app.err.bad_settings_url"));
    }
    #[cfg(target_os = "android")]
    return android::open_settings(&app, url.trim_start_matches("android-settings:")).await;
    #[cfg(desktop)]
    {
        let _ = app;
        let opener = match std::env::consts::OS {
            "macos" => "open",
            "windows" => "explorer",
            _ => "xdg-open",
        };
        std::process::Command::new(opener).arg(&url).spawn().map(|_| ()).map_err(err)
    }
}

#[tauri::command]
async fn get_privacy() -> CmdResult<privacy::PrivacyReport> {
    tauri::async_runtime::spawn_blocking(privacy::audit).await.map_err(err)
}

#[tauri::command]
async fn revoke_permission(state: State<'_, AppState>, tcc_service: String, client: String) -> CmdResult<()> {
    let paths = state.paths.clone();
    blocking(move || {
        privacy::revoke(&tcc_service, &client).map_err(err)?;
        history::record(&paths, "permission_revoked", &client, &tcc_service);
        Ok(())
    })
    .await?
}

#[tauri::command]
async fn get_network(state: State<'_, AppState>) -> CmdResult<network::NetworkReport> {
    let paths = state.paths.clone();
    tauri::async_runtime::spawn_blocking(move || network::inspect(&paths)).await.map_err(err)
}

#[tauri::command]
async fn update_ip_blocklist(state: State<'_, AppState>) -> CmdResult<String> {
    let paths = state.paths.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let n = network::update_blocklist(&paths, &Config::load(&paths).abusech_auth_key).map_err(err)?;
        Ok(tr!("app.blocklist_updated", count = n))
    })
    .await
    .map_err(err)?
}

#[tauri::command]
async fn list_processes(state: State<'_, AppState>) -> CmdResult<Vec<processes::ProcessInfo>> {
    let paths = state.paths.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let engine = Engine::load(paths);
        processes::list(Some(&engine))
    })
    .await
    .map_err(err)
}

#[tauri::command]
async fn process_action(state: State<'_, AppState>, pid: u32, name: String, action: String) -> CmdResult<()> {
    let paths = state.paths.clone();
    blocking(move || {
        // The list on screen may be old and the system reuses process IDs.
        processes::verify_identity(pid, &name).map_err(err)?;
        match action.as_str() {
            "suspend" => processes::suspend(pid),
            "resume" => processes::resume(pid).map(|_| ransomware::mark_resumed(&paths, pid)),
            "kill" => processes::kill(pid),
            _ => return Err(tr!("app.err.bad_action")),
        }
        .map_err(err)?;
        spinehog_core::datashield::set_suspended(&paths, pid, action == "suspend");
        history::record(&paths, &format!("process_{action}"), &format!("{name} (pid {pid})"), "");
        Ok(())
    })
    .await?
}

#[tauri::command]
async fn scan_process(state: State<'_, AppState>, pid: u32) -> CmdResult<Option<FileReport>> {
    let paths = state.paths.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let exe = processes::exe_path(pid).ok_or_else(|| tr!("app.err.no_exe"))?;
        let engine = Engine::load(paths);
        let mut sc = engine.new_scanner();
        Ok(engine.scan_file(&mut sc, &exe, false))
    })
    .await
    .map_err(err)?
}

// ---------- Ransomware Shield, shredder, reports ----------

#[tauri::command]
async fn ransomware_status(state: State<'_, AppState>) -> CmdResult<ransomware::ShieldStatus> {
    let paths = state.paths.clone();
    blocking(move || ransomware::status(&paths, &Config::load(&paths))).await
}

/// Apply the saved Ransomware Shield settings now (deploy or remove decoy files).
#[tauri::command]
async fn apply_ransomware_shield(state: State<'_, AppState>) -> CmdResult<ransomware::ShieldStatus> {
    let paths = state.paths.clone();
    blocking(move || ransomware::apply(&paths, &Config::load(&paths))).await
}

#[tauri::command]
fn clear_incidents(state: State<'_, AppState>) {
    ransomware::clear_incidents(&state.paths);
}

#[tauri::command]
async fn shred(state: State<'_, AppState>, paths: Vec<String>) -> CmdResult<shredder::ShredResult> {
    let app_paths = state.paths.clone();
    let targets: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    tauri::async_runtime::spawn_blocking(move || shredder::shred(&app_paths, &targets)).await.map_err(err)
}

/// Write an exported report chosen through the save dialog (HTML / JSON / text only).
#[tauri::command]
fn export_report(path: String, content: String) -> CmdResult<()> {
    let p = PathBuf::from(&path);
    // Without a "save as" dialog, reports go where the user finds downloads.
    #[cfg(target_os = "android")]
    let p = spinehog_core::paths::home().join("Download").join(p.file_name().unwrap_or_default());
    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    if !matches!(ext.as_str(), "html" | "htm" | "json" | "txt" | "md") {
        return Err(tr!("app.err.bad_report_ext"));
    }
    std::fs::write(&p, content).map_err(err)
}

pub fn run_agent_headless() -> i32 {
    let paths = match AppPaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Spinehog agent: {e:#}");
            return 1;
        }
    };
    i18n::set_lang(Lang::resolve(&Config::load(&paths).language));
    let stop = AtomicBool::new(false);
    match monitor::run_agent(paths, &stop) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Spinehog agent: {e:#}");
            1
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(desktop)]
    let (paths, _instance) = match desktop::start() {
        Some(p) => p,
        None => return,
    };
    let builder = tauri::Builder::default().plugin(tauri_plugin_opener::init());
    #[cfg(desktop)]
    let builder = builder
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::new(paths))
        .setup(|app| desktop::setup(app))
        .on_window_event(desktop::on_window_event);
    #[cfg(target_os = "android")]
    let builder = builder.plugin(android::init()).setup(|app| {
        // The private folder is only known once Android has started the app.
        app.manage(AppState::new(AppPaths::at(app.path().app_data_dir()?)?));
        Ok(())
    });
    builder
        .invoke_handler(tauri::generate_handler![
            get_overview,
            start_scan,
            cancel_scan,
            is_scanning,
            list_persistence,
            accept_persistence_baseline,
            disable_startup,
            enable_startup,
            list_disabled_startup,
            scan_single,
            quarantine_file,
            list_quarantine,
            restore_quarantine,
            delete_quarantine,
            allow_file,
            lookup_hash,
            get_config,
            save_config,
            update_db,
            import_hashes,
            history_events,
            history_scans,
            start_protection,
            stop_protection,
            protection_status,
            data_alerts,
            clear_data_alerts,
            trust_data_process,
            install_service,
            uninstall_service,
            reveal_path,
            set_language,
            get_posture,
            open_settings,
            get_privacy,
            revoke_permission,
            get_network,
            update_ip_blocklist,
            list_processes,
            process_action,
            scan_process,
            ransomware_status,
            apply_ransomware_shield,
            clear_incidents,
            shred,
            export_report,
            #[cfg(target_os = "android")]
            android::storage_access,
            #[cfg(target_os = "android")]
            android::request_storage_access,
            #[cfg(target_os = "android")]
            android::uninstall_app,
            #[cfg(target_os = "android")]
            android::list_folder,
            #[cfg(target_os = "android")]
            android::app_installed,
            #[cfg(target_os = "android")]
            android::window_insets,
            #[cfg(target_os = "android")]
            android::dark_theme,
            #[cfg(target_os = "android")]
            android::leave_app,
        ])
        .build(tauri::generate_context!())
        .expect("failed to start Tauri")
        .run(|app, event| {
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                desktop::show_main(app);
            }
            let _ = (app, event);
        });
}
