//! Android side of the app: talks to `DevicePlugin.kt` for everything the system only tells an app
//! through Java (installed apps, security settings, storage access).

use crate::{blocking, err, CmdResult};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use spinehog_core::android::{self as core, DeviceFacts, InstalledApp};
use spinehog_core::paths;
use std::path::PathBuf;
use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
use tauri::{AppHandle, Manager, Wry};

struct Device(PluginHandle<Wry>);

/// More threads would only heat the phone and leave no room for the screen.
const SCAN_THREADS: usize = 4;

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("device")
        .setup(|app, api| {
            app.manage(Device(api.register_android_plugin("app.spinehog.mobile", "DevicePlugin")?));
            let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
            let _ = rayon::ThreadPoolBuilder::new().num_threads(cores.min(SCAN_THREADS)).build_global();
            Ok(())
        })
        .build()
}

async fn call<T: DeserializeOwned + Send + 'static>(
    app: &AppHandle,
    command: &'static str,
    args: impl Serialize + Send + 'static,
) -> CmdResult<T> {
    let app = app.clone();
    blocking(move || app.state::<Device>().0.run_mobile_plugin(command, args).map_err(err)).await?
}

#[derive(Serialize)]
struct NoArgs {}

#[derive(Serialize)]
struct Switch {
    on: bool,
}

#[derive(Deserialize)]
struct Empty {}

#[derive(Deserialize)]
struct Granted {
    granted: bool,
}

/// May Spinehog read the shared storage?
#[tauri::command]
pub async fn storage_access(app: AppHandle) -> CmdResult<bool> {
    Ok(call::<Granted>(&app, "storageAccess", NoArgs {}).await?.granted)
}

/// Open Android's own page or dialog where the user grants the access.
#[tauri::command]
pub async fn request_storage_access(app: AppHandle) -> CmdResult<()> {
    call::<Empty>(&app, "requestStorageAccess", NoArgs {}).await.map(|_| ())
}

/// Ask Android to uninstall an app; the user confirms in the system's dialog.
#[tauri::command]
pub async fn uninstall_app(app: AppHandle, package: String) -> CmdResult<()> {
    #[derive(Serialize)]
    struct Args {
        package: String,
    }
    call::<Empty>(&app, "uninstall", Args { package }).await.map(|_| ())
}

/// Space the system bars, the camera and the keyboard take on each side, in CSS pixels.
#[derive(Serialize, Deserialize)]
pub struct Insets {
    top: u32,
    right: u32,
    bottom: u32,
    left: u32,
}

#[tauri::command]
pub async fn window_insets(app: AppHandle) -> CmdResult<Insets> {
    call(&app, "insets", NoArgs {}).await
}

/// Match the icons in the system bars to the theme of the page.
#[tauri::command]
pub async fn dark_theme(app: AppHandle, on: bool) -> CmdResult<()> {
    call::<Empty>(&app, "darkTheme", Switch { on }).await.map(|_| ())
}

/// Back on the first page: show the home screen, keep a scan running.
#[tauri::command]
pub async fn leave_app(app: AppHandle) -> CmdResult<()> {
    call::<Empty>(&app, "leave", NoArgs {}).await.map(|_| ())
}

pub async fn open_settings(app: &AppHandle, page: &str) -> CmdResult<()> {
    #[derive(Serialize)]
    struct Args {
        page: String,
    }
    call::<Empty>(app, "openSettings", Args { page: page.into() }).await.map(|_| ())
}

async fn keep_awake(app: &AppHandle, on: bool) {
    let _ = call::<Empty>(app, "keepAwake", Switch { on }).await;
}

async fn installed_apps(app: &AppHandle) -> CmdResult<Vec<InstalledApp>> {
    #[derive(Deserialize)]
    struct Apps {
        apps: Vec<InstalledApp>,
    }
    Ok(call::<Apps>(app, "installedApps", NoArgs {}).await?.apps)
}

/// Is the app still there? Asked after the uninstall dialog was opened.
#[tauri::command]
pub async fn app_installed(app: AppHandle, package: String) -> CmdResult<bool> {
    Ok(installed_apps(&app).await?.iter().any(|a| a.package == package))
}

/// The list of apps changes at any time, so it is read again before every scan.
pub async fn before_scan(app: &AppHandle) {
    if let Ok(apps) = installed_apps(app).await {
        core::set_installed_apps(apps);
    }
    keep_awake(app, true).await;
}

pub async fn after_scan(app: &AppHandle) {
    keep_awake(app, false).await;
}

pub async fn refresh_device(app: &AppHandle) {
    if let Ok(facts) = call::<DeviceFacts>(app, "deviceFacts", NoArgs {}).await {
        core::set_device(facts);
    }
}

#[derive(Serialize)]
pub struct Folder {
    path: String,
    /// `None` at the top of the shared storage.
    parent: Option<String>,
    folders: Vec<Entry>,
    files: Vec<Entry>,
}

#[derive(Serialize)]
struct Entry {
    name: String,
    path: String,
    size: u64,
}

/// List one folder of the shared storage, for the folder and file chooser.
#[tauri::command]
pub async fn list_folder(path: Option<String>) -> CmdResult<Folder> {
    blocking(move || {
        let top = paths::home();
        let dir = path.map(PathBuf::from).unwrap_or_else(|| top.clone()).canonicalize().map_err(err)?;
        let dir = if dir.starts_with(&top) { dir } else { top.clone() };
        let (mut folders, mut files) = (vec![], vec![]);
        for e in std::fs::read_dir(&dir).map_err(err)?.flatten() {
            let Ok(meta) = e.metadata() else { continue };
            let entry = Entry {
                name: e.file_name().to_string_lossy().into_owned(),
                path: e.path().to_string_lossy().into_owned(),
                size: meta.len(),
            };
            if meta.is_dir() {
                folders.push(entry);
            } else if meta.is_file() {
                files.push(entry);
            }
        }
        for list in [&mut folders, &mut files] {
            list.sort_by_key(|e| e.name.to_lowercase());
        }
        Ok(Folder {
            parent: dir.parent().filter(|p| p.starts_with(&top)).map(|p| p.to_string_lossy().into_owned()),
            path: dir.to_string_lossy().into_owned(),
            folders,
            files,
        })
    })
    .await?
}
