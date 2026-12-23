//! Window, tray icon and single-instance handling on macOS, Windows and Linux.

use crate::AppState;
use spinehog_core::paths::AppPaths;
use spinehog_core::{tr, util};
use std::path::PathBuf;
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Manager, Window, WindowEvent};

/// Tray menu entries, kept so they can be relabelled when the language changes.
pub struct TrayItems {
    open: MenuItem<tauri::Wry>,
    quick: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
}

const TRAY_ID: &str = "spinehog-tray";

pub fn relabel_tray(app: &AppHandle, items: &TrayItems) {
    let _ = items.open.set_text(tr!("tray.open"));
    let _ = items.quick.set_text(tr!("tray.quick_scan"));
    let _ = items.quit.set_text(tr!("tray.quit"));
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(tr!("tray.tooltip")));
    }
}

pub fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Opened again while already running: the second start writes this file, and the first one shows its window.
fn show_request(paths: &AppPaths) -> PathBuf {
    paths.data.join("app.show")
}

/// Find the data folder and make this the only running window. `None`: another one runs and was asked to show itself.
pub fn start() -> Option<(AppPaths, util::InstanceLock)> {
    let paths = AppPaths::resolve().expect("cannot create the data directory");
    let instance = util::instance_lock(&paths.data.join("app.lock"));
    if matches!(instance, util::InstanceLock::Busy) {
        let _ = std::fs::write(show_request(&paths), b"show");
        return None;
    }
    let _ = std::fs::remove_file(show_request(&paths));
    Some((paths, instance))
}

pub fn setup(app: &mut App) -> Result<(), Box<dyn std::error::Error>> {
    let open = MenuItem::with_id(app, "open", tr!("tray.open"), true, None::<&str>)?;
    let quick = MenuItem::with_id(app, "quick", tr!("tray.quick_scan"), true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", tr!("tray.quit"), true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quick, &quit])?;
    let mut tray = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip(tr!("tray.tooltip"))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, e| match e.id.as_ref() {
            "open" => show_main(app),
            "quick" => {
                show_main(app);
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.eval("window.__spinehogQuickScan && window.__spinehogQuickScan()");
                }
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    let (handle, request) = (app.handle().clone(), show_request(&app.state::<AppState>().paths));
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(500));
        if request.exists() && std::fs::remove_file(&request).is_ok() {
            let h = handle.clone();
            let _ = handle.run_on_main_thread(move || show_main(&h));
        }
    });
    *app.state::<AppState>().tray_items.lock() = Some(TrayItems { open, quick, quit });
    Ok(())
}

/// Closing the window hides it to the tray (background protection keeps running).
pub fn on_window_event(window: &Window, event: &WindowEvent) {
    if let WindowEvent::CloseRequested { api, .. } = event {
        api.prevent_close();
        let _ = window.hide();
    }
}
