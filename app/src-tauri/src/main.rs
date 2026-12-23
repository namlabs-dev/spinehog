// Hide the console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // `Spinehog --agent`: run real-time protection headless (used by the background service).
    if std::env::args().any(|a| a == "--agent") {
        std::process::exit(spinehog_app_lib::run_agent_headless());
    }
    spinehog_app_lib::run();
}
