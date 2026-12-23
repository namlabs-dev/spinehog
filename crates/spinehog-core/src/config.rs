use crate::paths::{self, AppPaths};
use crate::tr;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Folders under real-time protection.
    pub watch_paths: Vec<PathBuf>,
    /// Automatically quarantine files judged "Malicious".
    pub auto_quarantine: bool,
    /// Send a system notification on detection.
    pub notifications: bool,
    /// Watch for new persistence items (LaunchAgents, Run keys, systemd…).
    pub watch_persistence: bool,
    /// Skip reading the content of files larger than this (MB).
    pub max_file_size_mb: u64,
    /// Scan inside .zip files (one level).
    pub scan_archives: bool,
    /// Verify the code signature of executables.
    pub check_signatures: bool,
    /// Excluded paths/prefixes.
    pub exclusions: Vec<PathBuf>,
    /// SHA-256 hashes the user marked as safe (alerts suppressed).
    pub allowlist: Vec<String>,
    /// API keys (optional). Only hashes are sent, never file content.
    pub virustotal_api_key: String,
    pub abusech_auth_key: String,
    /// The background agent refreshes the command-server list once a day.
    pub auto_update_lists: bool,
    /// Look up suspicious files online automatically while scanning.
    pub online_lookup_on_scan: bool,
    /// UI language: "" = follow the OS, otherwise "en" / "vi" / "ja".
    pub language: String,
    /// UI theme: "system" | "dark" | "light".
    pub theme: String,
    /// Ransomware Shield: decoy files + burst detection in `protected_folders` (agent).
    pub ransomware_shield: bool,
    pub protected_folders: Vec<PathBuf>,
    /// Suspend (SIGSTOP, reversible) the suspected process when ransomware behaviour is detected.
    pub ransomware_auto_suspend: bool,
    /// Scheduled quick scan run by the agent: "off" | "daily" | "weekly".
    pub scheduled_scan: String,
    /// Local hour (0–23) for the scheduled scan.
    pub scheduled_hour: u8,
    /// Data Shield: alert when a process uploads data it should not (agent).
    pub data_shield: bool,
    /// Programs (paths or folders) the user trusts to upload.
    pub data_shield_trusted: Vec<PathBuf>,
    /// Suspend an untrusted process that talks to a known malware command server.
    pub data_shield_auto_suspend: bool,
    /// Scan disk images (.dmg) as soon as they are opened; eject and quarantine malicious ones.
    pub scan_disk_images: bool,
}

impl Default for Config {
    fn default() -> Self {
        let mut watch = Vec::new();
        if let Some(d) = paths::downloads() {
            watch.push(d);
        }
        if let Some(d) = paths::desktop() {
            watch.push(d);
        }
        #[cfg(target_os = "macos")]
        {
            watch.push(PathBuf::from("/Applications"));
            watch.push(paths::home().join("Library/LaunchAgents"));
            watch.push(PathBuf::from("/Users/Shared"));
        }
        #[cfg(target_os = "linux")]
        {
            watch.push(PathBuf::from("/tmp"));
            watch.push(paths::home().join(".config/autostart"));
            watch.push(paths::home().join(".local/bin"));
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(t) = std::env::var_os("TEMP") {
                watch.push(PathBuf::from(t));
            }
            if let Some(a) = std::env::var_os("APPDATA") {
                watch.push(PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
            }
        }
        Self {
            watch_paths: watch,
            auto_quarantine: true,
            notifications: true,
            watch_persistence: true,
            // A phone has far less memory, and several files are checked at once.
            max_file_size_mb: if cfg!(target_os = "android") { 32 } else { 100 },
            scan_archives: true,
            check_signatures: true,
            exclusions: Vec::new(),
            allowlist: Vec::new(),
            virustotal_api_key: String::new(),
            abusech_auth_key: String::new(),
            auto_update_lists: true,
            online_lookup_on_scan: false,
            language: String::new(),
            theme: "system".into(),
            ransomware_shield: false,
            protected_folders: [paths::documents(), paths::desktop(), paths::pictures()]
                .into_iter()
                .flatten()
                .collect(),
            ransomware_auto_suspend: true,
            scheduled_scan: "weekly".into(),
            scheduled_hour: 12,
            data_shield: true,
            data_shield_trusted: Vec::new(),
            data_shield_auto_suspend: true,
            scan_disk_images: true,
        }
    }
}

impl Config {
    pub fn load(paths: &AppPaths) -> Self {
        let Ok(raw) = std::fs::read(&paths.config) else { return Self::default() };
        match serde_json::from_slice(&raw) {
            Ok(c) => c,
            Err(e) => Self::recover(paths, &raw, &e.to_string()),
        }
    }

    /// The settings file is damaged: keep a copy, save every setting that is still valid, and log it.
    fn recover(paths: &AppPaths, raw: &[u8], error: &str) -> Self {
        let mut cfg = Self::default();
        if let Ok(serde_json::Value::Object(found)) = serde_json::from_slice(raw) {
            for (key, value) in found {
                let Ok(mut all) = serde_json::to_value(&cfg) else { break };
                all[key.as_str()] = value;
                if let Ok(next) = serde_json::from_value(all) {
                    cfg = next;
                }
            }
        }
        let backup = paths.config.with_file_name("config.damaged.json");
        if crate::util::write_atomic(&backup, raw).is_ok() {
            crate::util::restrict_permissions(&backup);
            let _ = cfg.save(paths);
            crate::history::record(paths, "error", &backup.to_string_lossy(), &tr!("config.damaged", error = error));
        }
        cfg
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        crate::util::write_atomic(&paths.config, &serde_json::to_vec_pretty(self)?)?;
        crate::util::restrict_permissions(&paths.config);
        Ok(())
    }

    pub fn is_excluded(&self, path: &std::path::Path) -> bool {
        self.exclusions.iter().any(|e| path.starts_with(e))
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_file_size_mb.max(1) * 1024 * 1024
    }
}
