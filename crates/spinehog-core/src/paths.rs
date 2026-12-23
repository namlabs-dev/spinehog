//! Where Spinehog keeps its data on each operating system.
//! macOS:   ~/Library/Application Support/app.spinehog.Spinehog
//! Linux:   ~/.local/share/spinehog
//! Windows: %APPDATA%\spinehog\Spinehog\data
//! Android: the app's private folder, given by the app at start (`AppPaths::at`)

use anyhow::{Context, Result};
use directories::{ProjectDirs, UserDirs};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub data: PathBuf,
    pub quarantine: PathBuf,
    pub user_rules: PathBuf,
    pub config: PathBuf,
    pub hashdb: PathBuf,
    pub hashdb_meta: PathBuf,
    pub history: PathBuf,
    pub scans: PathBuf,
    pub agent_status: PathBuf,
    pub persistence_baseline: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Result<Self> {
        let data = match std::env::var_os("SPINEHOG_DATA_DIR") {
            Some(p) => PathBuf::from(p),
            None => ProjectDirs::from("app", "spinehog", "Spinehog")
                .context("could not determine the user data directory")?
                .data_dir()
                .to_path_buf(),
        };
        Self::at(data)
    }

    /// Use a specific data directory (tests, portable mode).
    pub fn at(data: PathBuf) -> Result<Self> {
        let p = Self {
            quarantine: data.join("quarantine"),
            user_rules: data.join("rules"),
            config: data.join("config.json"),
            hashdb: data.join("hashdb.tsv"),
            hashdb_meta: data.join("hashdb.meta.json"),
            history: data.join("events.jsonl"),
            scans: data.join("scans.jsonl"),
            agent_status: data.join("agent.json"),
            persistence_baseline: data.join("persistence-baseline.json"),
            data,
        };
        for d in [&p.data, &p.quarantine, &p.user_rules] {
            std::fs::create_dir_all(d).with_context(|| format!("create {}", d.display()))?;
        }
        Ok(p)
    }
}

/// The shared storage of the phone: the only files other apps and the user put there. An app has no
/// home folder of its own to look at.
#[cfg(target_os = "android")]
const SHARED: &str = "/storage/emulated/0";

pub fn home() -> PathBuf {
    #[cfg(target_os = "android")]
    return PathBuf::from(SHARED);
    #[cfg(not(target_os = "android"))]
    directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()).unwrap_or_else(|| PathBuf::from("/"))
}

pub fn downloads() -> Option<PathBuf> {
    if cfg!(target_os = "android") {
        return existing(home(), "Download");
    }
    UserDirs::new().and_then(|u| u.download_dir().map(|p| p.to_path_buf())).or_else(|| existing(home(), "Downloads"))
}

pub fn desktop() -> Option<PathBuf> {
    UserDirs::new().and_then(|u| u.desktop_dir().map(|p| p.to_path_buf())).or_else(|| existing(home(), "Desktop"))
}

pub fn documents() -> Option<PathBuf> {
    if cfg!(target_os = "android") {
        return existing(home(), "Documents");
    }
    UserDirs::new().and_then(|u| u.document_dir().map(|p| p.to_path_buf())).or_else(|| existing(home(), "Documents"))
}

pub fn pictures() -> Option<PathBuf> {
    if cfg!(target_os = "android") {
        return existing(home(), "Pictures");
    }
    UserDirs::new().and_then(|u| u.picture_dir().map(|p| p.to_path_buf())).or_else(|| existing(home(), "Pictures"))
}

/// Linux without xdg-user-dirs reports no Downloads, Desktop… folder: use the usual name when it
/// exists, otherwise the folder where most malware arrives would silently go unchecked.
fn existing(home: PathBuf, name: &str) -> Option<PathBuf> {
    let d = home.join(name);
    d.is_dir().then_some(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usual_folder_is_used_when_the_system_names_none() {
        let t = tempfile::tempdir().unwrap();
        assert_eq!(existing(t.path().into(), "Downloads"), None);
        std::fs::create_dir(t.path().join("Downloads")).unwrap();
        assert_eq!(existing(t.path().into(), "Downloads"), Some(t.path().join("Downloads")));
    }
}
