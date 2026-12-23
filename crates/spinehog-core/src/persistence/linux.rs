use super::{chromium_extensions, shell_profile_items, split_command, target_from_args, RawItem};
use crate::paths::home;
use crate::Finding;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) fn collect() -> Vec<RawItem> {
    let h = home();
    let mut out = Vec::new();

    for (dir, kind) in
        [(h.join(".config/systemd/user"), "systemd_user"), (PathBuf::from("/etc/systemd/system"), "systemd_system")]
    {
        walk_units(&dir, kind, &mut out);
    }

    for (dir, kind) in
        [(h.join(".config/autostart"), "autostart_user"), (PathBuf::from("/etc/xdg/autostart"), "autostart_system")]
    {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.filter_map(|e| e.ok()).filter(|e| e.path().extension().map(|x| x == "desktop").unwrap_or(false)) {
            let text = std::fs::read_to_string(e.path()).unwrap_or_default();
            let exec = text.lines().find_map(|l| l.strip_prefix("Exec=")).unwrap_or("").to_string();
            let name = text.lines().find_map(|l| l.strip_prefix("Name=")).unwrap_or("").to_string();
            out.push(RawItem {
                kind: kind.into(),
                location: e.path().display().to_string(),
                name: if name.is_empty() { e.file_name().to_string_lossy().into_owned() } else { name },
                target: target_from_args(&split_command(&exec)),
                command: exec,
                extra: Vec::new(),
            });
        }
    }

    let mut cron_sources: Vec<(String, String)> = Vec::new();
    if let Some((0, t, _)) = crate::util::run_cmd("crontab", &["-l"], Duration::from_secs(5)) {
        cron_sources.push(("crontab -l".into(), t));
    }
    if let Ok(t) = std::fs::read_to_string("/etc/crontab") {
        cron_sources.push(("/etc/crontab".into(), t));
    }
    if let Ok(rd) = std::fs::read_dir("/etc/cron.d") {
        for e in rd.filter_map(|e| e.ok()) {
            if let Ok(t) = std::fs::read_to_string(e.path()) {
                cron_sources.push((e.path().display().to_string(), t));
            }
        }
    }
    for (src, text) in cron_sources {
        let system = src != "crontab -l";
        for line in
            text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !super::is_cron_env(l))
        {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let skip = if line.starts_with('@') { 1 } else { 5 } + usize::from(system);
            if parts.len() <= skip {
                continue;
            }
            let cmd = parts[skip..].join(" ");
            out.push(RawItem {
                kind: "Cron".into(),
                location: src.clone(),
                name: line.chars().take(60).collect(),
                target: target_from_args(&split_command(&cmd)),
                command: cmd,
                extra: Vec::new(),
            });
        }
    }

    let preload = crate::embedded::hidden!("/etc/ld.so.preload");
    if let Ok(t) = std::fs::read_to_string(&preload) {
        let libs: Vec<&str> = t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        if !libs.is_empty() {
            out.push(RawItem {
                kind: "LD preload".into(),
                location: preload.clone(),
                name: preload.trim_start_matches("/etc/").into(),
                command: libs.join(" "),
                target: libs.first().map(PathBuf::from),
                extra: vec![Finding::localized("persistence", "LD-Preload", &[], 60)],
            });
        }
    }
    if let Ok(t) = std::fs::read_to_string("/etc/rc.local") {
        let body: Vec<&str> =
            t.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#') && l.trim() != "exit 0").collect();
        if !body.is_empty() {
            out.push(RawItem {
                kind: "rc.local".into(),
                location: "/etc/rc.local".into(),
                name: "rc.local".into(),
                command: body.join("; "),
                target: None,
                extra: Vec::new(),
            });
        }
    }
    let ak = h.join(".ssh/authorized_keys");
    if let Ok(t) = std::fs::read_to_string(&ak) {
        for line in t.lines().filter(|l| l.starts_with("ssh-") || l.starts_with("ecdsa-") || l.contains(" ssh-")) {
            let comment = line.split_whitespace().last().unwrap_or("");
            let mut extra = Vec::new();
            if line.contains("command=") {
                extra.push(Finding::localized("persistence", "SSH-Forced-Command", &[], 20));
            }
            out.push(RawItem {
                kind: "SSH authorized_keys".into(),
                location: ak.display().to_string(),
                name: comment.to_string(),
                command: format!("{}…", line.chars().take(60).collect::<String>()),
                target: None,
                extra,
            });
        }
    }

    out.extend(shell_profile_items(&[
        h.join(".bashrc"),
        h.join(".bash_profile"),
        h.join(".profile"),
        h.join(".zshrc"),
        PathBuf::from("/etc/profile"),
        PathBuf::from("/etc/bash.bashrc"),
    ]));
    let cfg = h.join(".config");
    out.extend(chromium_extensions(&[
        ("Chrome".into(), cfg.join("google-chrome")),
        ("Chromium".into(), cfg.join("chromium")),
        ("Brave".into(), cfg.join("BraveSoftware/Brave-Browser")),
        ("Edge".into(), cfg.join("microsoft-edge")),
    ]));
    out
}

fn walk_units(dir: &Path, kind: &str, out: &mut Vec<RawItem>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.filter_map(|e| e.ok()) {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().map(|n| n.to_string_lossy().ends_with(".wants")).unwrap_or(false) {
                continue; // symlink to a unit already listed
            }
            continue;
        }
        if p.extension().map(|x| x != "service").unwrap_or(true) {
            continue;
        }
        // Units shipped by distro packages are symlinks into /lib, /usr/lib: skip them
        if std::fs::symlink_metadata(&p).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap_or_default();
        let exec = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("ExecStart="))
            .unwrap_or("")
            .trim_start_matches(['-', '@', '+', '!'])
            .to_string();
        out.push(RawItem {
            kind: kind.into(),
            location: p.display().to_string(),
            name: p.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            target: target_from_args(&split_command(&exec)),
            command: exec,
            extra: Vec::new(),
        });
    }
}
