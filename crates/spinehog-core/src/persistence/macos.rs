use super::{chromium_extensions, shell_profile_items, split_command, target_from_args, RawItem};
use crate::paths::home;
use crate::Finding;
use std::path::PathBuf;
use std::time::Duration;

pub(crate) fn collect() -> Vec<RawItem> {
    let h = home();
    let mut out = Vec::new();

    for (dir, kind) in [
        (h.join("Library/LaunchAgents"), "launch_agent_user"),
        (PathBuf::from("/Library/LaunchAgents"), "launch_agent_system"),
        (PathBuf::from("/Library/LaunchDaemons"), "launch_daemon"),
    ] {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.filter_map(|e| e.ok()) {
            let p = e.path();
            if p.extension().map(|x| x != "plist").unwrap_or(true) {
                continue;
            }
            out.push(launchd_item(&p, kind));
        }
    }

    // The user's crontab
    if let Some((0, text, _)) = crate::util::run_cmd("/usr/bin/crontab", &["-l"], Duration::from_secs(5)) {
        for line in
            text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !super::is_cron_env(l))
        {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let cmd = if line.starts_with('@') {
                parts[1..].join(" ")
            } else if parts.len() > 5 {
                parts[5..].join(" ")
            } else {
                line.to_string()
            };
            out.push(RawItem {
                kind: "Cron".into(),
                location: "crontab -l".into(),
                name: line.chars().take(60).collect(),
                target: target_from_args(&split_command(&cmd)),
                command: cmd,
                extra: vec![Finding::localized("persistence", "Cron-Job", &[], 10)],
            });
        }
    }

    // periodic / rc scripts (legacy mechanisms, today used almost only by malware)
    for p in ["/etc/rc.common", "/etc/rc.local", "/etc/launchd.conf", "/private/etc/emond.d/rules"] {
        let path = PathBuf::from(p);
        if path.exists() && p != "/etc/rc.common" {
            out.push(RawItem {
                kind: "legacy_startup".into(),
                location: p.into(),
                name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
                command: std::fs::read_to_string(&path).unwrap_or_default().chars().take(300).collect(),
                target: None,
                extra: vec![Finding::localized("persistence", "Legacy-Startup", &[], 35)],
            });
        }
    }

    out.extend(shell_profile_items(&[
        h.join(".zshrc"),
        h.join(".zprofile"),
        h.join(".zshenv"),
        h.join(".zlogin"),
        h.join(".bash_profile"),
        h.join(".bashrc"),
        h.join(".profile"),
        PathBuf::from("/etc/zshrc"),
        PathBuf::from("/etc/zprofile"),
    ]));

    let app_support = h.join("Library/Application Support");
    out.extend(chromium_extensions(&[
        ("Chrome".into(), app_support.join("Google/Chrome")),
        ("Brave".into(), app_support.join("BraveSoftware/Brave-Browser")),
        ("Edge".into(), app_support.join("Microsoft Edge")),
        ("Arc".into(), app_support.join("Arc/User Data")),
        ("Opera".into(), app_support.join("com.operasoftware.Opera")),
    ]));

    // System extensions / network extensions
    if let Some((_, text, _)) = crate::util::run_cmd("/usr/bin/systemextensionsctl", &["list"], Duration::from_secs(5))
    {
        for line in text.lines().filter(|l| l.contains("[activated")) {
            let cols: Vec<&str> = line.split('\t').map(str::trim).filter(|s| !s.is_empty()).collect();
            let name = cols.iter().find(|c| c.contains('.') && !c.starts_with('*')).copied().unwrap_or(line.trim());
            out.push(RawItem {
                kind: "System Extension".into(),
                location: "systemextensionsctl".into(),
                name: name.to_string(),
                command: line.trim().to_string(),
                target: None,
                extra: Vec::new(),
            });
        }
    }
    out
}

fn launchd_item(path: &std::path::Path, kind: &str) -> RawItem {
    let fname = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let mut extra = Vec::new();
    let v = match plist::Value::from_file(path) {
        Ok(v) => v,
        Err(e) => {
            extra.push(Finding::localized("persistence", "Unparseable-Plist", &[("error", &e)], 10));
            return RawItem {
                kind: kind.into(),
                location: path.display().to_string(),
                name: fname,
                command: String::new(),
                target: None,
                extra,
            };
        }
    };
    let dict = v.as_dictionary();
    let get_str = |k: &str| dict.and_then(|d| d.get(k)).and_then(|x| x.as_string()).map(String::from);
    let label = get_str("Label").unwrap_or_else(|| fname.trim_end_matches(".plist").to_string());
    let mut args: Vec<String> = dict
        .and_then(|d| d.get("ProgramArguments"))
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|s| s.as_string().map(String::from)).collect())
        .unwrap_or_default();
    if let Some(p) = get_str("Program") {
        if args.is_empty() {
            args.push(p);
        } else {
            args[0] = p;
        }
    }
    let flag = |k: &str| dict.and_then(|d| d.get(k)).map(|x| x.as_boolean().unwrap_or(true)).unwrap_or(false);
    let run_at_load = flag("RunAtLoad");
    let keep_alive = flag("KeepAlive");
    let disabled = dict.and_then(|d| d.get("Disabled")).and_then(|x| x.as_boolean()).unwrap_or(false);

    // Apple impersonation: a com.apple.* label outside /System
    if label.starts_with("com.apple.") {
        extra.push(Finding::localized("persistence", "Fake-Apple-Label", &[], 35));
    }
    if label.trim_end_matches(".plist") != fname.trim_end_matches(".plist") {
        extra.push(Finding::localized("persistence", "Label-Mismatch", &[], 5));
    }
    if dict.map(|d| d.contains_key("EnvironmentVariables")).unwrap_or(false) {
        if let Some(env) = dict.and_then(|d| d.get("EnvironmentVariables")).and_then(|x| x.as_dictionary()) {
            if env.contains_key("DYLD_INSERT_LIBRARIES") {
                extra.push(Finding::localized("persistence", "DYLD-Injection", &[], 50));
            }
        }
    }
    if keep_alive && run_at_load && kind == "launch_agent_user" {
        extra.push(Finding::localized("persistence", "Always-Running", &[], 5));
    }
    let mut name = label;
    if disabled {
        name.push_str(super::DISABLED_SUFFIX);
    }
    RawItem {
        kind: kind.into(),
        location: path.display().to_string(),
        name,
        command: args
            .iter()
            .map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.clone() })
            .collect::<Vec<_>>()
            .join(" "),
        target: target_from_args(&args),
        extra,
    }
}
