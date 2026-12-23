use super::{chromium_extensions, split_command, target_from_args, RawItem};
use crate::Finding;
use std::path::PathBuf;
use std::time::Duration;

fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var = &after[..end];
            match std::env::var(var) {
                Ok(v) => out.push_str(&v),
                Err(_) => {
                    out.push('%');
                    out.push_str(var);
                    out.push('%');
                }
            }
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn target_of(cmd: &str) -> Option<PathBuf> {
    let c = expand_env(cmd);
    let lower = c.to_ascii_lowercase();
    if !c.starts_with('"') {
        if let Some(i) = lower.find(".exe") {
            return target_from_args(&[c[..i + 4].to_string()]);
        }
    }
    target_from_args(&split_command(&c))
}

pub(crate) fn collect() -> Vec<RawItem> {
    let mut out = Vec::new();
    let keys = [
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "run_key_user"),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce", "run_once_user"),
        (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "run_key_machine"),
        (r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce", "run_once_machine"),
        (r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run key (32-bit)"),
    ];
    for (key, kind) in keys {
        let Some((0, text, _)) = crate::util::run_cmd("reg.exe", &["query", key], Duration::from_secs(10)) else {
            continue;
        };
        for line in text.lines() {
            let l = line.trim_start();
            for ty in ["REG_SZ", "REG_EXPAND_SZ"] {
                if let Some(idx) = l.find(&format!("    {ty}    ")) {
                    let name = l[..idx].trim().to_string();
                    let value = l[idx + ty.len() + 8..].trim().to_string();
                    out.push(RawItem {
                        kind: kind.into(),
                        location: key.into(),
                        name,
                        target: target_of(&value),
                        command: value,
                        extra: Vec::new(),
                    });
                }
            }
        }
    }
    // A modified Winlogon Shell/Userinit is a very strong indicator
    if let Some((0, text, _)) = crate::util::run_cmd(
        "reg.exe",
        &["query", r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"],
        Duration::from_secs(10),
    ) {
        for line in text.lines().map(str::trim) {
            for (name, expected) in [("Shell", "explorer.exe"), ("Userinit", r"c:\windows\system32\userinit.exe,")] {
                if line.starts_with(&format!("{name} ")) {
                    let value = line.rsplit("    ").next().unwrap_or("").trim().to_string();
                    if !value.eq_ignore_ascii_case(expected) {
                        out.push(RawItem {
                            kind: "Winlogon".into(),
                            location: r"HKLM\...\Winlogon".into(),
                            name: name.into(),
                            target: target_of(&value),
                            command: value,
                            extra: vec![Finding::localized("persistence", "Winlogon-Hijack", &[], 60)],
                        });
                    }
                }
            }
        }
    }

    for var in ["APPDATA", "ProgramData"] {
        let Some(base) = std::env::var_os(var) else { continue };
        let dir = PathBuf::from(base).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            out.push(RawItem {
                kind: "startup_folder".into(),
                location: dir.display().to_string(),
                name: n,
                command: e.path().display().to_string(),
                target: Some(e.path()),
                extra: Vec::new(),
            });
        }
    }

    // Scheduled tasks: CSV format, column 1 = TaskName, column 8 = Task To Run (independent of header language)
    if let Some((0, text, _)) =
        crate::util::run_cmd("schtasks.exe", &["/query", "/fo", "CSV", "/v", "/nh"], Duration::from_secs(60))
    {
        let mut seen = std::collections::HashSet::new();
        for line in text.lines() {
            let cols: Vec<String> = line.split("\",\"").map(|c| c.trim_matches('"').to_string()).collect();
            if cols.len() < 9 {
                continue;
            }
            let name = &cols[1];
            let run = &cols[8];
            if name.starts_with(r"\Microsoft\")
                || run.is_empty()
                || run.eq_ignore_ascii_case("COM handler")
                || !seen.insert(name.clone())
            {
                continue;
            }
            out.push(RawItem {
                kind: "Scheduled Task".into(),
                location: "Task Scheduler".into(),
                name: name.clone(),
                target: target_of(run),
                command: run.clone(),
                extra: Vec::new(),
            });
        }
    }

    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let l = PathBuf::from(local);
        out.extend(chromium_extensions(&[
            ("Chrome".into(), l.join(r"Google\Chrome\User Data")),
            ("Edge".into(), l.join(r"Microsoft\Edge\User Data")),
            ("Brave".into(), l.join(r"BraveSoftware\Brave-Browser\User Data")),
        ]));
    }
    out
}
