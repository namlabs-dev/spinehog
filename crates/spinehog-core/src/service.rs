//! Installs the background service that starts with the login session.
//! macOS: LaunchAgent · Linux: systemd --user · Windows: Scheduled Task (ONLOGON).

use crate::tr;
use anyhow::{bail, Result};
use std::path::Path;
#[allow(unused_imports)]
use std::time::Duration;

// What the background service is called on each system. Each system uses one of them.
const LAUNCHD: &str = "app.spinehog.agent";
const SYSTEMD: &str = "spinehog-agent.service";
#[allow(dead_code)]
const TASK: &str = "Spinehog Agent";

/// Whether a startup item found at `location` is Spinehog's own service.
pub(crate) fn is_own(location: &str, name: &str) -> bool {
    location.ends_with(SYSTEMD) || name.starts_with(LAUNCHD)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ServiceStatus {
    pub installed: bool,
    pub location: String,
}

#[cfg(target_os = "macos")]
fn plist_path() -> std::path::PathBuf {
    crate::paths::home().join(format!("Library/LaunchAgents/{}.plist", LAUNCHD))
}

#[cfg(target_os = "linux")]
fn unit_path() -> std::path::PathBuf {
    crate::paths::home().join(".config/systemd/user").join(SYSTEMD)
}

#[cfg(target_os = "macos")]
fn uid() -> String {
    crate::util::run_cmd("/usr/bin/id", &["-u"], Duration::from_secs(3))
        .map(|(_, o, _)| o.trim().to_string())
        .unwrap_or_else(|| "501".into())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Path of the program to register for background runs. An AppImage runs from a temporary mount
/// that disappears when the app quits, so the AppImage file itself has to be used.
pub fn stable_exe() -> Result<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    if let Some(p) = std::env::var_os("APPIMAGE").map(std::path::PathBuf::from).filter(|p| p.is_file()) {
        return Ok(p);
    }
    Ok(std::env::current_exe()?)
}

/// Running from a mounted disk image, or from the read-only copy macOS makes of a freshly
/// downloaded app: the path will be gone later, so a background service cannot use it.
pub fn is_temporary_location(exe: &Path) -> bool {
    let s = exe.to_string_lossy();
    s.contains("/AppTranslocation/")
        || (cfg!(target_os = "macos") && s.starts_with("/Volumes/"))
        || s.starts_with("/tmp/.mount_")
}

pub fn install(exe: &Path, args: &[&str], log_dir: &Path) -> Result<ServiceStatus> {
    let exe_s = exe.to_string_lossy().to_string();
    if !exe.exists() {
        bail!(tr!("err.program_not_found", path = exe_s));
    }
    if is_temporary_location(exe) {
        bail!(tr!("err.temporary_location"));
    }
    #[cfg(target_os = "macos")]
    {
        let label = LAUNCHD;
        let mut prog = format!("<string>{}</string>", xml_escape(&exe_s));
        for a in args {
            prog.push_str(&format!("<string>{}</string>", xml_escape(a)));
        }
        let log = xml_escape(&log_dir.join("agent.log").to_string_lossy());
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key><array>{prog}</array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ProcessType</key><string>Background</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>5</integer>
  <key>StandardOutPath</key><string>{log}</string>
  <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"#
        );
        let p = plist_path();
        std::fs::create_dir_all(p.parent().unwrap())?;
        let target = format!("gui/{}", uid());
        let _ =
            crate::util::run_cmd("/bin/launchctl", &["bootout", &format!("{target}/{label}")], Duration::from_secs(10));
        std::fs::write(&p, plist)?;
        let ps = p.to_string_lossy().to_string();
        match crate::util::run_cmd("/bin/launchctl", &["bootstrap", &target, &ps], Duration::from_secs(10)) {
            Some((0, _, _)) => {}
            Some((_, _, e)) => bail!(tr!("err.tool_failed", tool = "launchctl bootstrap", error = e.trim())),
            None => bail!(tr!("err.tool_not_run", tool = "launchctl")),
        }
        Ok(ServiceStatus { installed: true, location: ps })
    }
    #[cfg(target_os = "linux")]
    {
        let p = unit_path();
        std::fs::create_dir_all(p.parent().unwrap())?;
        let quoted: Vec<String> = std::iter::once(exe_s.clone())
            .chain(args.iter().map(|a| a.to_string()))
            .map(|a| format!("\"{}\"", a.replace('"', "\\\"")))
            .collect();
        let unit = format!(
            "[Unit]\nDescription=Spinehog realtime protection\nAfter=graphical-session.target\n\n[Service]\nExecStart={}\nRestart=on-failure\nNice=5\nIOSchedulingClass=idle\n\n[Install]\nWantedBy=default.target\n",
            quoted.join(" ")
        );
        let _ = log_dir;
        std::fs::write(&p, unit)?;
        let _ = crate::util::run_cmd("systemctl", &["--user", "daemon-reload"], Duration::from_secs(10));
        match crate::util::run_cmd("systemctl", &["--user", "enable", "--now", SYSTEMD], Duration::from_secs(15)) {
            Some((0, _, _)) => Ok(ServiceStatus { installed: true, location: p.display().to_string() }),
            Some((_, _, e)) => bail!(tr!("err.tool_failed", tool = "systemctl", error = e.trim())),
            None => bail!(tr!("err.tool_not_run", tool = "systemctl")),
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = log_dir;
        let mut tr = format!("\"{exe_s}\"");
        for a in args {
            tr.push(' ');
            tr.push_str(a);
        }
        match crate::util::run_cmd(
            "schtasks.exe",
            &["/create", "/tn", TASK, "/tr", &tr, "/sc", "onlogon", "/rl", "limited", "/f"],
            Duration::from_secs(15),
        ) {
            Some((0, _, _)) => {
                let _ = crate::util::run_cmd("schtasks.exe", &["/run", "/tn", TASK], Duration::from_secs(10));
                Ok(ServiceStatus { installed: true, location: format!("Task Scheduler\\{}", TASK) })
            }
            Some((_, o, e)) => {
                bail!(tr!("err.tool_failed", tool = "schtasks", error = format!("{} {}", o.trim(), e.trim())))
            }
            None => bail!(tr!("err.tool_not_run", tool = "schtasks")),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (args, log_dir, xml_escape(""));
        bail!(tr!("err.os_unsupported"))
    }
}

pub fn uninstall() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = crate::util::run_cmd(
            "/bin/launchctl",
            &["bootout", &format!("gui/{}/{}", uid(), LAUNCHD)],
            Duration::from_secs(10),
        );
        let p = plist_path();
        if p.exists() {
            std::fs::remove_file(p)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = crate::util::run_cmd("systemctl", &["--user", "disable", "--now", SYSTEMD], Duration::from_secs(15));
        let p = unit_path();
        if p.exists() {
            std::fs::remove_file(p)?;
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = crate::util::run_cmd("schtasks.exe", &["/delete", "/tn", TASK, "/f"], Duration::from_secs(15));
    }
    Ok(())
}

pub fn status() -> ServiceStatus {
    #[cfg(target_os = "macos")]
    {
        let p = plist_path();
        return ServiceStatus { installed: p.exists(), location: p.display().to_string() };
    }
    #[cfg(target_os = "linux")]
    {
        let p = unit_path();
        return ServiceStatus { installed: p.exists(), location: p.display().to_string() };
    }
    #[cfg(target_os = "windows")]
    {
        let ok = matches!(
            crate::util::run_cmd("schtasks.exe", &["/query", "/tn", TASK], Duration::from_secs(10)),
            Some((0, _, _))
        );
        return ServiceStatus { installed: ok, location: format!("Task Scheduler\\{}", TASK) };
    }
    #[allow(unreachable_code)]
    ServiceStatus { installed: false, location: String::new() }
}
