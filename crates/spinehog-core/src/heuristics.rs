//! Heuristic layer: flags samples that are not in any database yet, based on structural traits.
//! Each indicator adds only part of the score; several must coincide to reach "malicious".

use crate::embedded::hidden;
use crate::filetype::{self, FileKind};
use crate::signature::{SignInfo, SignStatus};
use crate::{tr, Finding};
use std::collections::HashSet;
use std::path::Path;

const EXEC_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "ps1", "hta", "lnk", "msi", "app",
    "command", "sh", "jar", "cpl",
];
const DECOY_EXT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "mp4", "mp3", "mov", "zip",
    "rar", "csv", "rtf",
];

fn h(name: &str, args: &[(&str, &dyn std::fmt::Display)], score: i32) -> Finding {
    Finding::localized("heuristic", name, args, score)
}

/// File names designed to mislead the user.
pub fn name_tricks(path: &Path, kind: FileKind) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else { return out };

    if name.contains('\u{202E}') || name.contains('\u{202D}') || name.contains('\u{2066}') || name.contains('\u{2067}')
    {
        out.push(h("RTLO-Filename", &[], 60));
    }

    let parts: Vec<String> = name.split('.').map(|s| s.to_ascii_lowercase()).collect();
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1].trim();
        let prev = parts[parts.len() - 2].trim();
        if EXEC_EXT.contains(&last) && DECOY_EXT.contains(&prev) {
            out.push(h("Double-Extension", &[("prev", &prev), ("last", &last)], 40));
        }
    }
    if name.contains("     .") || name.contains("\u{3000}") {
        out.push(h("Padded-Filename", &[], 30));
    }
    // Executable posing as a document (e.g. "Invoice.pdf" that is really Mach-O/PE)
    let ext = filetype::ext_lower(path);
    if kind.is_executable() && DECOY_EXT.contains(&ext.as_str()) {
        out.push(h("Disguised-Executable", &[("ext", &ext)], 50));
    }
    out
}

/// Risky locations: where malware typically drops its payload.
pub fn location(path: &Path, kind: FileKind) -> Vec<Finding> {
    let mut out = Vec::new();
    if !(kind.is_executable() || kind == FileKind::Script) {
        return out;
    }
    let p = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let risky = [
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/users/shared/",
        "/appdata/local/temp/",
        "/windows/temp/",
        "/programdata/",
        "/$recycle.bin/",
    ];
    if risky.iter().any(|r| p.contains(r)) {
        out.push(h("Risky-Location", &[], 15));
    }
    let hidden = path.components().filter_map(|c| c.as_os_str().to_str()).any(|c| {
        c.starts_with('.')
            && c.len() > 1
            && c != ".."
            && !matches!(
                c,
                ".local" | ".cargo" | ".rustup" | ".npm" | ".nvm" | ".vscode" | ".git" | ".config" | ".cache"
            )
    });
    if hidden && kind.is_executable() {
        out.push(h("Hidden-Executable", &[], 15));
    }
    out
}

/// Structural analysis of executables: packers, entropy, dangerous import tables.
pub fn binary(data: &[u8], kind: FileKind) -> Vec<Finding> {
    let mut out = Vec::new();
    if !kind.is_executable() {
        return out;
    }
    if filetype::contains(&data[..data.len().min(4096)], hidden!("UPX!").as_bytes())
        || filetype::contains(data, hidden!("UPX0").as_bytes())
    {
        out.push(h("UPX-Packed", &[], 15));
    }

    let imports = collect_imports(data, &mut out);

    let ent = crate::util::entropy(data);
    if ent > 7.4 && data.len() > 64 * 1024 {
        out.push(h("High-Entropy", &[("entropy", &format!("{ent:.2}"))], 15));
    }

    let has = |n: &str| imports.contains(n);
    let any = |ns: &[&str]| ns.iter().any(|n| imports.contains(*n));

    match kind {
        FileKind::Pe => {
            if has(&hidden!("VirtualAllocEx"))
                && has(&hidden!("WriteProcessMemory"))
                && any(&["CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext"])
            {
                out.push(h("PE-Injection-APIs", &[], 35));
            }
            if any(&["SetWindowsHookExA", "SetWindowsHookExW"])
                && any(&["GetAsyncKeyState", "GetKeyState", "GetKeyboardState"])
            {
                out.push(h("PE-Keylogger-APIs", &[], 25));
            }
            if has("CryptUnprotectData") {
                out.push(h("PE-DPAPI", &[], 15));
            }
            if any(&["IsDebuggerPresent"]) && any(&["CheckRemoteDebuggerPresent", "NtQueryInformationProcess"]) {
                out.push(h("PE-AntiDebug", &[], 5));
            }
            if any(&["URLDownloadToFileA", "URLDownloadToFileW"])
                && any(&["WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW"])
            {
                out.push(h("PE-Downloader", &[], 25));
            }
            if !imports.is_empty()
                && imports.len() <= 6
                && has("GetProcAddress")
                && any(&["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA"])
            {
                out.push(h("PE-Minimal-Imports", &[], 20));
            }
        }
        FileKind::MachO | FileKind::MachOFat => {
            if has(&hidden!("_CGEventTapCreate"))
                && any(&["_CGEventKeyboardGetUnicodeString", "_CGEventGetIntegerValueField"])
            {
                out.push(h("MachO-EventTap-Keys", &[], 15));
            }
            if has("_ptrace") && has("_sysctl") {
                out.push(h("MachO-AntiDebug", &[], 5));
            }
            if any(&["_SecKeychainFindGenericPassword", "_SecKeychainItemCopyContent"])
                && any(&["_system", "_popen", "_NSTask"])
            {
                out.push(h("MachO-Keychain-Exec", &[], 20));
            }
        }
        FileKind::Elf if has("ptrace") && imports.iter().any(|i| i.contains("prctl")) => {
            out.push(h("ELF-AntiDebug-Rename", &[], 10));
        }
        _ => {}
    }
    out
}

fn collect_imports(data: &[u8], out: &mut Vec<Finding>) -> HashSet<String> {
    use goblin::Object;
    let mut set = HashSet::new();
    match Object::parse(data) {
        Ok(Object::PE(pe)) => {
            for imp in &pe.imports {
                set.insert(imp.name.to_string());
            }
            if pe.imports.is_empty() && !pe.is_lib && data.len() > 4096 {
                out.push(h("PE-No-Imports", &[], 15));
            }
        }
        Ok(Object::Mach(goblin::mach::Mach::Binary(m))) => {
            if let Ok(imps) = m.imports() {
                for i in imps {
                    set.insert(i.name.to_string());
                }
            }
        }
        Ok(Object::Mach(goblin::mach::Mach::Fat(fat))) => {
            for arch in fat.into_iter().flatten() {
                if let goblin::mach::SingleArch::MachO(m) = arch {
                    if let Ok(imps) = m.imports() {
                        for i in imps {
                            set.insert(i.name.to_string());
                        }
                    }
                }
            }
        }
        Ok(Object::Elf(elf)) => {
            for sym in elf.dynsyms.iter() {
                if sym.is_import() {
                    if let Some(n) = elf.dynstrtab.get_at(sym.st_name) {
                        set.insert(n.to_string());
                    }
                }
            }
        }
        _ => {}
    }
    set
}

/// Obfuscated scripts.
pub fn script(data: &[u8], kind: FileKind) -> Vec<Finding> {
    let mut out = Vec::new();
    if !matches!(kind, FileKind::Script | FileKind::Html | FileKind::Text | FileKind::Plist) {
        return out;
    }
    let sample = &data[..data.len().min(4 * 1024 * 1024)];

    // Long contiguous base64 runs
    let mut run = 0usize;
    let mut longest = 0usize;
    for &b in sample {
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let text = String::from_utf8_lossy(sample).to_ascii_lowercase();
    let decodes =
        ["base64 -d", "base64 --decode", "base64 -d", "frombase64string", "atob(", "b64decode", "base64_decode"];
    let execs = [
        "eval(",
        "exec(",
        "| sh",
        "|sh",
        "| bash",
        "| zsh",
        "iex ",
        "iex(",
        "invoke-expression",
        "osascript",
        "system(",
        "popen(",
        "new function(",
    ];
    // Large JS bundles almost always contain "atob(" and "eval(" somewhere, so only count it
    // when a decode call and an exec call sit within a short window (≤ 200 chars) of each other.
    let near = |a: &str| {
        text.match_indices(a).take(200).any(|(i, _)| {
            let lo = text.floor_char_boundary(i.saturating_sub(200));
            let hi = text.ceil_char_boundary((i + 200).min(text.len()));
            execs.iter().any(|e| text[lo..hi].contains(e))
        })
    };
    if longest >= 400 && kind != FileKind::Html && decodes.iter().any(|d| near(d)) {
        out.push(h("Script-Base64-Exec", &[("length", &longest)], 35));
    } else if longest >= 2000 && kind == FileKind::Script {
        out.push(h("Script-Large-Blob", &[("length", &longest)], 10));
    }
    let fromcc = text.matches("fromcharcode").count() + text.matches("chr(").count();
    // Density: > 40 calls and > 1 per KB (a few dozen in a large JS bundle is normal).
    if fromcc > 40 && fromcc * 1024 > sample.len() {
        out.push(h("Script-CharCode-Obfuscation", &[], 20));
    }
    let n = &*NEEDLES;
    if text.contains(&n.osascript) && text.contains(&n.display_dialog) && text.contains(&n.hidden_answer) {
        out.push(h("Script-Password-Prompt", &[], 40));
    }
    if n.xattr_strip.iter().any(|x| text.contains(x.as_str())) && (text.contains("curl") || text.contains("wget")) {
        out.push(h("Script-Gatekeeper-Bypass", &[], 25));
    }
    out
}

/// Malware marker strings are stored REVERSED and rebuilt at runtime, so Spinehog's own
/// executable never contains them in clear text (no self-detection, no false alarms from other AVs).
struct Needles {
    osascript: String,
    display_dialog: String,
    hidden_answer: String,
    xattr_strip: Vec<String>,
}

pub(crate) fn unrev(s: &str) -> String {
    s.chars().rev().collect()
}

static NEEDLES: once_cell::sync::Lazy<Needles> = once_cell::sync::Lazy::new(|| Needles {
    osascript: unrev("tpircsaso"),
    display_dialog: unrev("golaid yalpsid"),
    hidden_answer: unrev("rewsna neddih"),
    xattr_strip: ["c- rttax", "enitnaraug.elppa.moc d- rttax", "enitnaraug.elppa.moc dr- rttax"]
        .iter()
        .map(|x| unrev(x))
        .collect(),
});

/// Context-aware evaluation of the code signature.
pub fn signature(sig: &SignInfo, kind: FileKind, downloaded: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let s = |n: &str, d: String, sc: i32| Finding::new("signature", n, d, sc);
    match sig.status {
        SignStatus::Valid if sig.is_platform => out.push(s("Platform-Signed", sig.summary(), -40)),
        SignStatus::Valid => {
            let bonus = if sig.detail.is_some() {
                0
            } else if sig.notarized == Some(true) {
                -30
            } else {
                -15
            };
            let desc = match &sig.detail {
                Some(_) => format!("{} · {}", sig.summary(), sig.detail_text().unwrap_or_default()),
                None => sig.summary(),
            };
            out.push(s("Signed", desc, bonus));
        }
        SignStatus::Revoked => out.push(s("Revoked-Certificate", tr!("finding.Revoked-Certificate"), 70)),
        SignStatus::Invalid => {
            // Modified resources (images, scripts, config) weigh less than a modified executable.
            let resource_only = sig.detail.as_deref().is_some_and(|d| {
                d.starts_with("file ")
                    && !d.contains("/MacOS/")
                    && !d.ends_with(".dylib")
                    && !d.contains(".framework/Versions/A/")
            });
            out.push(s(
                "Invalid-Signature",
                format!(
                    "{}{}",
                    if resource_only {
                        tr!("finding.Invalid-Signature.resource")
                    } else {
                        tr!("finding.Invalid-Signature.code")
                    },
                    sig.detail_text().map(|d| format!(" ({d})")).unwrap_or_default()
                ),
                if resource_only { 20 } else { 40 },
            ))
        }
        SignStatus::AdHoc if downloaded => out.push(s("AdHoc-Downloaded", tr!("finding.AdHoc-Downloaded"), 20)),
        SignStatus::AdHoc => out.push(s("AdHoc", sig.summary(), 5)),
        SignStatus::Unsigned if downloaded && kind.is_executable() => {
            out.push(s("Unsigned-Downloaded", tr!("finding.Unsigned-Downloaded"), 20))
        }
        SignStatus::Unsigned if kind.is_executable() => out.push(s("Unsigned", tr!("finding.Unsigned"), 5)),
        SignStatus::Untrusted => out.push(s("Untrusted-Signature", sig.summary(), 15)),
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn detects_double_extension_and_rtlo() {
        let f = name_tricks(&PathBuf::from("/x/Hoa_don.pdf.exe"), FileKind::Pe);
        assert!(f.iter().any(|x| x.name == "Double-Extension"));
        let f = name_tricks(&PathBuf::from("/x/photo\u{202E}gpj.exe"), FileKind::Pe);
        assert!(f.iter().any(|x| x.name == "RTLO-Filename"));
        assert!(name_tricks(&PathBuf::from("/x/report.final.pdf"), FileKind::Pdf).is_empty());
    }

    #[test]
    fn detects_base64_exec_script() {
        let blob = "QUFB".repeat(150);
        let s = format!("#!/bin/sh\necho {blob} | base64 -d | sh\n");
        let f = script(s.as_bytes(), FileKind::Script);
        assert!(f.iter().any(|x| x.name == "Script-Base64-Exec"));
    }
}
