//! File type detection by magic bytes (the extension is not trusted).

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    MachO,
    MachOFat,
    Pe,
    Elf,
    Script,
    Zip,
    Ole,
    Pdf,
    Lnk,
    Xar,
    Dmg,
    Plist,
    Html,
    Text,
    Other,
}

impl FileKind {
    pub fn is_executable(&self) -> bool {
        matches!(self, FileKind::MachO | FileKind::MachOFat | FileKind::Pe | FileKind::Elf)
    }

    /// Localized, human-readable label.
    pub fn label(&self) -> String {
        let s: &str = match self {
            FileKind::MachO => "Mach-O (macOS)",
            FileKind::MachOFat => "Mach-O Universal (macOS)",
            FileKind::Pe => "PE (Windows .exe/.dll)",
            FileKind::Elf => "ELF (Linux)",
            FileKind::Script => "Script",
            FileKind::Zip => "ZIP / Office OOXML / JAR",
            FileKind::Ole => return crate::tr!("filetype.ole"),
            FileKind::Pdf => "PDF",
            FileKind::Lnk => "Windows Shortcut (.lnk)",
            FileKind::Xar => return crate::tr!("filetype.pkg"),
            FileKind::Dmg => return crate::tr!("filetype.dmg"),
            FileKind::Plist => "Property list",
            FileKind::Html => "HTML",
            FileKind::Text => return crate::tr!("filetype.text"),
            FileKind::Other => return crate::tr!("filetype.other"),
        };
        s.to_string()
    }
}

const SCRIPT_EXT: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "command",
    "py",
    "pl",
    "rb",
    "php",
    "js",
    "jse",
    "vbs",
    "vbe",
    "wsf",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "hta",
    "applescript",
    "scpt",
    "jxa",
    "lua",
];

/// Extensions worth scanning in quick-scan mode.
const INTERESTING_EXT: &[&str] = &[
    "exe", "dll", "scr", "sys", "msi", "com", "cpl", "lnk", "jar", "app", "dylib", "so", "bin", "elf", "pkg", "dmg",
    "zip", "docm", "xlsm", "pptm", "doc", "xls", "ppt", "rtf", "pdf", "iso", "img", "plist", "html", "htm", "svg",
    "desktop", "service", "timer", "crx", "xpi", "apk",
];

pub fn detect(head: &[u8], path: &Path) -> FileKind {
    let u32be = |b: &[u8]| -> u32 { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) };
    if head.len() >= 4 {
        let m = u32be(head);
        match m {
            0xFEEDFACE | 0xFEEDFACF | 0xCEFAEDFE | 0xCFFAEDFE => return FileKind::MachO,
            // 0xCAFEBABE is also Java .class: a Mach-O fat binary has a small architecture count (< 20).
            0xCAFEBABE | 0xCAFEBABF if head.len() >= 8 && u32be(&head[4..8]) < 20 => return FileKind::MachOFat,
            0x7F454C46 => return FileKind::Elf,
            0x504B0304 | 0x504B0506 | 0x504B0708 => return FileKind::Zip,
            0xD0CF11E0 => return FileKind::Ole,
            0x25504446 => return FileKind::Pdf,
            0x4C000000 if head.len() >= 8 && head[4..8] == [0x01, 0x14, 0x02, 0x00] => return FileKind::Lnk,
            0x78617221 => return FileKind::Xar,
            _ => {}
        }
    }
    if head.len() >= 2 && head[0] == b'M' && head[1] == b'Z' {
        return FileKind::Pe;
    }
    if head.starts_with(b"#!") {
        return FileKind::Script;
    }
    if head.starts_with(b"bplist00") || (head.starts_with(b"<?xml") && contains(head, b"<!DOCTYPE plist")) {
        return FileKind::Plist;
    }
    let ext = ext_lower(path);
    if ext == "dmg" {
        return FileKind::Dmg;
    }
    if SCRIPT_EXT.contains(&ext.as_str()) {
        return FileKind::Script;
    }
    let lower: Vec<u8> = head.iter().take(512).map(|b| b.to_ascii_lowercase()).collect();
    if contains(&lower, b"<html") || contains(&lower, b"<!doctype html") || contains(&lower, b"<script") {
        return FileKind::Html;
    }
    if !head.is_empty()
        && head
            .iter()
            .take(512)
            .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80)
    {
        return FileKind::Text;
    }
    FileKind::Other
}

pub fn is_interesting(kind: FileKind, path: &Path) -> bool {
    if !matches!(kind, FileKind::Text | FileKind::Other) {
        return true;
    }
    INTERESTING_EXT.contains(&ext_lower(path).as_str())
}

pub fn ext_lower(path: &Path) -> String {
    path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}
