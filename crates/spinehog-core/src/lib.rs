//! Spinehog — multi-layer malware scanning engine.
//!
//! Detection layers (in order of increasing cost):
//! 1. `hashdb`     — SHA-256/MD5 lookup against known malware samples.
//! 2. `rules`      — YARA rules (YARA-X, pure Rust): built-in set + user rules.
//! 3. `heuristics` — entropy/packers, deceptive file names, risky locations, dangerous APIs (PE/Mach-O/ELF).
//! 4. `signature`  — code signing / notarization (macOS codesign + spctl, Windows Authenticode).
//! 5. `online`     — hash lookup on VirusTotal / MalwareBazaar (optional, only the hash is sent).
//!
//! Besides file scanning: persistence enumeration (`persistence`), quarantine (`quarantine`),
//! real-time monitoring (`monitor`), history (`history`), background service (`service`)
//! and localization of every user-facing string (`i18n`).

#![cfg_attr(target_os = "android", allow(dead_code))] // helpers for the desktop systems

pub mod android;
pub mod config;
pub mod datashield;
mod embedded;
pub mod filetype;
pub mod hashdb;
pub mod heuristics;
pub mod history;
pub mod i18n;
pub mod monitor;
pub mod network;
pub mod online;
pub mod paths;
pub mod persistence;
pub mod posture;
pub mod privacy;
pub mod processes;
pub mod quarantine;
pub mod ransomware;
pub mod rules;
pub mod scanner;
pub mod service;
pub mod shredder;
pub mod signature;
pub mod util;

use serde::{Deserialize, Serialize};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Risk score thresholds (0–100).
pub const SUSPICIOUS_THRESHOLD: u32 = 30;
pub const MALICIOUS_THRESHOLD: u32 = 70;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

impl Verdict {
    pub fn from_score(score: u32) -> Self {
        if score >= MALICIOUS_THRESHOLD {
            Verdict::Malicious
        } else if score >= SUSPICIOUS_THRESHOLD {
            Verdict::Suspicious
        } else {
            Verdict::Clean
        }
    }

    /// Stable identifier, also used as the i18n key suffix (`verdict.<code>`).
    pub fn code(&self) -> &'static str {
        match self {
            Verdict::Clean => "clean",
            Verdict::Suspicious => "suspicious",
            Verdict::Malicious => "malicious",
        }
    }

    /// Localized label in the current language.
    pub fn label(&self) -> String {
        i18n::t(&format!("verdict.{}", self.code()), &[])
    }
}

/// One indicator reported by a detection layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// hash | yara | heuristic | signature | online | archive | persistence | info
    pub engine: String,
    pub name: String,
    pub description: String,
    /// Score contribution (negative for trust signals, e.g. an Apple signature).
    pub score: i32,
}

impl Finding {
    pub fn new(engine: &str, name: impl Into<String>, description: impl Into<String>, score: i32) -> Self {
        Self { engine: engine.into(), name: name.into(), description: description.into(), score }
    }

    /// Finding whose description is the localized `finding.<name>` message.
    pub fn localized(engine: &str, name: &str, args: &[(&str, &dyn std::fmt::Display)], score: i32) -> Self {
        Self::new(engine, name, i18n::t(&format!("finding.{name}"), args), score)
    }
}

/// Sums the findings and clamps the result to 0–100.
/// A "certain" finding (score >= 100) always yields malicious; signatures cannot offset it.
pub fn aggregate_score(findings: &[Finding]) -> u32 {
    if findings.iter().any(|f| f.score >= 100) {
        return 100;
    }
    let total: i32 = findings.iter().map(|f| f.score).sum();
    total.clamp(0, 100) as u32
}
