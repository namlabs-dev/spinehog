//! Event log (JSON Lines) shared by the GUI app, the CLI and the background service.

use crate::paths::AppPaths;
use crate::scanner::ScanSummary;
use crate::tr;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub time: String,
    /// detected | quarantined | restored | deleted | persistence_new | scan_completed | agent_started | agent_stopped | error
    pub kind: String,
    pub target: String,
    pub detail: String,
}

const MAX_EVENTS_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SCANS_BYTES: u64 = 16 * 1024 * 1024;

/// Drop the oldest lines once the log exceeds `max` bytes, keeping about half (always the newest line).
fn rotate(path: &std::path::Path, max: u64) {
    if std::fs::metadata(path).map(|m| m.len() <= max).unwrap_or(true) {
        return;
    }
    let Ok(all) = std::fs::read(path) else { return };
    let from = all.len().saturating_sub((max / 2) as usize);
    let cut = all[from..].iter().position(|&b| b == b'\n').map(|i| from + i + 1).unwrap_or(0);
    let cut = if cut >= all.len() {
        // The last line alone is longer than half the limit.
        all[..all.len().saturating_sub(1)].iter().rposition(|&b| b == b'\n').map(|i| i + 1).unwrap_or(0)
    } else {
        cut
    };
    if cut > 0 {
        let _ = crate::util::write_atomic(path, &all[cut..]);
    }
}

fn append(path: &std::path::Path, line: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{line}");
    }
}

pub fn record(paths: &AppPaths, kind: &str, target: &str, detail: &str) {
    let ev =
        Event { time: crate::util::now_rfc3339(), kind: kind.into(), target: target.into(), detail: detail.into() };
    if let Ok(s) = serde_json::to_string(&ev) {
        append(&paths.history, &s);
        rotate(&paths.history, MAX_EVENTS_BYTES);
    }
}

pub fn recent(paths: &AppPaths, limit: usize) -> Vec<Event> {
    read_tail(&paths.history, limit)
}

pub fn record_scan(paths: &AppPaths, s: &ScanSummary) {
    if let Ok(line) = serde_json::to_string(s) {
        append(&paths.scans, &line);
        rotate(&paths.scans, MAX_SCANS_BYTES);
    }
    record(
        paths,
        "scan_completed",
        &match &s.profile {
            crate::scanner::ScanProfile::Quick => tr!("history.scan_quick"),
            crate::scanner::ScanProfile::Full => tr!("history.scan_full"),
            crate::scanner::ScanProfile::Custom(p) => tr!(
                "history.scan_custom",
                paths = p.iter().map(|x| x.display().to_string()).collect::<Vec<_>>().join(", ")
            ),
        },
        &if s.cancelled {
            tr!("history.scan_detail_cancelled", files = s.files_scanned, threats = s.threats.len())
        } else {
            tr!("history.scan_detail", files = s.files_scanned, threats = s.threats.len())
        },
    );
}

pub fn recent_scans(paths: &AppPaths, limit: usize) -> Vec<ScanSummary> {
    read_tail(&paths.scans, limit)
}

fn read_tail<T: for<'de> Deserialize<'de>>(path: &std::path::Path, limit: usize) -> Vec<T> {
    let Ok(f) = std::fs::File::open(path) else { return Vec::new() };
    let lines: Vec<String> = std::io::BufReader::new(f).lines().map_while(Result::ok).collect();
    lines.iter().rev().take(limit).filter_map(|l| serde_json::from_str(l).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_keeps_newest_lines_whole() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("log.jsonl");
        for i in 0..100 {
            append(&p, &format!("{i:03}"));
        }
        rotate(&p, 200);
        let s = std::fs::read_to_string(&p).unwrap();
        assert!(s.len() <= 100 && s.ends_with("099\n"));
        assert!(s.lines().all(|l| l.len() == 3));
        append(&p, &"x".repeat(500));
        rotate(&p, 200);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), format!("{}\n", "x".repeat(500)));
    }
}
