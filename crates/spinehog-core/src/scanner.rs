//! Scan coordinator: walks directories, runs the detection layers in parallel, aggregates the results.

use crate::android::{self, AppRef};
use crate::config::Config;
use crate::filetype::{self, FileKind};
use crate::hashdb::HashDb;
use crate::paths::{self, AppPaths};
use crate::rules::{self, RuleSet};
use crate::signature::{self, SignInfo};
use crate::{aggregate_score, heuristics, tr, Finding, Verdict};
use parking_lot::Mutex;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReport {
    pub path: String,
    /// Name of the member inside an archive (if any).
    pub member: Option<String>,
    pub size: u64,
    pub sha256: String,
    pub md5: String,
    pub kind: FileKind,
    pub kind_label: String,
    pub signature: Option<SignInfo>,
    pub downloaded_from: Option<String>,
    /// The installed Android app this package file belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppRef>,
    pub findings: Vec<Finding>,
    pub score: u32,
    pub verdict: Verdict,
    pub scanned_at: String,
}

impl FileReport {
    pub fn headline(&self) -> String {
        self.findings
            .iter()
            .filter(|f| f.score > 0)
            .max_by_key(|f| f.score)
            .map(|f| f.name.clone())
            .unwrap_or_else(|| "-".into())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "paths", rename_all = "lowercase")]
pub enum ScanProfile {
    Quick,
    Full,
    Custom(Vec<PathBuf>),
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanProgress {
    pub files_scanned: u64,
    pub files_skipped: u64,
    pub threats: u64,
    pub bytes: u64,
    pub current: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub id: String,
    pub profile: ScanProfile,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub files_scanned: u64,
    pub files_skipped: u64,
    pub errors: u64,
    pub bytes: u64,
    pub cancelled: bool,
    pub threats: Vec<FileReport>,
    /// Files and folders that could not be checked (or only partly), with the reason. Capped; see `unchecked_total`.
    #[serde(default)]
    pub unchecked: Vec<Unchecked>,
    #[serde(default)]
    pub unchecked_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Unchecked {
    pub path: String,
    /// permission | read_error | private_folder | large_file | archive_partial | rule_error
    pub reason: String,
}

struct Target {
    roots: Vec<PathBuf>,
    max_depth: usize,
    interesting_only: bool,
}

pub struct Engine {
    pub paths: AppPaths,
    pub config: Config,
    pub rules: Arc<RuleSet>,
    pub hashdb: HashDb,
}

impl Engine {
    pub fn load(paths: AppPaths) -> Self {
        let config = Config::load(&paths);
        let rules = rules::load(&paths);
        let hashdb = HashDb::load(&paths);
        Self { paths, config, rules, hashdb }
    }

    pub fn new_scanner(&self) -> yara_x::Scanner<'_> {
        let mut s = yara_x::Scanner::new(&self.rules.rules);
        s.set_timeout(Duration::from_secs(15));
        s
    }

    /// Scan one file. Returns None when skipped (not a regular file, excluded, not worth scanning…).
    pub fn scan_file(&self, sc: &mut yara_x::Scanner<'_>, path: &Path, interesting_only: bool) -> Option<FileReport> {
        self.try_scan_file(sc, path, interesting_only).ok().flatten()
    }

    /// Like `scan_file`, but tells "nothing to scan" (`Ok(None)`) apart from "could not be read" (`Err`).
    pub fn try_scan_file(
        &self,
        sc: &mut yara_x::Scanner<'_>,
        path: &Path,
        interesting_only: bool,
    ) -> std::io::Result<Option<FileReport>> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            // Deleted between listing and scanning: nothing left to check.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !meta.is_file() || meta.len() == 0 || self.config.is_excluded(path) || path.starts_with(&self.paths.data) {
            return Ok(None);
        }
        let size = meta.len();
        let mut f = std::fs::File::open(path)?;
        let mut head = vec![0u8; 4096.min(size as usize)];
        f.read_exact(&mut head)?;
        let kind = filetype::detect(&head, path);
        if interesting_only && !filetype::is_interesting(kind, path) && !in_persistence_dir(path) {
            return Ok(None);
        }

        let max = self.config.max_bytes();
        let mut findings = Vec::new();
        let (sha256, md5, data) = if size > max {
            let sha = crate::util::sha256_file(path).map_err(std::io::Error::other)?;
            findings.push(Finding::localized("info", "Large-File", &[("size", &self.config.max_file_size_mb)], 0));
            // Too big to load completely: the rules still run on the beginning of the file.
            f.by_ref().take(LARGE_FILE_PREFIX).read_to_end(&mut head)?;
            findings.extend(self.yara_findings(sc, &head, path, kind));
            (sha, String::new(), None)
        } else {
            let mut data = head;
            f.read_to_end(&mut data)?;
            (crate::util::sha256_bytes(&data), crate::util::md5_bytes(&data), Some(data))
        };

        let downloaded_from = signature::download_origin(path);
        let mut report = FileReport {
            path: path.to_string_lossy().into_owned(),
            member: None,
            size,
            sha256,
            md5,
            kind,
            kind_label: kind.label(),
            signature: None,
            downloaded_from: downloaded_from.clone(),
            app: android::installed_app(path).map(|a| AppRef { package: a.package, label: a.label }),
            findings: Vec::new(),
            score: 0,
            verdict: Verdict::Clean,
            scanned_at: crate::util::now_rfc3339(),
        };

        if self.config.allowlist.iter().any(|a| a.eq_ignore_ascii_case(&report.sha256)) {
            report.findings.push(Finding::localized("info", "Allowlisted", &[], 0));
            return Ok(Some(report));
        }

        findings.extend(heuristics::name_tricks(path, kind));
        findings.extend(heuristics::location(path, kind));
        if kind == FileKind::Zip {
            if let Some(m) = android::read_manifest(std::io::BufReader::new(std::fs::File::open(path)?)) {
                report.kind_label = tr!("filetype.apk");
                findings.extend(android::judge(&m, path));
                // Nothing is lost by the size limit: every file inside the package is still checked.
                if self.config.scan_archives {
                    findings.retain(|f| f.name != "Large-File");
                }
            }
        }
        if let Some(data) = &data {
            findings.extend(self.content_findings(sc, data, path, kind, &report.sha256, &report.md5));
            if kind == FileKind::Zip && self.config.scan_archives {
                findings.extend(self.scan_zip(sc, std::io::Cursor::new(data)));
            }
        } else {
            if let Some(name) = self.hashdb.lookup(&report.sha256, "") {
                findings.push(Finding::new("hash", name, tr!("finding.Known-Malware"), 100));
            }
            if kind == FileKind::Zip && self.config.scan_archives {
                findings.extend(self.scan_zip(sc, std::io::BufReader::new(std::fs::File::open(path)?)));
            }
        }

        if self.config.check_signatures && kind.is_executable() {
            if let Some(sig) = signature::check(path) {
                findings.extend(heuristics::signature(&sig, kind, downloaded_from.is_some()));
                report.signature = Some(sig);
            }
        }

        report.score = aggregate_score(&findings);
        report.verdict = Verdict::from_score(report.score);

        if report.verdict != Verdict::Clean
            && self.config.online_lookup_on_scan
            && !self.config.virustotal_api_key.is_empty()
        {
            if let Ok(r) = crate::online::virustotal(&self.config.virustotal_api_key, &report.sha256) {
                if let Some(f) = r.as_finding() {
                    findings.push(f);
                    report.score = aggregate_score(&findings);
                    report.verdict = Verdict::from_score(report.score);
                }
            }
        }
        report.findings = findings;
        Ok(Some(report))
    }

    /// Content-based layers: hash, YARA, structural/script heuristics.
    fn content_findings(
        &self,
        sc: &mut yara_x::Scanner<'_>,
        data: &[u8],
        path: &Path,
        kind: FileKind,
        sha: &str,
        md5: &str,
    ) -> Vec<Finding> {
        let mut out = Vec::new();
        if let Some(name) = self.hashdb.lookup(sha, md5) {
            out.push(Finding::new("hash", name, tr!("finding.Known-Malware"), 100));
        }
        out.extend(self.yara_findings(sc, data, path, kind));
        out.extend(heuristics::binary(data, kind));
        out.extend(heuristics::script(data, kind));
        if is_document(path, kind) {
            cap_document_score(&mut out);
        }
        out
    }

    fn yara_findings(&self, sc: &mut yara_x::Scanner<'_>, data: &[u8], path: &Path, kind: FileKind) -> Vec<Finding> {
        let mut out = Vec::new();
        // Do not run YARA on YARA rule files themselves (they contain the signature strings → false positives).
        let ext = filetype::ext_lower(path);
        if !matches!(ext.as_str(), "yar" | "yara" | "yr") {
            match sc.scan(data) {
                Ok(res) => {
                    for r in res.matching_rules() {
                        let mut sev = String::from("medium");
                        let mut desc = String::new();
                        for (k, v) in r.metadata() {
                            if let yara_x::MetaValue::String(s) = v {
                                match k {
                                    "severity" => sev = s.to_string(),
                                    "description" => desc = s.to_string(),
                                    _ => {}
                                }
                            }
                        }
                        let ns = r.namespace();
                        // Apple's XProtect rules each name one known macOS malware family: as strong as a hash match.
                        if rules::is_xprotect_ns(ns) {
                            let family = if desc.is_empty() { r.identifier().to_string() } else { desc };
                            out.push(Finding::new(
                                "xprotect",
                                format!("XProtect: {family}"),
                                tr!("finding.xprotect"),
                                100,
                            ));
                            continue;
                        }
                        // Built-in rules carry English metadata; other languages come from the catalog.
                        if ns == "default" {
                            if let Some(local) = rules::localized_description(r.identifier()) {
                                desc = local;
                            }
                        }
                        let name = if ns == "default" {
                            r.identifier().to_string()
                        } else {
                            format!("{ns}.{}", r.identifier())
                        };
                        let mut score = rules::severity_score(&sev);
                        let doc = matches!(kind, FileKind::Html | FileKind::Text | FileKind::Pdf | FileKind::Other);
                        // A document that quotes an attack (article, README, note) runs nothing by itself. Built-in
                        // rules only raise suspicion there; hashes, XProtect and the user's own rules keep full weight.
                        let quoted = ns == "default" && is_document(path, kind) && r.identifier() != EICAR_RULE;
                        if (doc && score < 75) || quoted {
                            score = score * 2 / 5;
                            desc = format!("{desc} ({})", tr!("finding.yara.in_document"));
                        }
                        out.push(Finding::new("yara", name, desc, score));
                    }
                }
                Err(e) => out.push(Finding::new("info", "YARA-Error", e.to_string(), 0)),
            }
        }
        out
    }

    /// Scan inside a ZIP file, including ZIP files nested in it, with zip-bomb limits.
    fn scan_zip<R: Read + std::io::Seek>(&self, sc: &mut yara_x::Scanner<'_>, reader: R) -> Vec<Finding> {
        let mut walk = ZipWalk::default();
        self.walk_zip(sc, reader, "", 0, &mut walk);
        let ZipWalk { mut out, mut hits, encrypted_exec, not_checked, .. } = walk;
        // Do not add up the scores of many members: a large package (VSIX/JAR) with dozens of JS files
        // matching the same weak heuristic is not more malicious. Only the heaviest member counts.
        hits.sort_by_key(|h| std::cmp::Reverse((h.3, h.2)));
        let n = hits.len();
        for (idx, (name, top, s, strong)) in hits.into_iter().enumerate() {
            if idx >= 8 {
                out.push(Finding::new(
                    "archive",
                    tr!("finding.archive.more", count = n - 8),
                    tr!("finding.archive.same_kind"),
                    0,
                ));
                break;
            }
            let score = if idx > 0 {
                0
            } else if strong {
                s
            } else {
                s / 2
            };
            let what = if strong { Verdict::from_score(s).label() } else { tr!("finding.archive.weak") };
            out.push(Finding::new(
                "archive",
                format!("{name} → {top}"),
                tr!("finding.archive.member", what = what),
                score as i32,
            ));
        }
        if !encrypted_exec.is_empty() {
            out.push(Finding::new(
                "heuristic",
                "Encrypted-Archive-Executable",
                tr!("finding.Encrypted-Archive-Executable", files = encrypted_exec.join(", ")),
                30,
            ));
        }
        if not_checked > 0 {
            out.push(Finding::localized("info", "Archive-Incomplete", &[("count", &not_checked)], 0));
        }
        out
    }

    fn walk_zip<R: Read + std::io::Seek>(
        &self,
        sc: &mut yara_x::Scanner<'_>,
        reader: R,
        prefix: &str,
        depth: usize,
        walk: &mut ZipWalk,
    ) {
        let Ok(mut zip) = zip::ZipArchive::new(reader) else {
            walk.not_checked += 1;
            return;
        };
        let per_file_max = self.config.max_bytes().min(64 * 1024 * 1024);
        for i in 0..zip.len() {
            if walk.entries >= ZIP_MAX_ENTRIES || walk.total > ZIP_MAX_TOTAL {
                walk.not_checked += (zip.len() - i) as u64;
                return;
            }
            walk.entries += 1;
            let (raw_name, encrypted) = match zip.by_index_raw(i) {
                // A malformed name must not hide an entry from the scan.
                Ok(r) => {
                    let name = r
                        .name()
                        .map_or_else(|_| String::from_utf8_lossy(r.name_raw()).into_owned(), |n| n.into_owned());
                    (name, r.encrypted())
                }
                Err(_) => {
                    walk.not_checked += 1;
                    continue;
                }
            };
            let name = format!("{prefix}{raw_name}");
            if encrypted {
                let rp = Path::new(&raw_name);
                if filetype::detect(&[], rp) == FileKind::Script
                    || ["exe", "scr", "app", "dmg", "pkg", "lnk", "js", "vbs", "msi", "bat", "cmd", "iso"]
                        .contains(&filetype::ext_lower(rp).as_str())
                {
                    walk.encrypted_exec.push(name);
                }
                walk.not_checked += 1;
                continue;
            }
            let mut entry = match zip.by_index(i) {
                Ok(e) => e,
                Err(_) => {
                    walk.not_checked += 1;
                    continue;
                }
            };
            if entry.is_dir() || entry.size() == 0 {
                continue;
            }
            // Abnormal compression ratio → skip (zip bomb)
            if entry.compressed_size() > 0 && entry.size() / entry.compressed_size().max(1) > 200 {
                walk.out.push(Finding::localized("heuristic", "Zip-Bomb-Ratio", &[("name", &name)], 10));
                walk.not_checked += 1;
                continue;
            }
            let mut buf = Vec::with_capacity(entry.size().min(1 << 20) as usize);
            if entry.by_ref().take(per_file_max).read_to_end(&mut buf).is_err() {
                walk.not_checked += 1;
                continue;
            }
            walk.total += buf.len() as u64;
            // Too big to hold in memory: the rules run on the beginning, the hashes cover the whole file.
            let oversized = entry.size() > per_file_max;
            let (sha, md5) = if oversized {
                walk.not_checked += 1;
                let left = ZIP_MAX_TOTAL.saturating_sub(walk.total);
                match crate::util::hash_stream(&buf, entry.by_ref().take(left)) {
                    Ok((sha, md5, n)) => {
                        walk.total += n;
                        (sha, md5)
                    }
                    Err(_) => (String::new(), String::new()),
                }
            } else {
                (crate::util::sha256_bytes(&buf), crate::util::md5_bytes(&buf))
            };
            drop(entry);
            let mp = PathBuf::from(&raw_name);
            let k = filetype::detect(&buf[..buf.len().min(4096)], &mp);
            let mut f = heuristics::name_tricks(&mp, k);
            f.extend(self.content_findings(sc, &buf, &mp, k, &sha, &md5));
            let s = aggregate_score(&f);
            if s >= crate::SUSPICIOUS_THRESHOLD {
                let top = f
                    .iter()
                    .filter(|x| x.score > 0)
                    .max_by_key(|x| x.score)
                    .map(|x| x.name.clone())
                    .unwrap_or_default();
                let strong = f
                    .iter()
                    .any(|x| matches!(x.engine.as_str(), "hash" | "xprotect") || (x.engine == "yara" && x.score >= 75));
                walk.hits.push((name.clone(), top, s, strong));
            }
            if k == FileKind::Zip && !oversized {
                if depth + 1 < ZIP_MAX_DEPTH {
                    self.walk_zip(sc, std::io::Cursor::new(&buf), &format!("{name}/"), depth + 1, walk);
                } else {
                    walk.not_checked += 1;
                }
            }
        }
    }

    pub fn run_scan<P, T>(&self, profile: ScanProfile, cancel: &AtomicBool, on_progress: P, on_threat: T) -> ScanSummary
    where
        P: Fn(&ScanProgress) + Sync,
        T: Fn(&FileReport) + Sync,
    {
        let started = Instant::now();
        let started_at = crate::util::now_rfc3339();
        let scanned = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);
        let errors = AtomicU64::new(0);
        let unchecked: Mutex<Vec<Unchecked>> = Mutex::new(Vec::new());
        let unchecked_total = AtomicU64::new(0);
        let note_unchecked = |path: &Path, reason: &str| {
            unchecked_total.fetch_add(1, Ordering::Relaxed);
            let mut u = unchecked.lock();
            if u.len() < MAX_UNCHECKED {
                u.push(Unchecked { path: path.to_string_lossy().into_owned(), reason: reason.into() });
            }
        };
        let bytes = AtomicU64::new(0);
        let threats: Mutex<Vec<FileReport>> = Mutex::new(Vec::new());
        let last_emit = Mutex::new(Instant::now() - Duration::from_secs(1));
        let current = Mutex::new(String::new());

        let emit = |force: bool| {
            let mut le = last_emit.lock();
            if force || le.elapsed() >= Duration::from_millis(120) {
                *le = Instant::now();
                on_progress(&ScanProgress {
                    files_scanned: scanned.load(Ordering::Relaxed),
                    files_skipped: skipped.load(Ordering::Relaxed),
                    threats: threats.lock().len() as u64,
                    bytes: bytes.load(Ordering::Relaxed),
                    current: current.lock().clone(),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                });
            }
        };

        for t in targets_for(&profile) {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let data_dir = self.paths.data.clone();
            let quick = t.interesting_only;
            let note = &note_unchecked;
            let walker = t.roots.iter().filter(|r| r.exists()).flat_map(|root| {
                let data_dir = data_dir.clone();
                walkdir::WalkDir::new(root).follow_links(false).max_depth(t.max_depth).into_iter().filter_entry(
                    move |e| {
                        if e.path().starts_with(&data_dir) {
                            return false;
                        }
                        match skip_dir(root, e.path(), quick) {
                            Skip::No => true,
                            Skip::Silent => false,
                            Skip::Private => {
                                note(e.path(), "private_folder");
                                false
                            }
                        }
                    },
                )
            });

            walker.par_bridge().for_each_init(
                || self.new_scanner(),
                |sc, entry| {
                    if cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let entry = match entry {
                        Ok(e) => e,
                        Err(e) => {
                            errors.fetch_add(1, Ordering::Relaxed);
                            if let Some(p) = e.path() {
                                note_unchecked(p, io_reason(e.io_error()));
                            }
                            return;
                        }
                    };
                    if !entry.file_type().is_file() {
                        return;
                    }
                    match self.try_scan_file(sc, entry.path(), t.interesting_only) {
                        Ok(Some(r)) => {
                            for f in &r.findings {
                                match f.name.as_str() {
                                    "Large-File" => note_unchecked(entry.path(), "large_file"),
                                    "Archive-Incomplete" => note_unchecked(entry.path(), "archive_partial"),
                                    "YARA-Error" => note_unchecked(entry.path(), "rule_error"),
                                    _ => {}
                                }
                            }
                            scanned.fetch_add(1, Ordering::Relaxed);
                            bytes.fetch_add(r.size, Ordering::Relaxed);
                            if r.verdict != Verdict::Clean {
                                on_threat(&r);
                                threats.lock().push(r);
                            }
                        }
                        Ok(None) => {
                            skipped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            errors.fetch_add(1, Ordering::Relaxed);
                            note_unchecked(entry.path(), io_reason(Some(&e)));
                        }
                    }
                    if let Some(mut c) = current.try_lock() {
                        *c = entry.path().to_string_lossy().into_owned();
                    }
                    emit(false);
                },
            );
        }
        emit(true);

        let mut threats = threats.into_inner();
        threats.sort_by(|a, b| b.score.cmp(&a.score).then(a.path.cmp(&b.path)));
        let summary = ScanSummary {
            id: uuid::Uuid::new_v4().to_string(),
            profile,
            started_at,
            finished_at: crate::util::now_rfc3339(),
            duration_ms: started.elapsed().as_millis() as u64,
            files_scanned: scanned.into_inner(),
            files_skipped: skipped.into_inner(),
            errors: errors.into_inner(),
            unchecked_total: unchecked_total.into_inner(),
            unchecked: unchecked.into_inner(),
            bytes: bytes.into_inner(),
            cancelled: cancel.load(Ordering::Relaxed),
            threats,
        };
        crate::history::record_scan(&self.paths, &summary);
        summary
    }
}

/// Bytes of an oversized file that the YARA rules still look at.
const LARGE_FILE_PREFIX: u64 = 16 * 1024 * 1024;
/// Paths listed per scan as "could not be checked" (the total is always counted).
const MAX_UNCHECKED: usize = 500;
const ZIP_MAX_ENTRIES: usize = 20_000;
const ZIP_MAX_TOTAL: u64 = 512 * 1024 * 1024;
const ZIP_MAX_DEPTH: usize = 4;
/// Harmless test signature: must always be reported, also from a .txt file.
const EICAR_RULE: &str = "Spinehog_Test_EICAR";
/// Highest score a document can reach from quoted text alone (stays below "malicious").
const DOCUMENT_CAP: i32 = 60;

#[derive(Default)]
struct ZipWalk {
    entries: usize,
    total: u64,
    out: Vec<Finding>,
    encrypted_exec: Vec<String>,
    /// (name, heaviest rule, score, strong evidence?)
    hits: Vec<(String, String, u32, bool)>,
    not_checked: u64,
}

fn io_reason(e: Option<&std::io::Error>) -> &'static str {
    match e.map(|e| e.kind()) {
        Some(std::io::ErrorKind::PermissionDenied) => "permission",
        _ => "read_error",
    }
}

/// Files that are read by people, not executed.
fn is_document(path: &Path, kind: FileKind) -> bool {
    const DOC_EXT: &[&str] = &[
        "txt", "md", "markdown", "rst", "adoc", "org", "tex", "html", "htm", "xhtml", "mhtml", "pdf", "csv", "tsv",
        "log", "json", "yaml", "yml", "xml", "srt", "vtt",
    ];
    matches!(kind, FileKind::Html | FileKind::Text | FileKind::Pdf)
        && DOC_EXT.contains(&filetype::ext_lower(path).as_str())
        && !in_persistence_dir(path)
}

/// Keep the text-based findings of a document below the malicious threshold, however many rules it quotes.
fn cap_document_score(findings: &mut [Finding]) {
    let mut left = DOCUMENT_CAP;
    for f in findings.iter_mut() {
        let own_evidence = matches!(f.engine.as_str(), "hash" | "xprotect")
            || f.name == EICAR_RULE
            || (f.engine == "yara" && f.name.contains('.'));
        if own_evidence || f.score <= 0 {
            continue;
        }
        f.score = f.score.min(left);
        left -= f.score;
    }
}

fn in_persistence_dir(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.contains("/LaunchAgents/")
        || s.contains("/LaunchDaemons/")
        || s.contains("/autostart/")
        || s.contains("/systemd/")
        || s.contains("\\Startup\\")
}

#[derive(Debug, PartialEq, Eq)]
enum Skip {
    No,
    /// System-protected or irrelevant folder.
    Silent,
    /// Private app data (mail, messages, photos…) that Spinehog does not open; listed in the scan report.
    Private,
}

/// Decide whether a folder below `root` is skipped. Rules that already match the scan root itself do not
/// apply: a folder the user picked is always scanned.
fn skip_dir(root: &Path, p: &Path, quick: bool) -> Skip {
    // Virtual file systems: endless or gigantic pseudo files, never scanned.
    if cfg!(unix) && (p.starts_with("/proc") || p.starts_with("/sys")) {
        return Skip::Silent;
    }
    if p == root {
        return Skip::No;
    }
    // Absolute locations.
    const ROOTS: &[&str] = &["/System", "/dev", "/Volumes", "/private/var/vm", "/private/var/db"];
    if cfg!(unix) && ROOTS.iter().any(|r| p.starts_with(r) && !root.starts_with(r)) {
        return Skip::Silent;
    }
    let norm = |p: &Path| {
        let s = format!("{}/", p.to_string_lossy());
        if cfg!(windows) {
            s.replace('\\', "/")
        } else {
            s
        }
    };
    let (path, base) = (norm(p), norm(root));
    let hit = |list: &[&str]| list.iter().any(|a| path.contains(a) && !base.contains(a));
    const PRIVATE: &[&str] = &[
        "/Library/Containers/",
        "/Library/Group Containers/",
        "/Library/Mail/",
        "/Library/Messages/",
        "/Library/Safari/",
        "/Library/Photos/",
        "/Library/Biome/",
        "/Library/Daemon Containers/",
        "/Pictures/Photos Library.photoslibrary/",
        "/.Trash/",
    ];
    const SILENT: &[&str] = &[
        "/Library/Caches/com.apple",
        "/.Spotlight-V100/",
        "/.fseventsd/",
        "/.DocumentRevisions-V100/",
        "/Library/Developer/CoreSimulator/",
        "/Windows/WinSxS/",
        "/Windows/Installer/",
    ];
    // Android keeps every app's own folder closed to all other apps.
    if cfg!(target_os = "android") && hit(&["/Android/data/", "/Android/obb/"]) {
        return Skip::Private;
    }
    if cfg!(target_os = "macos") && hit(PRIVATE) {
        return Skip::Private;
    }
    if hit(SILENT) {
        return Skip::Silent;
    }
    const QUICK: &[&str] = &[
        "/Library/Caches/",
        "/node_modules/",
        "/.git/",
        "/.cargo/registry/",
        "/.rustup/",
        "/target/debug/",
        "/target/release/",
        "/Library/Developer/",
    ];
    if quick && hit(QUICK) {
        return Skip::Silent;
    }
    Skip::No
}

fn targets_for(profile: &ScanProfile) -> Vec<Target> {
    let home = paths::home();
    let t = |root: PathBuf, max_depth: usize, interesting_only: bool| Target {
        roots: vec![root],
        max_depth,
        interesting_only,
    };
    match profile {
        ScanProfile::Custom(list) => list.iter().map(|p| t(p.clone(), usize::MAX, false)).collect(),
        ScanProfile::Quick => {
            #[allow(unused_mut)]
            let mut v = Vec::new();
            for d in [paths::downloads(), paths::desktop()].into_iter().flatten() {
                v.push(t(d, 6, true));
            }
            if let Some(d) = paths::documents() {
                v.push(t(d, 3, true));
            }
            #[cfg(target_os = "macos")]
            {
                for p in ["/tmp", "/private/var/tmp", "/Users/Shared"] {
                    v.push(t(PathBuf::from(p), 4, true));
                }
                v.push(t(home.join("Library/LaunchAgents"), 2, false));
                v.push(t(PathBuf::from("/Library/LaunchAgents"), 2, false));
                v.push(t(PathBuf::from("/Library/LaunchDaemons"), 2, false));
                v.push(t(home.join("Library/Application Support"), 3, true));
                v.push(t(PathBuf::from("/Library/Application Support"), 3, true));
                v.push(t(PathBuf::from("/Applications"), 4, true));
                v.push(t(home.join("Applications"), 4, true));
            }
            #[cfg(target_os = "linux")]
            {
                for p in ["/tmp", "/var/tmp", "/dev/shm", "/etc/cron.d", "/etc/systemd/system", "/usr/local/bin"] {
                    v.push(t(PathBuf::from(p), 4, true));
                }
                for sub in [".config/autostart", ".local/bin", ".config/systemd/user", ".ssh"] {
                    v.push(t(home.join(sub), 3, false));
                }
            }
            #[cfg(target_os = "windows")]
            {
                for var in ["TEMP", "APPDATA", "LOCALAPPDATA", "ProgramData"] {
                    if let Some(p) = std::env::var_os(var) {
                        v.push(t(PathBuf::from(p), 4, true));
                    }
                }
            }
            #[cfg(target_os = "android")]
            {
                // Files received in chats (WhatsApp, Telegram…) land here.
                v.push(t(home.join("Android/media"), 8, true));
                v.push(Target { roots: android::user_app_files(), max_depth: 0, interesting_only: false });
            }
            v
        }
        ScanProfile::Full => {
            #[allow(unused_mut)]
            let mut v = vec![t(home.clone(), usize::MAX, false)];
            #[cfg(target_os = "android")]
            v.push(Target { roots: android::user_app_files(), max_depth: 0, interesting_only: false });
            #[cfg(target_os = "macos")]
            for p in
                ["/Applications", "/Library", "/usr/local", "/opt", "/private/tmp", "/private/var/tmp", "/Users/Shared"]
            {
                v.push(t(PathBuf::from(p), usize::MAX, false));
            }
            #[cfg(target_os = "linux")]
            for p in ["/etc", "/opt", "/usr/local", "/tmp", "/var/tmp", "/dev/shm", "/var/www", "/srv"] {
                v.push(t(PathBuf::from(p), usize::MAX, false));
            }
            #[cfg(target_os = "windows")]
            for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
                if let Some(p) = std::env::var_os(var) {
                    v.push(t(PathBuf::from(p), usize::MAX, false));
                }
            }
            v
        }
    }
}
