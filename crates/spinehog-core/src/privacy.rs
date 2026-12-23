//! Privacy audit: which apps may use the camera, microphone, screen recording, accessibility,
//! full disk access, input monitoring, location… (macOS TCC database), with code-signing info
//! so unsigned or unknown apps holding sensitive permissions stand out. Permissions can be revoked.

// Shared helpers are only called by the macOS implementation.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use crate::signature::SignInfo;
use crate::Verdict;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionEntry {
    /// Stable service code: camera, microphone, screen_capture, accessibility, full_disk_access,
    /// input_monitoring, contacts, calendar, photos, location, automation, …
    pub service: String,
    /// Raw TCC service name, e.g. "kTCCServiceCamera" (needed to revoke).
    pub tcc_service: String,
    /// Localized service label (catalog key `privacy.service.<service>`).
    pub service_label: String,
    /// Bundle id or absolute path as stored by the OS.
    pub client: String,
    /// Human app name (bundle display name or file name).
    pub app_name: String,
    /// Path to the .app / binary when it could be resolved.
    pub app_path: Option<String>,
    pub allowed: bool,
    /// "user" or "system" database.
    pub scope: String,
    pub last_modified: Option<String>,
    pub signature: Option<SignInfo>,
    /// Clean / Suspicious (e.g. unsigned app with camera access) / Malicious (known bad).
    pub risk: Verdict,
    /// Localized reason when risk != Clean.
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PrivacyReport {
    /// false when the TCC database could not be read (needs Full Disk Access).
    pub readable: bool,
    /// Localized hint when not readable / unsupported OS.
    pub message: Option<String>,
    pub entries: Vec<PermissionEntry>,
}

pub fn audit() -> PrivacyReport {
    imp::audit()
}

/// Revoke a permission (macOS: `tccutil reset <Service> <bundle id>`; only bundle-id clients
/// can be revoked this way, path clients return an error explaining to use System Settings).
pub fn revoke(tcc_service: &str, client: &str) -> anyhow::Result<()> {
    imp::revoke(tcc_service, client)
}

#[cfg(target_os = "macos")]
use macos as imp;
#[cfg(not(target_os = "macos"))]
use unsupported as imp;

#[cfg(not(target_os = "macos"))]
mod unsupported {
    use super::PrivacyReport;

    pub(super) fn audit() -> PrivacyReport {
        PrivacyReport { readable: false, message: Some(crate::tr!("privacy.unsupported")), entries: Vec::new() }
    }

    pub(super) fn revoke(_tcc_service: &str, _client: &str) -> anyhow::Result<()> {
        anyhow::bail!(crate::tr!("privacy.unsupported"))
    }
}

/// Known TCC services: (raw name, stable code). Order = display priority (most sensitive first).
const SERVICES: &[(&str, &str)] = &[
    ("kTCCServiceSystemPolicyAllFiles", "full_disk_access"),
    ("kTCCServiceAccessibility", "accessibility"),
    ("kTCCServiceListenEvent", "input_monitoring"),
    ("kTCCServiceScreenCapture", "screen_capture"),
    ("kTCCServicePostEvent", "post_event"),
    ("kTCCServiceCamera", "camera"),
    ("kTCCServiceMicrophone", "microphone"),
    ("kTCCServiceEndpointSecurityClient", "endpoint_security"),
    ("kTCCServiceSystemPolicyAppBundles", "app_management"),
    ("kTCCServiceSystemPolicyAppData", "app_data"),
    ("kTCCServiceSystemPolicySysAdminFiles", "admin_files"),
    ("kTCCServiceDeveloperTool", "developer_tool"),
    ("kTCCServiceAppleEvents", "automation"),
    ("kTCCServiceAddressBook", "contacts"),
    ("kTCCServiceCalendar", "calendar"),
    ("kTCCServiceReminders", "reminders"),
    ("kTCCServicePhotos", "photos"),
    ("kTCCServicePhotosAdd", "photos_add"),
    ("kTCCServiceSystemPolicyDesktopFolder", "desktop_folder"),
    ("kTCCServiceSystemPolicyDocumentsFolder", "documents_folder"),
    ("kTCCServiceSystemPolicyDownloadsFolder", "downloads_folder"),
    ("kTCCServiceSystemPolicyRemovableVolumes", "removable_volumes"),
    ("kTCCServiceSystemPolicyNetworkVolumes", "network_volumes"),
    ("kTCCServiceFileProviderDomain", "file_provider"),
    ("kTCCServiceFileProviderPresence", "file_provider_presence"),
    ("kTCCServiceBluetoothAlways", "bluetooth"),
    ("kTCCServiceMediaLibrary", "media_library"),
    ("kTCCServiceSpeechRecognition", "speech_recognition"),
    ("kTCCServiceWillow", "home"),
    ("kTCCServiceFocusStatus", "focus"),
    ("kTCCServiceUserAvailability", "focus"),
    ("kTCCServiceMotion", "motion"),
];

/// Services whose abuse means spying or full control: an untrustworthy holder is flagged.
const SENSITIVE: &[&str] =
    &["camera", "microphone", "screen_capture", "accessibility", "full_disk_access", "input_monitoring", "post_event"];

/// Stable code for a raw TCC service name (unknown ones: `kTCCServiceFooBar` → `foo_bar`).
pub fn service_code(tcc: &str) -> String {
    if let Some((_, code)) = SERVICES.iter().find(|(raw, _)| *raw == tcc) {
        return (*code).to_string();
    }
    let name = tcc.strip_prefix("kTCCService").unwrap_or(tcc);
    let mut out = String::new();
    for (i, ch) in name.chars().enumerate() {
        if ch.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(ch.to_ascii_lowercase());
    }
    out
}

/// Localized label; unknown services show the raw name.
fn service_label(code: &str, tcc: &str) -> String {
    if SERVICES.iter().any(|(_, c)| *c == code) {
        crate::i18n::t(&format!("privacy.service.{code}"), &[])
    } else {
        tcc.to_string()
    }
}

/// Lower = more sensitive (sort key).
fn sensitivity(code: &str) -> usize {
    SERVICES.iter().position(|(_, c)| *c == code).unwrap_or(SERVICES.len())
}

fn is_sensitive(code: &str) -> bool {
    SENSITIVE.contains(&code)
}

/// One row of the TCC `access` table, independent of the schema version.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawRow {
    service: String,
    client: String,
    /// 0 = bundle id, 1 = absolute path.
    client_type: i64,
    /// 0 denied, 1 unknown, 2 allowed, 3 limited.
    auth_value: i64,
    last_modified: Option<i64>,
}

/// Columns to select given the table's actual columns (macOS ≤ 10.15 had `allowed` instead of `auth_value`).
fn select_sql(columns: &[String]) -> Option<String> {
    let has = |c: &str| columns.iter().any(|x| x == c);
    if !has("service") || !has("client") {
        return None;
    }
    let auth = if has("auth_value") {
        "auth_value"
    } else if has("allowed") {
        "CASE WHEN allowed = 1 THEN 2 ELSE 0 END"
    } else {
        return None;
    };
    let client_type = if has("client_type") { "client_type" } else { "0" };
    let modified = if has("last_modified") { "last_modified" } else { "NULL" };
    Some(format!(
        "SELECT service, client, {client_type} AS client_type, {auth} AS auth_value, {modified} AS last_modified FROM access"
    ))
}

/// Parses `sqlite3 -json` output (empty output = no rows).
fn parse_rows(json: &str) -> Result<Vec<RawRow>, String> {
    if json.trim().is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<serde_json::Map<String, serde_json::Value>> =
        serde_json::from_str(json).map_err(|e| e.to_string())?;
    let int = |v: Option<&serde_json::Value>| match v {
        Some(serde_json::Value::Number(n)) => n.as_i64(),
        Some(serde_json::Value::String(s)) => s.parse().ok(),
        _ => None,
    };
    Ok(rows
        .iter()
        .filter_map(|r| {
            Some(RawRow {
                service: r.get("service")?.as_str()?.to_string(),
                client: r.get("client")?.as_str()?.to_string(),
                client_type: int(r.get("client_type")).unwrap_or(0),
                auth_value: int(r.get("auth_value")).unwrap_or(0),
                last_modified: int(r.get("last_modified")),
            })
        })
        .collect())
}

/// Risk of one entry; `app_found` = the client's app/binary exists on disk.
fn assess(
    service: &str,
    allowed: bool,
    client: &str,
    app_found: bool,
    sig: Option<&SignInfo>,
) -> (Verdict, Option<String>) {
    use crate::signature::SignStatus;
    if !allowed || !is_sensitive(service) {
        return (Verdict::Clean, None);
    }
    if !app_found {
        // Apple components are often not indexed by Spotlight; a missing path client is always stale.
        if client.starts_with('/') {
            return (Verdict::Suspicious, Some(crate::tr!("privacy.note.missing_path")));
        }
        if !client.starts_with("com.apple.") {
            return (Verdict::Suspicious, Some(crate::tr!("privacy.note.app_not_found")));
        }
        return (Verdict::Clean, None);
    }
    match sig.map(|s| s.status) {
        Some(SignStatus::Revoked) => (Verdict::Malicious, Some(crate::tr!("privacy.note.revoked"))),
        Some(SignStatus::Unsigned) => (Verdict::Suspicious, Some(crate::tr!("privacy.note.unsigned"))),
        Some(SignStatus::AdHoc) => (Verdict::Suspicious, Some(crate::tr!("privacy.note.adhoc"))),
        Some(SignStatus::Invalid) => (Verdict::Suspicious, Some(crate::tr!("privacy.note.invalid"))),
        Some(SignStatus::Untrusted) => (Verdict::Suspicious, Some(crate::tr!("privacy.note.untrusted"))),
        _ => (Verdict::Clean, None),
    }
}

/// Risky first, then allowed before denied, then most sensitive service, then app name.
fn sort_entries(entries: &mut [PermissionEntry]) {
    let rank = |v: Verdict| match v {
        Verdict::Malicious => 0,
        Verdict::Suspicious => 1,
        Verdict::Clean => 2,
    };
    entries.sort_by(|a, b| {
        rank(a.risk)
            .cmp(&rank(b.risk))
            .then(b.allowed.cmp(&a.allowed))
            .then(sensitivity(&a.service).cmp(&sensitivity(&b.service)))
            .then(a.app_name.to_lowercase().cmp(&b.app_name.to_lowercase()))
    });
}

/// Bundle ids and TCC service names are passed to tools as arguments / mdfind queries: allow only safe characters.
fn is_safe_identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use crate::tr;
    use rayon::prelude::*;
    use std::collections::{HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const TIMEOUT: Duration = Duration::from_secs(6);
    const SQLITE: &str = "/usr/bin/sqlite3";

    pub(super) fn audit() -> PrivacyReport {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
        let dbs = [
            (home.join("Library/Application Support/com.apple.TCC/TCC.db"), "user"),
            (PathBuf::from("/Library/Application Support/com.apple.TCC/TCC.db"), "system"),
        ];
        let results: Vec<(&str, Result<Vec<RawRow>, String>)> =
            dbs.par_iter().map(|(path, scope)| (*scope, read_db(path))).collect();
        let readable: Vec<&str> = results.iter().filter(|(_, r)| r.is_ok()).map(|(s, _)| *s).collect();
        if readable.is_empty() {
            for (scope, r) in &results {
                if let Err(e) = r {
                    log::debug!("TCC {scope} database not readable: {e}");
                }
            }
            return PrivacyReport { readable: false, message: Some(tr!("privacy.need_fda")), entries: Vec::new() };
        }
        let message = (readable.len() < results.len()).then(|| tr!("privacy.partial"));
        let rows: Vec<(&str, RawRow)> = results
            .into_iter()
            .filter_map(|(s, r)| r.ok().map(|rows| (s, rows)))
            .flat_map(|(s, rows)| rows.into_iter().map(move |r| (s, r)))
            .collect();
        PrivacyReport { readable: true, message, entries: build_entries(rows) }
    }

    pub(super) fn read_db(path: &Path) -> Result<Vec<RawRow>, String> {
        let db = path.to_str().ok_or("non-UTF-8 path")?;
        let sql = "SELECT name FROM pragma_table_info('access')";
        let (code, out, err) =
            crate::util::run_cmd(SQLITE, &["-readonly", db, sql], TIMEOUT).ok_or("sqlite3 failed")?;
        if code != 0 {
            return Err(err.trim().to_string());
        }
        let columns: Vec<String> = out.lines().map(|l| l.trim().to_string()).collect();
        let query = select_sql(&columns).ok_or_else(|| format!("unexpected schema: {columns:?}"))?;
        let (code, out, err) =
            crate::util::run_cmd(SQLITE, &["-readonly", "-json", db, &query], TIMEOUT).ok_or("sqlite3 failed")?;
        if code != 0 {
            return Err(err.trim().to_string());
        }
        parse_rows(&out)
    }

    /// Resolved client: app path (bundle or binary) and display name.
    #[derive(Clone)]
    struct Client {
        path: Option<PathBuf>,
        name: String,
    }

    pub(super) fn build_entries(rows: Vec<(&str, RawRow)>) -> Vec<PermissionEntry> {
        let bundle_ids: HashSet<&str> =
            rows.iter().filter(|(_, r)| r.client_type != 1).map(|(_, r)| r.client.as_str()).collect();
        let bundles = resolve_bundle_ids(&bundle_ids);
        let mut clients: HashMap<String, Client> = HashMap::new();
        for (_, r) in &rows {
            clients.entry(r.client.clone()).or_insert_with(|| resolve_client(r, &bundles));
        }
        // Signatures are costly (codesign hashes the bundle): only for apps actually granted something.
        let to_sign: HashSet<PathBuf> = rows
            .iter()
            .filter(|(_, r)| r.auth_value >= 2)
            .filter_map(|(_, r)| clients.get(&r.client)?.path.clone())
            .collect();
        let signatures: HashMap<PathBuf, Option<SignInfo>> = to_sign
            .into_par_iter()
            .map(|p| {
                let s = crate::signature::check(&p);
                (p, s)
            })
            .collect();

        let mut entries: Vec<PermissionEntry> =
            rows.into_iter()
                .map(|(scope, r)| {
                    let client = &clients[&r.client];
                    let service = service_code(&r.service);
                    let allowed = matches!(r.auth_value, 2 | 3);
                    let signature = client.path.as_ref().and_then(|p| signatures.get(p).cloned().flatten());
                    let (risk, note) = assess(&service, allowed, &r.client, client.path.is_some(), signature.as_ref());
                    PermissionEntry {
                        service_label: service_label(&service, &r.service),
                        service,
                        tcc_service: r.service,
                        client: r.client,
                        app_name: client.name.clone(),
                        app_path: client.path.as_ref().map(|p| p.display().to_string()),
                        allowed,
                        scope: scope.to_string(),
                        last_modified: r.last_modified.and_then(|t| chrono::DateTime::from_timestamp(t, 0)).map(|d| {
                            d.with_timezone(&chrono::Local).to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
                        }),
                        signature,
                        risk,
                        note,
                    }
                })
                .collect();
        sort_entries(&mut entries);
        entries
    }

    fn resolve_client(r: &RawRow, bundles: &HashMap<String, PathBuf>) -> Client {
        if r.client_type == 1 {
            let p = PathBuf::from(&r.client);
            // A binary inside an app bundle is shown as the app.
            let bundle = p.ancestors().find(|a| a.extension().is_some_and(|e| e == "app")).map(Path::to_path_buf);
            let name = bundle.as_deref().and_then(bundle_name).unwrap_or_else(|| file_name(&p));
            let path = match bundle {
                Some(b) if b.exists() => Some(b),
                _ => p.exists().then_some(p),
            };
            return Client { path, name };
        }
        match bundles.get(&r.client) {
            Some(app) => Client { name: bundle_name(app).unwrap_or_else(|| file_name(app)), path: Some(app.clone()) },
            None => Client { path: None, name: r.client.clone() },
        }
    }

    fn file_name(p: &Path) -> String {
        p.file_stem()
            .or_else(|| p.file_name())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| p.display().to_string())
    }

    fn info_plist(app: &Path) -> Option<plist::Dictionary> {
        plist::Value::from_file(app.join("Contents/Info.plist")).ok()?.into_dictionary()
    }

    fn bundle_name(app: &Path) -> Option<String> {
        let d = info_plist(app)?;
        ["CFBundleDisplayName", "CFBundleName"]
            .iter()
            .find_map(|k| d.get(k).and_then(|v| v.as_string()).filter(|s| !s.trim().is_empty()).map(String::from))
    }

    fn bundle_id(app: &Path) -> Option<String> {
        info_plist(app)?.get("CFBundleIdentifier")?.as_string().map(String::from)
    }

    /// Prefer installed locations over copies in build folders, mounted images or the Trash.
    fn location_rank(p: &Path) -> u8 {
        let s = p.to_string_lossy();
        if s.starts_with("/Applications/") || s.starts_with("/System/Applications/") {
            0
        } else if s.starts_with("/System/") || s.contains("/Applications/") {
            1
        } else if s.contains("/.Trash/") || s.starts_with("/Volumes/") {
            3
        } else {
            2
        }
    }

    fn insert_best(map: &mut HashMap<String, PathBuf>, id: String, path: PathBuf) {
        match map.get(&id) {
            Some(cur) if location_rank(cur) <= location_rank(&path) => {}
            _ => {
                map.insert(id, path);
            }
        }
    }

    /// Bundle id → .app path, using one Spotlight query per batch, then a scan of the
    /// standard application folders for whatever Spotlight did not find.
    fn resolve_bundle_ids(ids: &HashSet<&str>) -> HashMap<String, PathBuf> {
        let wanted: Vec<&str> = ids.iter().copied().filter(|id| is_safe_identifier(id)).collect();
        let mut found: HashMap<String, PathBuf> = HashMap::new();
        let batches: Vec<Vec<PathBuf>> = wanted
            .par_chunks(40)
            .map(|chunk| {
                let query = chunk
                    .iter()
                    .map(|id| format!("kMDItemCFBundleIdentifier == '{id}'"))
                    .collect::<Vec<_>>()
                    .join(" || ");
                crate::util::run_cmd("/usr/bin/mdfind", &[&query], TIMEOUT)
                    .map(|(_, out, _)| out.lines().map(PathBuf::from).collect())
                    .unwrap_or_default()
            })
            .collect();
        for path in batches.into_iter().flatten() {
            if let Some(id) = bundle_id(&path) {
                if ids.contains(id.as_str()) {
                    insert_best(&mut found, id, path);
                }
            }
        }
        if wanted.iter().any(|id| !found.contains_key(*id)) {
            let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
            let dirs = [
                PathBuf::from("/Applications"),
                PathBuf::from("/Applications/Utilities"),
                PathBuf::from("/System/Applications"),
                PathBuf::from("/System/Applications/Utilities"),
                PathBuf::from("/System/Library/CoreServices"),
                home.join("Applications"),
            ];
            for dir in dirs {
                let Ok(rd) = std::fs::read_dir(&dir) else { continue };
                for e in rd.flatten() {
                    let p = e.path();
                    if p.extension().is_some_and(|x| x == "app") {
                        if let Some(id) = bundle_id(&p) {
                            if ids.contains(id.as_str()) && !found.contains_key(&id) {
                                found.insert(id, p);
                            }
                        }
                    }
                }
            }
        }
        found
    }

    pub(super) fn revoke(tcc_service: &str, client: &str) -> anyhow::Result<()> {
        if client.starts_with('/') {
            anyhow::bail!(tr!("privacy.revoke.path_client"));
        }
        let service = tcc_service.strip_prefix("kTCCService").unwrap_or(tcc_service);
        if !is_safe_identifier(service) || !is_safe_identifier(client) {
            anyhow::bail!(tr!("privacy.revoke.invalid"));
        }
        let (code, out, err) =
            crate::util::run_cmd("/usr/bin/tccutil", &["reset", service, client], Duration::from_secs(10))
                .ok_or_else(|| anyhow::anyhow!(tr!("privacy.revoke.failed", error = "tccutil")))?;
        if code != 0 {
            let msg = format!("{} {}", out.trim(), err.trim());
            anyhow::bail!(tr!("privacy.revoke.failed", error = msg.trim()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::SignStatus;

    #[test]
    fn maps_service_codes() {
        assert_eq!(service_code("kTCCServiceCamera"), "camera");
        assert_eq!(service_code("kTCCServiceSystemPolicyAllFiles"), "full_disk_access");
        assert_eq!(service_code("kTCCServiceListenEvent"), "input_monitoring");
        assert_eq!(service_code("kTCCServiceAppleEvents"), "automation");
        assert_eq!(service_code("kTCCServiceGameCenterFriends"), "game_center_friends");
        assert_eq!(
            service_label("game_center_friends", "kTCCServiceGameCenterFriends"),
            "kTCCServiceGameCenterFriends"
        );
        assert!(sensitivity("full_disk_access") < sensitivity("camera"));
        assert!(sensitivity("camera") < sensitivity("calendar"));
    }

    #[test]
    fn builds_query_for_schema() {
        let modern: Vec<String> =
            ["service", "client", "client_type", "auth_value", "auth_reason", "csreq", "last_modified"]
                .iter()
                .map(|s| s.to_string())
                .collect();
        let q = select_sql(&modern).unwrap();
        assert!(q.contains("auth_value AS auth_value") && q.contains("last_modified AS last_modified"));
        let legacy: Vec<String> =
            ["service", "client", "client_type", "allowed", "prompt_count"].iter().map(|s| s.to_string()).collect();
        let q = select_sql(&legacy).unwrap();
        assert!(q.contains("CASE WHEN allowed") && q.contains("NULL AS last_modified"));
        assert!(select_sql(&["foo".to_string()]).is_none());
    }

    #[test]
    fn parses_sqlite_json() {
        let json = r#"[{"service":"kTCCServiceCamera","client":"us.zoom.xos","client_type":0,"auth_value":2,"last_modified":1700000000},
{"service":"kTCCServiceAccessibility","client":"/usr/local/bin/tool","client_type":1,"auth_value":0,"last_modified":null}]"#;
        let rows = parse_rows(json).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].auth_value, 2);
        assert_eq!(rows[0].last_modified, Some(1_700_000_000));
        assert_eq!(rows[1].client_type, 1);
        assert_eq!(rows[1].last_modified, None);
        assert!(parse_rows("").unwrap().is_empty());
        assert!(parse_rows("not json").is_err());
    }

    fn sig(status: SignStatus) -> SignInfo {
        SignInfo { status, signer: None, team_id: None, is_platform: false, notarized: None, detail: None }
    }

    #[test]
    fn assesses_risk() {
        let valid = sig(SignStatus::Valid);
        assert_eq!(assess("camera", true, "us.zoom.xos", true, Some(&valid)).0, Verdict::Clean);
        assert_eq!(assess("camera", true, "x.y", true, Some(&sig(SignStatus::Unsigned))).0, Verdict::Suspicious);
        assert_eq!(assess("camera", false, "x.y", true, Some(&sig(SignStatus::Unsigned))).0, Verdict::Clean);
        assert_eq!(assess("calendar", true, "x.y", true, Some(&sig(SignStatus::AdHoc))).0, Verdict::Clean);
        assert_eq!(assess("accessibility", true, "/gone/tool", false, None).0, Verdict::Suspicious);
        assert_eq!(assess("accessibility", true, "com.apple.Terminal", false, None).0, Verdict::Clean);
        assert_eq!(assess("screen_capture", true, "x.y", true, Some(&sig(SignStatus::Revoked))).0, Verdict::Malicious);
        assert!(assess("microphone", true, "x.y", true, Some(&sig(SignStatus::AdHoc))).1.is_some());
    }

    #[test]
    fn rejects_unsafe_identifiers() {
        assert!(is_safe_identifier("com.example.App-1_x"));
        assert!(!is_safe_identifier("a' || kMDItemFSName == '*"));
        assert!(!is_safe_identifier(""));
    }

    /// End-to-end on a synthetic TCC database (the real ones need Full Disk Access).
    #[cfg(target_os = "macos")]
    #[test]
    fn reads_synthetic_tcc_db() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("TCC.db");
        let sql = "CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER, auth_reason INTEGER, csreq BLOB, last_modified INTEGER);
INSERT INTO access VALUES ('kTCCServiceCamera', '/nonexistent/spinehog-test/tool', 1, 2, 4, NULL, 1700000000);
INSERT INTO access VALUES ('kTCCServiceAccessibility', 'com.apple.Terminal', 0, 2, 4, NULL, 1700000000);
INSERT INTO access VALUES ('kTCCServiceAddressBook', 'com.example.nonexistent', 0, 0, 4, NULL, NULL);";
        let (code, _, err) =
            crate::util::run_cmd("/usr/bin/sqlite3", &[db.to_str().unwrap(), sql], std::time::Duration::from_secs(5))
                .unwrap();
        assert_eq!(code, 0, "{err}");
        let rows = macos::read_db(&db).unwrap();
        assert_eq!(rows.len(), 3);
        let entries = macos::build_entries(rows.into_iter().map(|r| ("user", r)).collect());
        assert_eq!(entries[0].client, "/nonexistent/spinehog-test/tool");
        assert_eq!(entries[0].risk, Verdict::Suspicious);
        let terminal = entries.iter().find(|e| e.client == "com.apple.Terminal").unwrap();
        assert_eq!(terminal.risk, Verdict::Clean);
        assert!(terminal.app_path.as_deref().is_some_and(|p| p.ends_with("Terminal.app")), "{:?}", terminal.app_path);
        assert_eq!(terminal.service, "accessibility");
        let denied = entries.iter().find(|e| e.client == "com.example.nonexistent").unwrap();
        assert!(!denied.allowed && denied.risk == Verdict::Clean && denied.last_modified.is_none());
    }

    /// `cargo test -p spinehog-core privacy -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn print_real_report() {
        let t = std::time::Instant::now();
        let r = audit();
        println!("readable={} message={:?} entries={} in {:?}", r.readable, r.message, r.entries.len(), t.elapsed());
        for e in r.entries.iter().take(40) {
            println!(
                "{:?} {} {} {} allowed={} {:?} {:?}",
                e.risk, e.scope, e.service, e.app_name, e.allowed, e.app_path, e.note
            );
        }
        #[cfg(target_os = "macos")]
        println!("revoke(nonexistent) = {:?}", revoke("kTCCServiceCamera", "com.example.nonexistent"));
        println!("revoke(path) = {:?}", revoke("kTCCServiceCamera", "/usr/bin/true"));
    }
}
