//! YARA rule loading. Three sources, each in its own namespace:
//! - the embedded Spinehog rule set (XOR-encoded at build time), namespace `default`;
//! - Apple's XProtect rules already on the Mac (updated by Apple), namespaces `xprotect` / `xprotect_scripts`;
//! - user rules from the rules/ folder, namespaces `user_<file>`.
//!
//! Compiling XProtect takes a moment, so the compiled set is cached until one of its sources changes.

use crate::paths::AppPaths;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

/// Namespaces holding Apple's XProtect rules.
pub const NS_XPROTECT: &str = "xprotect";
pub const NS_XPROTECT_SCRIPTS: &str = "xprotect_scripts";

pub fn is_xprotect_ns(ns: &str) -> bool {
    ns == NS_XPROTECT || ns == NS_XPROTECT_SCRIPTS
}

static ENCODED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rules.bin"));

fn builtin_source() -> String {
    crate::embedded::decode(ENCODED)
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RulesInfo {
    pub builtin_rules: usize,
    pub user_files: usize,
    pub total_rules: usize,
    pub warnings: Vec<String>,
    /// Version of the XProtect bundle whose rules were loaded (macOS only).
    pub xprotect_version: Option<String>,
    pub xprotect_rules: usize,
}

pub struct RuleSet {
    pub rules: yara_x::Rules,
    pub info: RulesInfo,
}

/// XProtect rule files found on this Mac: the bundle with the highest version wins.
#[derive(Debug, Clone, PartialEq)]
pub struct XProtectSource {
    pub version: String,
    pub files: Vec<(&'static str, PathBuf)>,
}

#[cfg(target_os = "macos")]
pub fn xprotect_source() -> Option<XProtectSource> {
    const BUNDLES: [&str; 2] = [
        "/private/var/protected/xprotect/XProtect.bundle",
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle",
    ];
    let mut best: Option<(u64, XProtectSource)> = None;
    for b in BUNDLES {
        let b = PathBuf::from(b);
        let yara = b.join("Contents/Resources/XProtect.yara");
        if std::fs::metadata(&yara).is_err() {
            continue;
        }
        let version = plist::Value::from_file(b.join("Contents/Info.plist"))
            .ok()
            .and_then(|v| v.as_dictionary()?.get("CFBundleShortVersionString")?.as_string().map(str::to_string))
            .unwrap_or_default();
        let num = version.parse::<u64>().unwrap_or(0);
        let mut files = vec![(NS_XPROTECT, yara)];
        let scripts = b.join("Contents/Resources/XPScripts.yr");
        if std::fs::metadata(&scripts).is_ok() {
            files.push((NS_XPROTECT_SCRIPTS, scripts));
        }
        if best.as_ref().is_none_or(|(n, _)| num > *n) {
            best = Some((num, XProtectSource { version, files }));
        }
    }
    best.map(|(_, s)| s)
}

#[cfg(not(target_os = "macos"))]
pub fn xprotect_source() -> Option<XProtectSource> {
    None
}

fn user_rule_files(paths: &AppPaths) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(&paths.user_rules)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yar" | "yara")))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

/// Identity of every rule source; the cached set is rebuilt when it changes.
fn cache_key(xp: &Option<XProtectSource>, user: &[PathBuf]) -> Vec<(PathBuf, u64, Option<SystemTime>)> {
    let stamp = |p: &PathBuf| {
        let m = std::fs::metadata(p).ok();
        (p.clone(), m.as_ref().map_or(0, |m| m.len()), m.and_then(|m| m.modified().ok()))
    };
    xp.iter().flat_map(|x| x.files.iter().map(|(_, p)| stamp(p))).chain(user.iter().map(stamp)).collect()
}

type CacheKey = Vec<(PathBuf, u64, Option<SystemTime>)>;
static CACHE: Mutex<Option<(PathBuf, CacheKey, Arc<RuleSet>)>> = Mutex::new(None);

/// The compiled rule set, reused while no rule source has changed.
pub fn load(paths: &AppPaths) -> Arc<RuleSet> {
    let xp = xprotect_source();
    let user = user_rule_files(paths);
    let key = cache_key(&xp, &user);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((dir, k, set)) = cache.as_ref() {
        if *dir == paths.user_rules && *k == key {
            return set.clone();
        }
    }
    let set = Arc::new(compile(xp, &user));
    *cache = Some((paths.user_rules.clone(), key, set.clone()));
    set
}

fn compile(xp: Option<XProtectSource>, user_files: &[PathBuf]) -> RuleSet {
    let builtin = builtin_source();
    let builtin_count = builtin.matches("\nrule ").count() + usize::from(builtin.starts_with("rule "));
    let mut info = RulesInfo { builtin_rules: builtin_count, ..Default::default() };

    // Check each user rule file separately so that one broken file does not break the whole set.
    let mut good_user: Vec<(String, String)> = Vec::new();
    for f in user_files {
        let Ok(src) = std::fs::read_to_string(f) else { continue };
        let mut probe = yara_x::Compiler::new();
        match probe.add_source(src.as_str()) {
            Ok(_) => good_user.push((f.file_stem().unwrap_or_default().to_string_lossy().into_owned(), src)),
            Err(e) => info.warnings.push(format!("{}: {}", f.display(), first_line(&e.to_string()))),
        }
    }

    let mut compiler = yara_x::Compiler::new();
    compiler.add_source(builtin.as_str()).expect("embedded rule set must compile");
    // Apple's rules: a file that does not compile (new syntax in a future update) is skipped, not fatal.
    if let Some(xp) = &xp {
        let mut loaded = false;
        for (ns, file) in &xp.files {
            let Ok(src) = std::fs::read_to_string(file) else { continue };
            compiler.new_namespace(ns);
            match compiler.add_source(src.as_str()) {
                Ok(_) => loaded = true,
                Err(e) => info.warnings.push(format!("{}: {}", file.display(), first_line(&e.to_string()))),
            }
        }
        if loaded {
            info.xprotect_version = Some(xp.version.clone());
        }
    }
    for (ns, src) in &good_user {
        let ns: String = ns.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        compiler.new_namespace(&format!("user_{ns}"));
        if let Err(e) = compiler.add_source(src.as_str()) {
            info.warnings.push(format!("{ns}: {}", first_line(&e.to_string())));
        } else {
            info.user_files += 1;
        }
    }
    let rules = compiler.build();
    info.total_rules = rules.iter().count();
    info.xprotect_rules = rules.iter().filter(|r| is_xprotect_ns(r.namespace())).count();
    RuleSet { rules, info }
}

fn first_line(s: &str) -> String {
    s.lines().find(|l| !l.trim().is_empty()).unwrap_or(s).trim().to_string()
}

/// Localized description of a built-in rule (`rule.<Identifier>`), when the catalog has one
/// for the current language. English descriptions live in the rule metadata itself.
pub fn localized_description(identifier: &str) -> Option<String> {
    let lang = crate::i18n::lang();
    if lang == crate::i18n::Lang::En {
        return None;
    }
    let key = format!("rule.{identifier}");
    crate::i18n::lookup(lang, &key).map(|_| crate::i18n::t(&key, &[]))
}

/// Severity → risk score.
pub fn severity_score(sev: &str) -> i32 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => 100,
        "high" => 75,
        "medium" => 45,
        "low" => 20,
        _ => 45,
    }
}
