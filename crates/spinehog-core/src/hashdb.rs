//! Hash database of known malware samples.
//! Sources: built-in hashes + the hashdb.tsv file (updated from MalwareBazaar or imported by the user).

use crate::paths::AppPaths;
use crate::tr;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::Path;

/// Built-in hashes: only public, well-established samples.
const BUILTIN: &[(&str, &str)] = &[
    ("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "EICAR-Test-File"),
    ("44d88612fea8a8f36de82e1278abb02f", "EICAR-Test-File"),
    ("2546dcffc5ad854d4ddc64fbf056871cd5a00f2471cb7a5bfd4ac23b6e9eedad", "EICAR-Test-File (zip)"),
];

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct HashDbMeta {
    pub updated_at: Option<String>,
    pub source: Option<String>,
    pub count: usize,
}

#[derive(Default)]
pub struct HashDb {
    map: HashMap<String, String>,
}

impl HashDb {
    pub fn load(paths: &AppPaths) -> Self {
        let mut db = HashDb::default();
        for (h, n) in BUILTIN {
            db.map.insert((*h).to_string(), (*n).to_string());
        }
        if let Ok(f) = std::fs::File::open(&paths.hashdb) {
            for line in std::io::BufReader::new(f).lines().map_while(Result::ok) {
                if let Some((h, name)) = parse_line(&line) {
                    db.map.insert(h, name);
                }
            }
        }
        db
    }

    pub fn lookup(&self, sha256: &str, md5: &str) -> Option<&str> {
        self.map.get(sha256).or_else(|| self.map.get(md5)).map(|s| s.as_str())
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

fn is_hex_hash(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_line(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut it = line.splitn(2, ['\t', ',', ' ', ';']);
    let h = it.next()?.trim().trim_matches('"').to_ascii_lowercase();
    if !is_hex_hash(&h) || h.len() == 40 {
        return None;
    }
    let name = it.next().map(|s| s.trim().trim_matches('"').to_string()).filter(|s| !s.is_empty());
    Some((h, name.unwrap_or_else(|| "Known-Malware".into())))
}

pub fn read_meta(paths: &AppPaths) -> HashDbMeta {
    std::fs::read(&paths.hashdb_meta).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn merge(paths: &AppPaths, new: Vec<(String, String)>, source: &str) -> Result<usize> {
    let mut existing: HashMap<String, String> = HashMap::new();
    if let Ok(f) = std::fs::File::open(&paths.hashdb) {
        for line in std::io::BufReader::new(f).lines().map_while(Result::ok) {
            if let Some((h, n)) = parse_line(&line) {
                existing.insert(h, n);
            }
        }
    }
    let before = existing.len();
    for (h, n) in new {
        existing.insert(h, n);
    }
    let added = existing.len() - before;
    let tmp = paths.hashdb.with_extension("tsv.tmp");
    {
        let mut w = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
        writeln!(w, "# Spinehog hash database — sha256|md5<TAB>sample name")?;
        for (h, n) in &existing {
            writeln!(w, "{h}\t{}", n.replace(['\t', '\n'], " "))?;
        }
    }
    std::fs::rename(&tmp, &paths.hashdb)?;
    let meta =
        HashDbMeta { updated_at: Some(crate::util::now_rfc3339()), source: Some(source.into()), count: existing.len() };
    std::fs::write(&paths.hashdb_meta, serde_json::to_vec_pretty(&meta)?)?;
    Ok(added)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ImportResult {
    pub added: usize,
    /// Valid SHA-256 / MD5 hashes in the file, including ones already known.
    pub found: usize,
    /// SHA-1 hashes: the scanner does not compute SHA-1, so they cannot be used.
    pub skipped_sha1: usize,
}

/// Import hashes from a file: txt/csv/tsv (one hash per line, optionally followed by a name;
/// extra columns are fine) or JSON (any structure that contains sha256 / md5 values).
pub fn import_file(paths: &AppPaths, file: &Path) -> Result<ImportResult> {
    let bytes = std::fs::read(file).with_context(|| tr!("err.open", path = file.display()))?;
    // Windows tools often write UTF-16.
    let text = match bytes.get(..2) {
        Some([0xFF, 0xFE]) => String::from_utf16_lossy(
            &bytes[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>(),
        ),
        _ => String::from_utf8_lossy(&bytes).into_owned(),
    };
    let text = text.trim_start_matches('\u{feff}');
    let (rows, skipped_sha1) = parse_import(text);
    if rows.is_empty() {
        if skipped_sha1 > 0 {
            bail!(tr!("err.only_sha1", count = skipped_sha1));
        }
        bail!(tr!("err.no_valid_hashes"));
    }
    let found = rows.len();
    let added = merge(paths, rows, &format!("import:{}", file.display()))?;
    Ok(ImportResult { added, found, skipped_sha1 })
}

fn parse_import(text: &str) -> (Vec<(String, String)>, usize) {
    let mut rows = Vec::new();
    let mut sha1 = 0;
    if text.trim_start().starts_with(['{', '[']) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            walk_json(&v, None, &mut rows, &mut sha1);
            return (rows, sha1);
        }
        // Not one document: maybe JSON Lines.
        for v in text.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok()) {
            walk_json(&v, None, &mut rows, &mut sha1);
        }
        return (rows, sha1);
    }
    for line in text.lines() {
        if let Some(r) = parse_line(line) {
            rows.push(r);
            continue;
        }
        if line.trim_start().starts_with('#') {
            continue;
        }
        // Hash in a later column (exports usually start with a date).
        let cols: Vec<&str> =
            line.split(['\t', ',', ';', ' ']).map(|c| c.trim().trim_matches('"')).filter(|c| !c.is_empty()).collect();
        match cols.iter().find(|c| c.len() != 40 && is_hex_hash(c)) {
            Some(h) => rows.push((h.to_ascii_lowercase(), "Known-Malware".into())),
            None if cols.iter().any(|c| c.len() == 40 && is_hex_hash(c)) => sha1 += 1,
            None => {}
        }
    }
    (rows, sha1)
}

/// Collect hashes from any JSON shape. An object naming a sample labels the hashes inside it.
fn walk_json(v: &serde_json::Value, name: Option<&str>, rows: &mut Vec<(String, String)>, sha1: &mut usize) {
    use serde_json::Value;
    match v {
        Value::Array(a) => a.iter().for_each(|x| walk_json(x, name, rows, sha1)),
        Value::Object(o) => {
            let own = ["signature", "malware", "malware_printable", "family", "threat", "name", "label"]
                .iter()
                .find_map(|k| o.get(*k).and_then(Value::as_str))
                .filter(|s| !s.is_empty() && !is_hex_hash(s));
            let name = own.or(name);
            let has_strong = o.values().any(|x| x.as_str().is_some_and(|s| s.len() != 40 && is_hex_hash(s)));
            for (k, x) in o {
                // {"<hash>": "name"} maps
                if is_hex_hash(k) && k.len() != 40 {
                    rows.push((k.to_ascii_lowercase(), x.as_str().or(name).unwrap_or("Known-Malware").to_string()));
                }
                // sha1 next to a sha256 of the same sample is not a loss
                if has_strong && x.as_str().is_some_and(|s| s.len() == 40 && is_hex_hash(s)) {
                    continue;
                }
                walk_json(x, name, rows, sha1);
            }
        }
        Value::String(s) if is_hex_hash(s) => {
            if s.len() == 40 {
                *sha1 += 1;
            } else {
                rows.push((s.to_ascii_lowercase(), name.unwrap_or("Known-Malware").to_string()));
            }
        }
        _ => {}
    }
}

/// Download MalwareBazaar samples from the last 48 hours (needs a free abuse.ch Auth-Key).
pub fn update_from_malwarebazaar(paths: &AppPaths, auth_key: &str) -> Result<usize> {
    let key = auth_key.trim();
    if key.is_empty() {
        bail!(tr!("err.abusech_get_key"));
    }
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        bail!(tr!("err.abusech_invalid_key"));
    }
    let url = format!("https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv");
    let resp = ureq::get(&url)
        .set("User-Agent", concat!("Spinehog/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(60))
        .call()
        .map_err(|e| anyhow::anyhow!(tr!("err.bazaar_download", error = crate::online::redact(&e.to_string(), key))))?;
    let body = resp.into_string()?;
    let rows = parse_malwarebazaar_csv(&body);
    if rows.is_empty() {
        bail!(tr!("err.bazaar_empty"));
    }
    merge(paths, rows, "MalwareBazaar recent")
}

/// CSV MalwareBazaar: "first_seen","sha256","md5","sha1","reporter","file_name","file_type","mime","signature",...
fn parse_malwarebazaar_csv(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in body.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let cols: Vec<String> = line.split("\",").map(|c| c.trim().trim_matches('"').trim().to_string()).collect();
        let Some(sha) = cols.iter().find(|c| c.len() == 64 && is_hex_hash(c)) else { continue };
        let ftype = cols.get(6).cloned().unwrap_or_default();
        let sig = cols.get(8).cloned().filter(|s| !s.is_empty() && s != "n/a").unwrap_or_else(|| "Malware".into());
        let name = if ftype.is_empty() || ftype == "n/a" {
            format!("MalwareBazaar:{sig}")
        } else {
            format!("MalwareBazaar:{sig} ({ftype})")
        };
        out.push((sha.to_ascii_lowercase(), name));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mb_csv() {
        let csv = "# header\n\"2026-12-22 10:00:00\", \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\", \"cccccccccccccccccccccccccccccccccccccccc\", \"rep\", \"x.exe\", \"exe\", \"application/x-dosexec\", \"AgentTesla\", \"n/a\"\n";
        let rows = parse_malwarebazaar_csv(csv);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, "MalwareBazaar:AgentTesla (exe)");
    }

    #[test]
    fn imports_json_csv_and_reports_sha1() {
        let (a, b, s1) = ("a".repeat(64), "b".repeat(32), "c".repeat(40));
        let json = format!(
            r#"{{"data":[{{"sha256_hash":"{a}","sha1_hash":"{s1}","signature":"Emotet"}},{{"md5":"{b}"}},"{s1}"]}}"#
        );
        let (rows, sha1) = parse_import(&json);
        assert_eq!(rows, vec![(a.clone(), "Emotet".to_string()), (b.clone(), "Known-Malware".to_string())]);
        assert_eq!(sha1, 1);
        let (rows, sha1) = parse_import(&format!("2026-01-01,{a},x\n{b}\tQakbot\n{s1}\n# {a}\nhello"));
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].1, "Qakbot");
        assert_eq!(sha1, 1);
    }

    #[test]
    fn parses_plain_lines() {
        assert!(parse_line("44d88612fea8a8f36de82e1278abb02f").is_some());
        assert!(parse_line("# comment").is_none());
        assert!(parse_line("nothex").is_none());
    }
}
