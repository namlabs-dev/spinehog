//! Online hash reputation lookup. Only the SHA-256 is sent; file content is NEVER uploaded.

use crate::{tr, Finding};
use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Default)]
pub struct OnlineResult {
    pub source: String,
    pub found: bool,
    pub malicious: u32,
    pub suspicious: u32,
    pub total: u32,
    pub label: Option<String>,
    pub link: Option<String>,
}

impl OnlineResult {
    pub fn as_finding(&self) -> Option<Finding> {
        if !self.found {
            return None;
        }
        let label = self.label.clone().unwrap_or_else(|| "—".into());
        if self.source == "VirusTotal" {
            let score = match self.malicious {
                0 => -10,
                1..=2 => 15,
                3..=9 => 50,
                _ => 100,
            };
            Some(Finding::new(
                "online",
                format!("VirusTotal {}/{}", self.malicious, self.total),
                tr!("finding.VirusTotal", count = self.malicious, label = label),
                score,
            ))
        } else {
            Some(Finding::new("online", format!("MalwareBazaar: {label}"), tr!("finding.MalwareBazaar"), 100))
        }
    }
}

fn check_sha(sha256: &str) -> Result<()> {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!(tr!("err.invalid_sha256"));
    }
    Ok(())
}

/// Mask the API key if it leaks into an error message.
pub fn redact(msg: &str, key: &str) -> String {
    if key.is_empty() {
        msg.to_string()
    } else {
        msg.replace(key, "***")
    }
}

pub fn virustotal(api_key: &str, sha256: &str) -> Result<OnlineResult> {
    check_sha(sha256)?;
    if api_key.trim().is_empty() {
        bail!(tr!("err.vt_no_key"));
    }
    let url = format!("https://www.virustotal.com/api/v3/files/{sha256}");
    let resp = ureq::get(&url).set("x-apikey", api_key.trim()).timeout(Duration::from_secs(20)).call();
    let mut r = OnlineResult {
        source: "VirusTotal".into(),
        link: Some(format!("https://www.virustotal.com/gui/file/{sha256}")),
        ..Default::default()
    };
    match resp {
        Ok(resp) => {
            let v: serde_json::Value = resp.into_json()?;
            let attrs = &v["data"]["attributes"];
            let stats = &attrs["last_analysis_stats"];
            let g = |k: &str| stats[k].as_u64().unwrap_or(0) as u32;
            r.found = true;
            r.malicious = g("malicious");
            r.suspicious = g("suspicious");
            r.total = g("malicious") + g("suspicious") + g("undetected") + g("harmless");
            r.label = attrs["popular_threat_classification"]["suggested_threat_label"].as_str().map(String::from);
            Ok(r)
        }
        Err(ureq::Error::Status(404, _)) => Ok(r),
        Err(ureq::Error::Status(401, _)) => Err(anyhow!(tr!("err.vt_key_rejected"))),
        Err(ureq::Error::Status(429, _)) => Err(anyhow!(tr!("err.vt_rate_limit"))),
        Err(e) => Err(anyhow!("VirusTotal: {}", redact(&e.to_string(), api_key))),
    }
}

pub fn malwarebazaar(auth_key: &str, sha256: &str) -> Result<OnlineResult> {
    check_sha(sha256)?;
    if auth_key.trim().is_empty() {
        bail!(tr!("err.abusech_no_key"));
    }
    let resp = ureq::post("https://mb-api.abuse.ch/api/v1/")
        .set("Auth-Key", auth_key.trim())
        .timeout(Duration::from_secs(20))
        .send_form(&[("query", "get_info"), ("hash", sha256)])
        .map_err(|e| anyhow!("MalwareBazaar: {}", redact(&e.to_string(), auth_key)))?;
    let v: serde_json::Value = resp.into_json()?;
    let mut r = OnlineResult {
        source: "MalwareBazaar".into(),
        link: Some(format!("https://bazaar.abuse.ch/sample/{sha256}/")),
        ..Default::default()
    };
    if v["query_status"] == "ok" {
        r.found = true;
        r.malicious = 1;
        r.total = 1;
        r.label = v["data"][0]["signature"].as_str().map(String::from).or_else(|| Some("malware".into()));
    }
    Ok(r)
}
