//! Network Inspector (Avast "Wi-Fi Inspector" + more): Wi-Fi security, DNS servers (DNS hijack
//! check), default gateway, LAN devices (ARP), listening ports exposed to the network,
//! and every active connection mapped to its process, flagged against a botnet C2 IP blocklist
//! (abuse.ch Feodo Tracker) and code-signing state.
//!
//! Everything here is read-only and works without administrator rights. On macOS the socket
//! table comes from `netstat -anv` (which reports the owning process of every socket, even
//! root's); `lsof` is the fallback and only sees the current user's processes.

use crate::paths::AppPaths;
use crate::signature::SignStatus;
use crate::{tr, Finding};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiInfo {
    pub interface: String,
    pub ssid: Option<String>,
    /// Raw security mode, e.g. "WPA2 Personal", "WPA3 Personal", "None", "WEP".
    pub security: String,
    /// false for open / WEP / WPA(1) networks.
    pub secure: bool,
    pub channel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsServer {
    pub address: String,
    /// Known public resolver name (Cloudflare, Google, Quad9…) or None.
    pub provider: Option<String>,
    /// RFC1918 / link-local / loopback address (usually the router).
    pub private: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDevice {
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub is_gateway: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    pub pid: u32,
    pub process: String,
    pub exe: Option<String>,
    /// "tcp" / "udp"
    pub protocol: String,
    pub local: String,
    pub remote: String,
    pub remote_ip: String,
    pub remote_port: u16,
    /// e.g. ESTABLISHED, SYN_SENT
    pub state: String,
    /// Remote IP is on the C2 blocklist.
    pub blocklisted: bool,
    /// Code signature state of the owning process: Some(true) signed & valid, Some(false) unsigned/invalid.
    pub process_signed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Listener {
    pub pid: u32,
    pub process: String,
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// Bound to a non-loopback address (reachable from the network).
    pub exposed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkReport {
    pub wifi: Option<WifiInfo>,
    pub dns: Vec<DnsServer>,
    pub gateway: Option<String>,
    pub public_note: Option<String>,
    pub lan_devices: Vec<LanDevice>,
    pub connections: Vec<Connection>,
    pub listeners: Vec<Listener>,
    /// Problems found (open Wi-Fi, C2 connection, unsigned process listening on the network…), localized.
    pub findings: Vec<Finding>,
    pub blocklist_size: usize,
    pub blocklist_updated: Option<String>,
    /// Too few addresses, or too old, to say much about a connection.
    pub blocklist_weak: bool,
    pub checked_at: String,
}

const ENGINE: &str = "network";
const BLOCKLIST_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt";
const THREATFOX_URL: &str = "https://threatfox-api.abuse.ch/api/v1/";
const BLOCKLIST_FILE: &str = "ip_blocklist.txt";
/// Upper bound for waiting on slow probes (system_profiler, first-time codesign checks).
const SLOW_PROBE_BUDGET: Duration = Duration::from_millis(4000);

fn finding(name: &str, args: &[(&str, &dyn std::fmt::Display)], score: i32) -> Finding {
    Finding::localized(ENGINE, name, args, score)
}

// ---------------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------------

pub fn inspect(paths: &AppPaths) -> NetworkReport {
    let start = Instant::now();
    let mut notes: Vec<String> = Vec::new();

    // Slow probes run on their own threads while the fast ones run here.
    let wifi_handle = std::thread::spawn(platform::wifi);
    let dns_handle = std::thread::spawn(platform::dns_servers);

    let gateway = platform::gateway();
    let (sockets, all_visible) = collect_sockets();
    if !all_visible {
        notes.push(tr!("network.note.own_processes_only"));
    }
    let (blocklist, blocklist_updated) = load_blocklist(paths);

    // pid → (name, exe)
    let procs = process_table();
    let mut exes: Vec<PathBuf> = sockets
        .iter()
        .filter_map(|s| procs.get(&s.pid).and_then(|p| p.1.clone()))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    exes.sort();
    let budget = SLOW_PROBE_BUDGET.saturating_sub(start.elapsed());
    let sigs = crate::processes::signatures(&exes, budget);

    let proc_name = |s: &Sock| -> String {
        procs.get(&s.pid).map(|p| p.0.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| s.pname.clone())
    };
    let proc_exe = |pid: u32| -> Option<PathBuf> { procs.get(&pid).and_then(|p| p.1.clone()) };
    let sign_status = |pid: u32| -> Option<SignStatus> {
        proc_exe(pid).and_then(|e| sigs.get(&e).cloned().flatten()).map(|s| s.status)
    };

    let mut connections = Vec::new();
    let mut listeners = Vec::new();
    let mut seen_listeners = HashSet::new();
    for s in &sockets {
        if s.is_listener() {
            let port = s.local_port.unwrap_or(0);
            if !seen_listeners.insert((s.pid, s.proto, s.local_ip.clone(), port)) {
                continue;
            }
            listeners.push(Listener {
                pid: s.pid,
                process: proc_name(s),
                protocol: s.proto.to_string(),
                address: s.local_ip.clone(),
                port,
                exposed: !is_loopback_str(&s.local_ip),
            });
        } else if let Some((rip, rport)) = &s.remote {
            let exe = proc_exe(s.pid);
            let signed = sign_status(s.pid).and_then(|st| match st {
                SignStatus::Valid => Some(true),
                SignStatus::Unknown => None,
                _ => Some(false),
            });
            let blocklisted = rip.parse::<IpAddr>().map(|ip| blocklist.contains(&normalize_ip(ip))).unwrap_or(false);
            connections.push(Connection {
                pid: s.pid,
                process: proc_name(s),
                exe: exe.map(|e| e.to_string_lossy().into_owned()),
                protocol: s.proto.to_string(),
                local: endpoint(&s.local_ip, s.local_port),
                remote: endpoint(rip, Some(*rport)),
                remote_ip: rip.clone(),
                remote_port: *rport,
                state: s.state.clone(),
                blocklisted,
                process_signed: signed,
            });
        }
    }
    connections.sort_by(|a, b| {
        b.blocklisted
            .cmp(&a.blocklisted)
            .then_with(|| a.process.to_lowercase().cmp(&b.process.to_lowercase()))
            .then(a.remote.cmp(&b.remote))
    });
    listeners.sort_by(|a, b| b.exposed.cmp(&a.exposed).then(a.port.cmp(&b.port)).then(a.process.cmp(&b.process)));

    let lan_devices = {
        let mut v = platform::lan_devices();
        if v.is_empty() && gateway.is_some() {
            notes.push(tr!("network.note.lan_hidden"));
        }
        for d in &mut v {
            d.is_gateway = gateway.as_deref() == Some(d.ip.as_str());
        }
        v.sort_by(|a, b| b.is_gateway.cmp(&a.is_gateway).then_with(|| ip_sort_key(&a.ip).cmp(&ip_sort_key(&b.ip))));
        v
    };

    let dns = dns_handle.join().unwrap_or_default();
    let wifi_probe = wifi_handle.join().unwrap_or_default();
    if wifi_probe.ssid_hidden {
        notes.push(tr!("network.note.ssid_hidden"));
    }
    let wifi = wifi_probe.info;

    // ---- findings ----
    let mut findings = Vec::new();
    if let Some(w) = &wifi {
        if !w.secure {
            let name = w.ssid.clone().unwrap_or_else(|| tr!("network.wifi.current"));
            if is_open_security(&w.security) {
                findings.push(finding("Open-WiFi", &[("ssid", &name)], 40));
            } else {
                findings.push(finding("Weak-WiFi", &[("ssid", &name), ("security", &w.security)], 30));
            }
        }
    }
    let unknown_dns: Vec<&str> =
        dns.iter().filter(|d| !d.private && d.provider.is_none()).map(|d| d.address.as_str()).collect();
    if !unknown_dns.is_empty() {
        findings.push(finding("Unknown-DNS", &[("servers", &unknown_dns.join(", "))], 5));
    }

    let mut c2_seen = HashSet::new();
    for c in connections.iter().filter(|c| c.blocklisted) {
        if c2_seen.insert((c.pid, c.remote_ip.clone())) {
            findings.push(finding(
                "C2-Connection",
                &[("process", &c.process), ("pid", &c.pid), ("ip", &c.remote_ip), ("port", &c.remote_port)],
                100,
            ));
        }
    }

    // Untrusted processes talking to the Internet (one finding per process).
    let mut outbound: BTreeMap<u32, (String, usize)> = BTreeMap::new();
    for c in &connections {
        let public = c.remote_ip.parse::<IpAddr>().map(|ip| !is_private_ip(ip)).unwrap_or(false);
        let active = c.protocol == "udp" || c.state == "ESTABLISHED" || c.state == "SYN_SENT";
        if public && active && c.process_signed == Some(false) {
            outbound.entry(c.pid).or_insert_with(|| (c.process.clone(), 0)).1 += 1;
        }
    }
    for (pid, (name, count)) in outbound {
        let Some(exe) = proc_exe(pid) else { continue };
        if crate::processes::is_dev_path(&exe) {
            continue;
        }
        let Some(score) = sign_status(pid).and_then(untrusted_score) else { continue };
        findings.push(finding(
            "Unsigned-Outbound",
            &[("process", &name), ("pid", &pid), ("count", &count), ("path", &exe.display())],
            score.min(20),
        ));
    }

    // Untrusted processes accepting connections from the network.
    let mut flagged_listen = HashSet::new();
    for l in listeners.iter().filter(|l| l.exposed) {
        let Some(exe) = proc_exe(l.pid) else { continue };
        if crate::processes::is_dev_path(&exe) || !flagged_listen.insert(l.pid) {
            continue;
        }
        if let Some(score) = sign_status(l.pid).and_then(untrusted_score) {
            findings.push(finding(
                "Unsigned-Listener",
                &[("process", &l.process), ("pid", &l.pid), ("port", &l.port), ("path", &exe.display())],
                score + 5,
            ));
        }
    }

    // Remote-access / file-sharing / database services reachable from the LAN.
    let mut service_seen = HashSet::new();
    for l in listeners.iter().filter(|l| l.exposed && l.protocol == "tcp") {
        if let Some((service, score)) = risky_service(l.port) {
            if service_seen.insert(l.port) {
                findings.push(finding(
                    "Exposed-Service",
                    &[("service", &service), ("port", &l.port), ("process", &l.process)],
                    score,
                ));
            }
        }
    }
    findings.sort_by_key(|f| std::cmp::Reverse(f.score));

    NetworkReport {
        wifi,
        dns,
        gateway,
        public_note: if notes.is_empty() { None } else { Some(notes.join(" ")) },
        lan_devices,
        connections,
        listeners,
        findings,
        blocklist_size: blocklist.len(),
        blocklist_weak: blocklist_is_weak(blocklist.len(), blocklist_updated.as_deref()),
        blocklist_updated,
        checked_at: crate::util::now_rfc3339(),
    }
}

/// Download the command-server lists into the data directory: Feodo Tracker (no key needed) and,
/// with an abuse.ch key, ThreatFox. ThreatFox only serves the last 7 days, so its entries are
/// kept for 30 days. Returns the number of IPs.
pub fn update_blocklist(paths: &AppPaths, abusech_key: &str) -> anyhow::Result<usize> {
    use anyhow::Context;
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
    let ua = format!("Spinehog/{}", crate::VERSION);
    let body = agent
        .get(BLOCKLIST_URL)
        .set("User-Agent", &ua)
        .call()
        .map_err(|e| anyhow::anyhow!("{e}"))
        .with_context(|| tr!("network.err.blocklist_download"))?
        .into_string()
        .with_context(|| tr!("network.err.blocklist_download"))?;
    let feodo = parse_blocklist(&body);
    // The list can legitimately be empty when no C2 is online, but then it still has its header.
    if feodo.is_empty() && !body.contains("Feodo") {
        anyhow::bail!(tr!("network.err.blocklist_invalid"));
    }

    let file = paths.data.join(BLOCKLIST_FILE);
    let today = chrono::Utc::now().date_naive();
    let mut threatfox = std::fs::read_to_string(&file).map(|t| kept_threatfox(&t, today)).unwrap_or_default();
    let key = abusech_key.trim();
    if !key.is_empty() {
        // Feodo alone is still worth saving when ThreatFox is unreachable or rejects the key.
        match agent
            .post(THREATFOX_URL)
            .set("User-Agent", &ua)
            .set("Auth-Key", key)
            .send_json(serde_json::json!({ "query": "get_iocs", "days": 7 }))
            .map_err(|e| anyhow::anyhow!("{e}"))
            .and_then(|r| Ok(r.into_json::<serde_json::Value>()?))
        {
            Ok(v) => threatfox.extend(parse_threatfox(&v).into_iter().map(|ip| (ip, today))),
            Err(e) => crate::history::record(
                paths,
                "blocklist_update_failed",
                "ThreatFox",
                &crate::online::redact(&e.to_string(), key),
            ),
        }
    }

    let mut out = format!(
        "# Spinehog C2 IP blocklist (sources: abuse.ch Feodo Tracker, abuse.ch ThreatFox)\n# updated: {}\n",
        crate::util::now_rfc3339()
    );
    let mut all: HashSet<IpAddr> = HashSet::new();
    for ip in feodo {
        if all.insert(ip) {
            out.push_str(&format!("{ip}\n"));
        }
    }
    let mut rows: Vec<_> = threatfox.into_iter().collect();
    rows.sort();
    for (ip, day) in rows {
        if all.insert(ip) {
            out.push_str(&format!("{ip} threatfox {day}\n"));
        }
    }
    std::fs::create_dir_all(&paths.data).ok();
    crate::util::write_atomic(&file, out.as_bytes())?;
    Ok(all.len())
}

/// True when the saved list is older than a day (or missing).
pub fn blocklist_due(paths: &AppPaths) -> bool {
    std::fs::metadata(paths.data.join(BLOCKLIST_FILE))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_none_or(|age| age >= Duration::from_secs(24 * 3600))
}

/// ThreatFox rows saved earlier ("ip threatfox YYYY-MM-DD") that are not older than 30 days.
fn kept_threatfox(text: &str, today: chrono::NaiveDate) -> HashMap<IpAddr, chrono::NaiveDate> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let ip = parse_ip(it.next()?)?;
            (it.next()? == "threatfox").then_some(())?;
            let day: chrono::NaiveDate = it.next()?.parse().ok()?;
            ((today - day).num_days() <= 30).then_some((ip, day))
        })
        .collect()
}

/// Command-server addresses the reporter is reasonably sure about.
fn parse_threatfox(v: &serde_json::Value) -> Vec<IpAddr> {
    let Some(rows) = v.get("data").and_then(|d| d.as_array()) else { return Vec::new() };
    rows.iter()
        .filter(|r| {
            r["ioc_type"] == "ip:port"
                && r["threat_type"] == "botnet_cc"
                && r["confidence_level"].as_u64().unwrap_or(0) >= 75
        })
        .filter_map(|r| r["ioc"].as_str()?.rsplit_once(':').and_then(|(ip, _)| parse_ip(ip.trim_matches(['[', ']']))))
        .collect()
}

fn blocklist_is_weak(count: usize, updated: Option<&str>) -> bool {
    let age_days = updated
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_days());
    count < 50 || age_days.is_none_or(|d| d > 7)
}

/// Remote endpoints per process (one socket-table pass).
pub fn remotes_by_pid() -> HashMap<u32, Vec<(String, u16)>> {
    let mut m: HashMap<u32, Vec<(String, u16)>> = HashMap::new();
    for s in collect_sockets().0 {
        if let Some(r) = s.remote {
            m.entry(s.pid).or_default().push(r);
        }
    }
    m
}

/// Known malware command-server IPs (downloaded list; empty when never updated).
pub fn c2_blocklist(paths: &AppPaths) -> HashSet<IpAddr> {
    load_blocklist(paths).0
}

/// Number of Internet sockets per process (connections + listeners), from one socket-table pass.
pub fn connection_counts() -> HashMap<u32, usize> {
    let mut m = HashMap::new();
    for s in collect_sockets().0 {
        *m.entry(s.pid).or_insert(0) += 1;
    }
    m
}

// ---------------------------------------------------------------------------------------------
// Scoring helpers
// ---------------------------------------------------------------------------------------------

/// Score for an untrusted code signature; None when the signature is trustworthy or unknown.
fn untrusted_score(st: SignStatus) -> Option<i32> {
    match st {
        SignStatus::Valid | SignStatus::Unknown => None,
        SignStatus::AdHoc => Some(10),
        SignStatus::Unsigned | SignStatus::Untrusted => Some(20),
        SignStatus::Invalid => Some(30),
        SignStatus::Revoked => Some(40),
    }
}

/// Well-known services that should rarely be reachable from a (public) Wi-Fi network.
fn risky_service(port: u16) -> Option<(&'static str, i32)> {
    Some(match port {
        21 => ("FTP", 20),
        22 => ("SSH", 15),
        23 => ("Telnet", 30),
        139 | 445 => ("SMB", 15),
        3389 => ("RDP", 20),
        5900 => ("VNC", 20),
        3306 => ("MySQL", 10),
        5432 => ("PostgreSQL", 10),
        6379 => ("Redis", 15),
        9200 => ("Elasticsearch", 10),
        11211 => ("Memcached", 15),
        27017 => ("MongoDB", 15),
        _ => return None,
    })
}

fn is_open_security(sec: &str) -> bool {
    let s = sec.to_ascii_lowercase();
    s.starts_with("none") || s.starts_with("open") || s.is_empty()
}

/// Normalizes a raw security mode (ipconfig / system_profiler / netsh / nmcli) to a readable
/// label and whether it is considered secure.
fn classify_security(raw: &str) -> (String, bool) {
    let s = raw.trim().to_ascii_lowercase().replace("spairport_security_mode_", "").replace(['-', ' ', '/'], "_");
    let enterprise = s.contains("enterprise") || s.contains("802_1x") || s.contains("eap");
    let kind = if enterprise { "Enterprise" } else { "Personal" };
    if s.is_empty() {
        return ("Unknown".into(), true);
    }
    if s == "none" || s == "open" || s == "--" || s.starts_with("open_") {
        return ("None".into(), false);
    }
    if s.contains("owe") {
        return ("Enhanced Open (OWE)".into(), true);
    }
    if s.contains("wep") {
        return ("WEP".into(), false);
    }
    if s.contains("wpa3") || s.contains("sae") {
        if s.contains("wpa2") || s.contains("transition") {
            return (format!("WPA2/WPA3 {kind}"), true);
        }
        return (format!("WPA3 {kind}"), true);
    }
    if s.contains("wpa2") || s.contains("rsn") {
        return (format!("WPA2 {kind}"), true);
    }
    if s.contains("wpa") {
        return (format!("WPA {kind}"), false);
    }
    (raw.trim().to_string(), true)
}

// ---------------------------------------------------------------------------------------------
// IP helpers
// ---------------------------------------------------------------------------------------------

/// IPv4-mapped IPv6 (::ffff:a.b.c.d) → IPv4.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn strip_scope(ip: &str) -> &str {
    ip.split('%').next().unwrap_or(ip)
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    strip_scope(s.trim().trim_start_matches('[').trim_end_matches(']')).parse::<IpAddr>().ok().map(normalize_ip)
}

/// RFC1918, CGNAT (100.64/10, e.g. Tailscale), link-local, loopback, ULA, unspecified.
fn is_private_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            v6.is_loopback() || v6.is_unspecified() || (s0 & 0xffc0) == 0xfe80 || (s0 & 0xfe00) == 0xfc00
        }
    }
}

fn is_loopback_str(addr: &str) -> bool {
    match parse_ip(addr) {
        Some(ip) => ip.is_loopback(),
        None => addr.eq_ignore_ascii_case("localhost"),
    }
}

fn is_multicast_or_broadcast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast() || v4.octets()[3] == 255,
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

fn ip_sort_key(s: &str) -> (u8, u128) {
    match parse_ip(s) {
        Some(IpAddr::V4(v4)) => (0, u32::from(v4) as u128),
        Some(IpAddr::V6(v6)) => (1, u128::from(v6)),
        None => (2, 0),
    }
}

fn endpoint(ip: &str, port: Option<u16>) -> String {
    let port = port.map(|p| p.to_string()).unwrap_or_else(|| "*".into());
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

/// CIDR → provider name for well-known public DNS resolvers.
const DNS_PROVIDERS: &[(&str, &str)] = &[
    ("1.1.1.0/24", "Cloudflare"),
    ("1.0.0.0/24", "Cloudflare"),
    ("2606:4700:4700::/48", "Cloudflare"),
    ("8.8.8.8/32", "Google"),
    ("8.8.4.4/32", "Google"),
    ("2001:4860:4860::/48", "Google"),
    ("9.9.9.0/24", "Quad9"),
    ("149.112.112.0/24", "Quad9"),
    ("2620:fe::/48", "Quad9"),
    ("208.67.222.0/24", "OpenDNS (Cisco)"),
    ("208.67.220.0/24", "OpenDNS (Cisco)"),
    ("2620:119::/32", "OpenDNS (Cisco)"),
    ("2620:0:ccc::/48", "OpenDNS (Cisco)"),
    ("2620:0:ccd::/48", "OpenDNS (Cisco)"),
    ("94.140.14.0/23", "AdGuard DNS"),
    ("2a10:50c0::/32", "AdGuard DNS"),
    ("45.90.28.0/24", "NextDNS"),
    ("45.90.30.0/24", "NextDNS"),
    ("2a07:a8c0::/32", "NextDNS"),
    ("2a07:a8c1::/32", "NextDNS"),
    ("185.228.168.0/23", "CleanBrowsing"),
    ("2a0d:2a00::/32", "CleanBrowsing"),
    ("76.76.2.0/24", "Control D"),
    ("76.76.10.0/24", "Control D"),
    ("2606:1a40::/32", "Control D"),
    ("194.242.2.0/24", "Mullvad DNS"),
    ("2a07:e340::/32", "Mullvad DNS"),
    ("8.26.56.26/32", "Comodo Secure DNS"),
    ("8.20.247.20/32", "Comodo Secure DNS"),
    ("84.200.69.80/32", "DNS.WATCH"),
    ("84.200.70.40/32", "DNS.WATCH"),
    ("77.88.8.0/24", "Yandex DNS"),
    ("223.5.5.5/32", "AliDNS"),
    ("223.6.6.6/32", "AliDNS"),
    ("100.100.100.100/32", "Tailscale MagicDNS"),
    ("4.2.2.0/24", "Level3 / Lumen"),
];

fn in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net, bits)) = cidr.split_once('/') else { return false };
    let Ok(bits) = bits.parse::<u32>() else { return false };
    match (ip, net.parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(n))) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits.min(32)) };
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), Ok(IpAddr::V6(n))) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits.min(128)) };
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

fn dns_provider(ip: IpAddr) -> Option<&'static str> {
    DNS_PROVIDERS.iter().find(|(c, _)| in_cidr(ip, c)).map(|(_, n)| *n)
}

fn make_dns_list(addrs: impl IntoIterator<Item = String>) -> Vec<DnsServer> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for a in addrs {
        let a = strip_scope(a.trim()).to_string();
        let Some(ip) = parse_ip(&a) else { continue };
        if !seen.insert(ip) {
            continue;
        }
        out.push(DnsServer {
            address: ip.to_string(),
            provider: dns_provider(ip).map(String::from),
            private: is_private_ip(ip),
        });
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Blocklist
// ---------------------------------------------------------------------------------------------

fn parse_blocklist(text: &str) -> Vec<IpAddr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tok = line.split(|c: char| c.is_whitespace() || c == ',' || c == ';').next().unwrap_or("");
        // Feodo lists plain IPs; tolerate "ip:port" too.
        let tok = if tok.matches(':').count() == 1 { tok.split(':').next().unwrap_or(tok) } else { tok };
        if let Some(ip) = parse_ip(tok) {
            if seen.insert(ip) {
                out.push(ip);
            }
        }
    }
    out
}

fn load_blocklist(paths: &AppPaths) -> (HashSet<IpAddr>, Option<String>) {
    let file = paths.data.join(BLOCKLIST_FILE);
    let Ok(text) = std::fs::read_to_string(&file) else { return (HashSet::new(), None) };
    let updated = text
        .lines()
        .take_while(|l| l.starts_with('#'))
        .find_map(|l| l.strip_prefix("# updated:").map(|s| s.trim().to_string()))
        .or_else(|| {
            let m = std::fs::metadata(&file).ok()?.modified().ok()?;
            Some(chrono::DateTime::<chrono::Local>::from(m).to_rfc3339_opts(chrono::SecondsFormat::Secs, false))
        });
    (parse_blocklist(&text).into_iter().collect(), updated)
}

// ---------------------------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------------------------

fn process_table() -> HashMap<u32, (String, Option<PathBuf>)> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
    );
    sys.processes()
        .iter()
        .map(|(pid, p)| {
            (
                pid.as_u32(),
                (
                    p.name().to_string_lossy().into_owned(),
                    p.exe().filter(|e| !e.as_os_str().is_empty()).map(Path::to_path_buf),
                ),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Socket table
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
struct Sock {
    pid: u32,
    /// Process name as reported by the socket tool (may be truncated).
    pname: String,
    proto: &'static str,
    local_ip: String,
    local_port: Option<u16>,
    remote: Option<(String, u16)>,
    state: String,
}

impl Sock {
    fn is_listener(&self) -> bool {
        if self.proto == "tcp" {
            self.state == "LISTEN"
        } else {
            self.remote.is_none() && self.local_port.is_some()
        }
    }
}

fn normalize_state(s: &str) -> String {
    match s.trim().to_ascii_uppercase().as_str() {
        "LISTENING" => "LISTEN".into(),
        "ESTAB" => "ESTABLISHED".into(),
        "SYN-SENT" => "SYN_SENT".into(),
        "SYN-RECV" => "SYN_RECEIVED".into(),
        "TIME-WAIT" => "TIME_WAIT".into(),
        "CLOSE-WAIT" => "CLOSE_WAIT".into(),
        "FIN-WAIT-1" => "FIN_WAIT_1".into(),
        "FIN-WAIT-2" => "FIN_WAIT_2".into(),
        "LAST-ACK" => "LAST_ACK".into(),
        "UNCONN" => String::new(),
        other => other.to_string(),
    }
}

/// Returns the sockets and whether every process' sockets are visible.
fn collect_sockets() -> (Vec<Sock>, bool) {
    platform::sockets()
}

/// "ip:port" / "[v6]:port" / "*:*" (lsof, netstat -ano, ss) → (ip, port).
fn split_colon_endpoint(s: &str) -> (String, Option<u16>) {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ip, port)) = rest.split_once("]:") {
            return (strip_scope(ip).to_string(), port.parse().ok());
        }
        return (strip_scope(rest.trim_end_matches(']')).to_string(), None);
    }
    match s.rsplit_once(':') {
        // An unbracketed IPv6 address without port (contains several colons and no dots in the tail).
        Some((ip, port)) if !ip.contains(':') || port.parse::<u16>().is_ok() || port == "*" => {
            (strip_scope(ip).to_string(), port.parse().ok())
        }
        _ => (strip_scope(s).to_string(), None),
    }
}

/// "a.b.c.d.port" / "v6.port" / "*.*" (BSD netstat) → (ip, port).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn split_dot_endpoint(s: &str) -> (String, Option<u16>) {
    match s.rsplit_once('.') {
        Some((ip, port)) if ip.contains('.') || ip.contains(':') || ip == "*" => {
            (strip_scope(ip).to_string(), port.parse().ok())
        }
        _ => (strip_scope(s).to_string(), None),
    }
}

fn remote_of(ip: String, port: Option<u16>) -> Option<(String, u16)> {
    let unspecified = ip == "*" || ip.is_empty() || parse_ip(&ip).is_some_and(|i| i.is_unspecified());
    match port {
        Some(p) if p != 0 && !unspecified => Some((ip, p)),
        _ => None,
    }
}

/// macOS `netstat -anv` (macOS 14+ prints a `process:pid` column).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_netstat_bsd(text: &str) -> Option<Vec<Sock>> {
    if !text.lines().take(3).any(|l| l.contains("process:pid")) {
        return None;
    }
    let mut out = Vec::new();
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        let Some(first) = t.first() else { continue };
        let proto = if first.starts_with("tcp") {
            "tcp"
        } else if first.starts_with("udp") {
            "udp"
        } else {
            continue;
        };
        if t.len() < 10 {
            continue;
        }
        let (state, numbers_at) = if proto == "tcp" { (t[5].to_string(), 6) } else { (String::new(), 5) };
        let name_from = numbers_at + 4; // rxbytes txbytes rhiwat shiwat
        let Some(end) = (name_from..t.len()).find(|&i| {
            t[i].rsplit_once(':').is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        }) else {
            continue;
        };
        let joined = t[name_from..=end].join(" ");
        let (pname, pid) = joined.rsplit_once(':').unwrap_or(("", "0"));
        let Ok(pid) = pid.parse::<u32>() else { continue };
        let (lip, lport) = split_dot_endpoint(t[3]);
        let (rip, rport) = split_dot_endpoint(t[4]);
        out.push(Sock {
            pid,
            pname: pname.trim().to_string(),
            proto,
            local_ip: lip,
            local_port: lport,
            remote: remote_of(rip, rport),
            state,
        });
    }
    Some(out)
}

/// `lsof -nP -iTCP -iUDP -F pcnPTt` machine-readable output.
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn parse_lsof(text: &str) -> Vec<Sock> {
    let mut out = Vec::new();
    let mut pid = 0u32;
    let mut cmd = String::new();
    let mut cur: Option<(Option<&'static str>, String, String)> = None; // (proto, name, state)
    let flush = |cur: &mut Option<(Option<&'static str>, String, String)>, out: &mut Vec<Sock>, pid: u32, cmd: &str| {
        if let Some((Some(proto), name, state)) = cur.take() {
            if name.is_empty() {
                return;
            }
            let (local, remote) = match name.split_once("->") {
                Some((l, r)) => (l, Some(r)),
                None => (name.as_str(), None),
            };
            let (lip, lport) = split_colon_endpoint(local);
            let remote = remote.and_then(|r| {
                let (ip, port) = split_colon_endpoint(r);
                remote_of(ip, port)
            });
            out.push(Sock {
                pid,
                pname: cmd.to_string(),
                proto,
                local_ip: lip,
                local_port: lport,
                remote,
                state: normalize_state(&state),
            });
        }
    };
    for line in text.lines() {
        let Some(tag) = line.chars().next() else { continue };
        let val = &line[tag.len_utf8()..];
        match tag {
            'p' => {
                flush(&mut cur, &mut out, pid, &cmd);
                pid = val.parse().unwrap_or(0);
                cmd.clear();
            }
            'c' => cmd = val.to_string(),
            'f' => {
                flush(&mut cur, &mut out, pid, &cmd);
                cur = Some((None, String::new(), String::new()));
            }
            'P' => {
                if let Some(c) = cur.as_mut() {
                    c.0 = match val {
                        "TCP" => Some("tcp"),
                        "UDP" => Some("udp"),
                        _ => None,
                    };
                }
            }
            'n' => {
                if let Some(c) = cur.as_mut() {
                    c.1 = val.to_string();
                }
            }
            'T' => {
                if let (Some(c), Some(st)) = (cur.as_mut(), val.strip_prefix("ST=")) {
                    c.2 = st.to_string();
                }
            }
            _ => {}
        }
    }
    flush(&mut cur, &mut out, pid, &cmd);
    out
}

/// Windows `netstat -ano`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_netstat_windows(text: &str) -> Vec<Sock> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < 4 {
            continue;
        }
        let (proto, state, pid) = match t[0].to_ascii_uppercase().as_str() {
            "TCP" if t.len() >= 5 => ("tcp", normalize_state(t[3]), t[4]),
            "UDP" => ("udp", String::new(), t[t.len() - 1]),
            _ => continue,
        };
        let Ok(pid) = pid.parse::<u32>() else { continue };
        let (lip, lport) = split_colon_endpoint(t[1]);
        let (rip, rport) = split_colon_endpoint(t[2]);
        out.push(Sock {
            pid,
            pname: String::new(),
            proto,
            local_ip: lip,
            local_port: lport,
            remote: remote_of(rip, rport),
            state,
        });
    }
    out
}

/// Linux `ss -tunapH`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_ss(text: &str) -> Vec<Sock> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < 6 {
            continue;
        }
        let proto = match t[0] {
            "tcp" => "tcp",
            "udp" => "udp",
            _ => continue,
        };
        let rest = t[6..].join(" ");
        let pid = rest
            .split("pid=")
            .nth(1)
            .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let pname = rest.split("((\"").nth(1).and_then(|s| s.split('"').next()).unwrap_or("").to_string();
        let (lip, lport) = split_colon_endpoint(t[4]);
        let (rip, rport) = split_colon_endpoint(t[5]);
        out.push(Sock {
            pid,
            pname,
            proto,
            local_ip: lip,
            local_port: lport,
            remote: remote_of(rip, rport),
            state: normalize_state(t[1]),
        });
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Text parsers shared by the platform probes
// ---------------------------------------------------------------------------------------------

/// `scutil --dns`: nameservers of the default (non domain-scoped, non-mDNS) resolvers.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_scutil_dns(text: &str) -> Vec<String> {
    let (main, scoped) = match text.find("DNS configuration (for scoped queries)") {
        Some(i) => (&text[..i], &text[i..]),
        None => (text, ""),
    };
    let collect = |section: &str, require_default: bool| -> Vec<String> {
        let mut out = Vec::new();
        for block in section.split("resolver #").skip(1) {
            let lines: Vec<&str> = block.lines().map(str::trim).collect();
            let has = |k: &str| lines.iter().any(|l| l.split(':').next().is_some_and(|x| x.trim() == k));
            if lines.iter().any(|l| l.starts_with("options") && l.contains("mdns")) {
                continue;
            }
            if require_default && has("domain") {
                continue;
            }
            for l in &lines {
                if l.starts_with("nameserver[") {
                    if let Some((_, v)) = l.split_once(" : ") {
                        out.push(v.trim().to_string());
                    }
                }
            }
        }
        out
    };
    let primary = collect(main, true);
    if !primary.is_empty() {
        return primary;
    }
    collect(scoped, false)
}

/// `arp -an` (macOS/BSD): "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]".
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_arp_bsd(text: &str) -> Vec<LanDevice> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        if line.contains("incomplete") || line.contains("permanent") {
            continue;
        }
        let Some(ip) = line.split_once('(').and_then(|(_, r)| r.split_once(')')).map(|(ip, _)| ip) else { continue };
        let Some(mac) = line.split(" at ").nth(1).and_then(|r| r.split_whitespace().next()) else { continue };
        let iface = line.split(" on ").nth(1).and_then(|r| r.split_whitespace().next()).unwrap_or("");
        push_lan_device(&mut out, &mut seen, ip, mac, iface);
    }
    out
}

/// Windows `arp -a`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_arp_windows(text: &str) -> Vec<LanDevice> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut iface = String::new();
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if line.trim_start().starts_with("Interface:") || line.contains(" --- 0x") {
            iface = t.get(1).unwrap_or(&"").to_string();
            continue;
        }
        if t.len() >= 3 && t[2].eq_ignore_ascii_case("dynamic") {
            push_lan_device(&mut out, &mut seen, t[0], t[1], &iface);
        }
    }
    out
}

/// Linux `ip neigh show`: "192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE".
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_ip_neigh(text: &str) -> Vec<LanDevice> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        let get = |k: &str| t.iter().position(|x| *x == k).and_then(|i| t.get(i + 1)).copied();
        if let (Some(ip), Some(mac)) = (t.first(), get("lladdr")) {
            if line.contains("FAILED") || line.contains("INCOMPLETE") {
                continue;
            }
            push_lan_device(&mut out, &mut seen, ip, mac, get("dev").unwrap_or(""));
        }
    }
    out
}

fn normalize_mac(mac: &str) -> Option<String> {
    let parts: Vec<&str> = mac.split([':', '-']).collect();
    if parts.len() != 6
        || parts.iter().any(|p| p.is_empty() || p.len() > 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(parts.iter().map(|p| format!("{:0>2}", p.to_ascii_lowercase())).collect::<Vec<_>>().join(":"))
}

fn push_lan_device(out: &mut Vec<LanDevice>, seen: &mut HashSet<(String, String)>, ip: &str, mac: &str, iface: &str) {
    let Some(addr) = parse_ip(ip) else { return };
    let Some(mac) = normalize_mac(mac) else { return };
    let first = u8::from_str_radix(&mac[..2], 16).unwrap_or(0);
    if mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" || first & 1 == 1 {
        return; // broadcast / multicast MAC
    }
    if is_multicast_or_broadcast(addr) || !is_private_ip(addr) || addr.is_loopback() {
        return;
    }
    if seen.insert((addr.to_string(), mac.clone())) {
        out.push(LanDevice { ip: addr.to_string(), mac, interface: iface.to_string(), is_gateway: false });
    }
}

/// `route -n get default` (macOS/BSD).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_route_get(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.trim().strip_prefix("gateway:").map(|g| g.trim().to_string())).filter(|g| !g.is_empty())
}

/// `ipconfig getsummary <if>` (macOS): (ssid, security, is_wifi).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_ipconfig_summary(text: &str) -> (Option<String>, Option<String>, bool) {
    let mut ssid = None;
    let mut sec = None;
    let mut wifi = false;
    for l in text.lines().map(str::trim) {
        if let Some(v) = l.strip_prefix("SSID : ") {
            ssid = Some(v.trim().to_string());
        } else if let Some(v) = l.strip_prefix("Security : ") {
            sec = Some(v.trim().to_string());
        } else if l.starts_with("InterfaceType : WiFi") {
            wifi = true;
        }
    }
    (ssid, sec, wifi)
}

#[derive(Debug, Clone, Default)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct SpWifi {
    connected: bool,
    ssid: Option<String>,
    security: Option<String>,
    channel: Option<String>,
}

/// `system_profiler SPAirPortDataType -json` → current network of `iface`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_system_profiler(json: &str, iface: &str) -> Option<SpWifi> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let ifs = v
        .get("SPAirPortDataType")?
        .as_array()?
        .iter()
        .filter_map(|e| e.get("spairport_airport_interfaces")?.as_array())
        .flatten();
    for i in ifs {
        if i.get("_name").and_then(|n| n.as_str()) != Some(iface) {
            continue;
        }
        let connected =
            i.get("spairport_status_information").and_then(|s| s.as_str()) == Some("spairport_status_connected");
        let cur = i.get("spairport_current_network_information");
        let s = |k: &str| cur.and_then(|c| c.get(k)).and_then(|x| x.as_str()).map(String::from);
        return Some(SpWifi {
            connected,
            ssid: s("_name"),
            security: s("spairport_security_mode"),
            channel: s("spairport_network_channel"),
        });
    }
    None
}

/// Windows `netsh wlan show interfaces`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_netsh_wlan(text: &str) -> Option<WifiInfo> {
    let mut m: HashMap<String, String> = HashMap::new();
    for l in text.lines() {
        if let Some((k, v)) = l.split_once(" : ") {
            m.entry(k.trim().to_string()).or_insert_with(|| v.trim().to_string());
        }
    }
    let state = m.get("State").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if !state.starts_with("connected") {
        return None;
    }
    let (security, secure) = classify_security(m.get("Authentication").map(String::as_str).unwrap_or(""));
    Some(WifiInfo {
        interface: m.get("Name").cloned().unwrap_or_else(|| "Wi-Fi".into()),
        ssid: m.get("SSID").cloned().filter(|s| !s.is_empty()),
        security,
        secure,
        channel: m.get("Channel").cloned(),
    })
}

/// Linux `nmcli -t -f ACTIVE,SSID,SECURITY,CHAN,DEVICE dev wifi`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_nmcli_wifi(text: &str) -> Option<WifiInfo> {
    for l in text.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 5 && f[0] == "yes" {
            let raw = if f[2].trim().is_empty() { "none" } else { f[2] };
            let (security, secure) = classify_security(raw);
            return Some(WifiInfo {
                interface: f[4].to_string(),
                ssid: Some(f[1].to_string()).filter(|s| !s.is_empty()),
                security,
                secure,
                channel: Some(f[3].to_string()).filter(|s| !s.is_empty()),
            });
        }
    }
    None
}

#[derive(Debug, Default)]
struct WifiProbe {
    info: Option<WifiInfo>,
    /// The SSID exists but the OS hides it (macOS without Location permission).
    ssid_hidden: bool,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn clean_ssid(s: Option<String>) -> (Option<String>, bool) {
    match s {
        Some(s) if s.contains("redacted") || s.is_empty() => (None, true),
        other => (other, false),
    }
}

// ---------------------------------------------------------------------------------------------
// Platform probes
// ---------------------------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use once_cell::sync::Lazy;
    use parking_lot::Mutex;
    use std::sync::mpsc;

    const T: Duration = Duration::from_secs(5);

    fn run(prog: &str, args: &[&str], timeout: Duration) -> Option<String> {
        crate::util::run_cmd(prog, args, timeout).map(|(_, out, _)| out)
    }

    pub fn sockets() -> (Vec<Sock>, bool) {
        let mut all = Vec::new();
        let mut ok = true;
        for p in ["tcp", "udp"] {
            match run("/usr/sbin/netstat", &["-anv", "-p", p], T).as_deref().and_then(parse_netstat_bsd) {
                Some(v) => all.extend(v),
                None => ok = false,
            }
        }
        if ok {
            return (all, true);
        }
        let text = run("/usr/sbin/lsof", &["-nP", "-iTCP", "-iUDP", "-F", "pcnPTt"], T).unwrap_or_default();
        (parse_lsof(&text), false)
    }

    pub fn gateway() -> Option<String> {
        parse_route_get(&run("/sbin/route", &["-n", "get", "default"], T)?)
    }

    pub fn dns_servers() -> Vec<DnsServer> {
        make_dns_list(parse_scutil_dns(&run("/usr/sbin/scutil", &["--dns"], T).unwrap_or_default()))
    }

    pub fn lan_devices() -> Vec<LanDevice> {
        parse_arp_bsd(&run("/usr/sbin/arp", &["-an"], T).unwrap_or_default())
    }

    fn wifi_interface() -> Option<String> {
        let text = run("/usr/sbin/networksetup", &["-listallhardwareports"], T)?;
        let mut lines = text.lines();
        while let Some(l) = lines.next() {
            if l.starts_with("Hardware Port:") && (l.contains("Wi-Fi") || l.contains("AirPort")) {
                return lines.next().and_then(|d| d.strip_prefix("Device:")).map(|d| d.trim().to_string());
            }
        }
        None
    }

    /// system_profiler takes ~5 s: its result is cached and refreshed in the background.
    type SpEntry = (Instant, String, Option<SpWifi>);
    static SP_CACHE: Lazy<Mutex<Option<SpEntry>>> = Lazy::new(|| Mutex::new(None));

    fn system_profiler(iface: &str, wait: Duration) -> Option<SpWifi> {
        if let Some((at, i, v)) = SP_CACHE.lock().as_ref() {
            if i == iface && at.elapsed() < Duration::from_secs(120) {
                return v.clone();
            }
        }
        let (tx, rx) = mpsc::channel();
        let iface_owned = iface.to_string();
        std::thread::spawn(move || {
            let v = run("/usr/sbin/system_profiler", &["SPAirPortDataType", "-json"], Duration::from_secs(20))
                .and_then(|j| parse_system_profiler(&j, &iface_owned));
            *SP_CACHE.lock() = Some((Instant::now(), iface_owned, v.clone()));
            let _ = tx.send(v);
        });
        rx.recv_timeout(wait).ok().flatten()
    }

    pub fn wifi() -> WifiProbe {
        let Some(iface) = wifi_interface() else { return WifiProbe::default() };
        let sp_iface = iface.clone();
        let sp = std::thread::spawn(move || system_profiler(&sp_iface, Duration::from_millis(3500)));
        let (ip_ssid, ip_sec, is_wifi) = run("/usr/sbin/ipconfig", &["getsummary", &iface], T)
            .map(|t| parse_ipconfig_summary(&t))
            .unwrap_or((None, None, false));
        let sp = sp.join().ok().flatten();
        let connected =
            sp.as_ref().map(|s| s.connected).unwrap_or(false) || (is_wifi && (ip_ssid.is_some() || ip_sec.is_some()));
        if !connected {
            return WifiProbe::default();
        }
        let raw_sec = ip_sec.or_else(|| sp.as_ref().and_then(|s| s.security.clone())).unwrap_or_default();
        let (security, secure) = classify_security(&raw_sec);
        let (ssid, hidden) = clean_ssid(
            ip_ssid
                .filter(|s| !s.contains("redacted"))
                .or_else(|| sp.as_ref().and_then(|s| s.ssid.clone()))
                .or(Some(String::new())),
        );
        WifiProbe {
            info: Some(WifiInfo { interface: iface, ssid, security, secure, channel: sp.and_then(|s| s.channel) }),
            ssid_hidden: hidden,
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;

    const T: Duration = Duration::from_secs(8);

    fn run(prog: &str, args: &[&str]) -> Option<String> {
        crate::util::run_cmd(prog, args, T).map(|(_, out, _)| out)
    }

    fn ps(script: &str) -> Option<String> {
        run("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", script])
    }

    pub fn sockets() -> (Vec<Sock>, bool) {
        (parse_netstat_windows(&run("netstat.exe", &["-ano"]).unwrap_or_default()), true)
    }

    pub fn gateway() -> Option<String> {
        ps("(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "0.0.0.0")
    }

    pub fn dns_servers() -> Vec<DnsServer> {
        let out = ps("Get-DnsClientServerAddress | Select-Object -ExpandProperty ServerAddresses").unwrap_or_default();
        make_dns_list(out.lines().map(String::from))
    }

    pub fn lan_devices() -> Vec<LanDevice> {
        parse_arp_windows(&run("arp.exe", &["-a"]).unwrap_or_default())
    }

    pub fn wifi() -> WifiProbe {
        let info = run("netsh.exe", &["wlan", "show", "interfaces"]).and_then(|t| parse_netsh_wlan(&t));
        WifiProbe { info, ssid_hidden: false }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    use super::*;

    const T: Duration = Duration::from_secs(5);

    fn run(prog: &str, args: &[&str]) -> Option<String> {
        crate::util::run_cmd(prog, args, T).map(|(_, out, _)| out)
    }

    pub fn sockets() -> (Vec<Sock>, bool) {
        if let Some(out) = run("ss", &["-tunapH"]) {
            let all = nix_is_root();
            return (parse_ss(&out), all);
        }
        let text = run("lsof", &["-nP", "-iTCP", "-iUDP", "-F", "pcnPTt"]).unwrap_or_default();
        (parse_lsof(&text), nix_is_root())
    }

    fn nix_is_root() -> bool {
        run("id", &["-u"]).map(|s| s.trim() == "0").unwrap_or(false)
    }

    pub fn gateway() -> Option<String> {
        let out = run("ip", &["route", "show", "default"])?;
        let t: Vec<&str> = out.split_whitespace().collect();
        t.iter().position(|x| *x == "via").and_then(|i| t.get(i + 1)).map(|s| s.to_string())
    }

    pub fn dns_servers() -> Vec<DnsServer> {
        // systemd-resolved: the stub (127.0.0.53) hides the real upstream servers.
        let text = std::fs::read_to_string("/run/systemd/resolve/resolv.conf")
            .or_else(|_| std::fs::read_to_string("/etc/resolv.conf"))
            .unwrap_or_default();
        make_dns_list(text.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).map(|s| s.trim().to_string()))
    }

    pub fn lan_devices() -> Vec<LanDevice> {
        parse_ip_neigh(&run("ip", &["neigh", "show"]).unwrap_or_default())
    }

    pub fn wifi() -> WifiProbe {
        let info = run("nmcli", &["-t", "-f", "ACTIVE,SSID,SECURITY,CHAN,DEVICE", "dev", "wifi"])
            .and_then(|t| parse_nmcli_wifi(&t));
        WifiProbe { info, ssid_hidden: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threatfox_keeps_only_confident_command_servers() {
        let v = serde_json::json!({"query_status":"ok","data":[
            {"ioc":"203.0.113.7:443","ioc_type":"ip:port","threat_type":"botnet_cc","confidence_level":100},
            {"ioc":"203.0.113.8:80","ioc_type":"ip:port","threat_type":"botnet_cc","confidence_level":50},
            {"ioc":"203.0.113.9:80","ioc_type":"ip:port","threat_type":"payload_delivery","confidence_level":100},
            {"ioc":"evil.example","ioc_type":"domain","threat_type":"botnet_cc","confidence_level":100}]});
        assert_eq!(parse_threatfox(&v), vec!["203.0.113.7".parse::<IpAddr>().unwrap()]);
        let day = |s: &str| s.parse::<chrono::NaiveDate>().unwrap();
        let kept = kept_threatfox(
            "# x\n203.0.113.1\n203.0.113.2 threatfox 2026-12-01\n203.0.113.3 threatfox 2026-10-01\n",
            day("2026-12-23"),
        );
        assert_eq!(kept.len(), 1);
        assert!(blocklist_is_weak(4, Some(&crate::util::now_rfc3339())));
        assert!(!blocklist_is_weak(400, Some(&crate::util::now_rfc3339())));
        assert!(blocklist_is_weak(400, None));
    }

    const NETSTAT_TCP: &str = "Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
tcp4       0      0  192.168.2.14.64636     160.79.104.10.443      ESTABLISHED        12516         7562  131072  131860           claude:58239  00102 00000008 000000000021b7da 20000081 04000900      3      0 000004
tcp4       0      0  192.168.2.14.61965     149.154.170.96.443     ESTABLISHED        14474         2881  131072  131396 Google Chrome He:31024  00102 00000008 000000000021aed9 20000080 04000900      3      0 000004
tcp46      0      0  *.3306                 *.*                    LISTEN                 0            0  131072  131072  OrbStack Helper:7794   00100 00000006 00000000000069c4 00000000 00000800      1      0 000000
tcp6       0      0  ::1.8021               *.*                    LISTEN                 0            0  131072  131072          launchd:1      00180 00000006 000000000000070d 00000000 00000800      1      0 000000
";
    const NETSTAT_UDP: &str = "Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
udp4       0      0  192.168.2.14.58098     142.251.155.7.443                          8558         3164 1048576   29040 Google Chrome He:31024  00102 00000000 000000000021b80e 20000000 04200900      2      0 000002
udp4       0      0  *.5353                 *.*                                        0            0  786896    9216    mDNSResponder:512   00100 00000000 0000000000000a17 00000000 00000800      2      0 000000
";

    #[test]
    fn parses_macos_netstat() {
        let v = parse_netstat_bsd(NETSTAT_TCP).unwrap();
        assert_eq!(v.len(), 4);
        assert_eq!(v[0].pid, 58239);
        assert_eq!(v[0].remote, Some(("160.79.104.10".into(), 443)));
        assert_eq!(v[0].state, "ESTABLISHED");
        assert_eq!(v[1].pname, "Google Chrome He");
        assert!(v[2].is_listener() && v[2].local_ip == "*" && v[2].local_port == Some(3306) && v[2].pid == 7794);
        assert_eq!(v[3].local_ip, "::1");
        assert!(is_loopback_str(&v[3].local_ip));
        let u = parse_netstat_bsd(NETSTAT_UDP).unwrap();
        assert_eq!(u[0].remote, Some(("142.251.155.7".into(), 443)));
        assert!(!u[0].is_listener());
        assert!(u[1].is_listener());
        assert_eq!(u[1].pid, 512);
        assert!(parse_netstat_bsd("Proto Recv-Q Send-Q Local Address Foreign Address (state)\n").is_none());
    }

    #[test]
    fn parses_lsof() {
        let text = "p752\ncrapportd\nf11\ntIPv4\nPTCP\nn*:64255\nTST=LISTEN\nTQR=0\nf12\ntIPv6\nPUDP\nn*:*\np5319\ncclaude\nf9\ntIPv4\nPTCP\nn192.168.2.14:64612->160.79.104.10:443\nTST=ESTABLISHED\nf10\ntIPv6\nPTCP\nn[fe80::1%lo0]:5000->[2001:db8::1]:22\nTST=SYN_SENT\n";
        let v = parse_lsof(text);
        assert_eq!(v.len(), 4);
        assert!(v[0].is_listener() && v[0].local_port == Some(64255));
        assert!(!v[1].is_listener());
        assert_eq!(v[2].pid, 5319);
        assert_eq!(v[2].pname, "claude");
        assert_eq!(v[2].remote, Some(("160.79.104.10".into(), 443)));
        assert_eq!(v[3].local_ip, "fe80::1");
        assert_eq!(v[3].remote, Some(("2001:db8::1".into(), 22)));
        assert_eq!(endpoint("2001:db8::1", Some(22)), "[2001:db8::1]:22");
    }

    #[test]
    fn parses_windows_and_linux_sockets() {
        let w = parse_netstat_windows("  Proto  Local Address  Foreign Address  State  PID\n  TCP    0.0.0.0:135   0.0.0.0:0   LISTENING   1100\n  TCP    10.0.0.5:5000  52.1.2.3:443  ESTABLISHED  4242\n  UDP    [::]:500   *:*   4520\n");
        assert_eq!(w.len(), 3);
        assert!(w[0].is_listener());
        assert_eq!(w[1].remote, Some(("52.1.2.3".into(), 443)));
        assert!(w[2].is_listener() && w[2].local_ip == "::");
        let l = parse_ss("tcp   LISTEN 0  4096  0.0.0.0:22  0.0.0.0:*  users:((\"sshd\",pid=812,fd=3))\ntcp ESTAB 0 0 192.168.1.2:41000 1.2.3.4:443 users:((\"curl\",pid=99,fd=5))\nudp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=5,fd=13))\n");
        assert_eq!(l.len(), 3);
        assert!(l[0].is_listener() && l[0].pid == 812 && l[0].pname == "sshd");
        assert_eq!(l[1].state, "ESTABLISHED");
        assert!(l[2].is_listener() && l[2].local_ip == "127.0.0.53");
    }

    #[test]
    fn parses_scutil_dns() {
        let text = "DNS configuration\n\nresolver #1\n  search domain[0] : lan\n  nameserver[0] : 192.168.2.253\n  nameserver[1] : 1.1.1.1\n  if_index : 11 (en0)\n\nresolver #2\n  domain   : local\n  options  : mdns\n\nresolver #3\n  domain   : corp.example\n  nameserver[0] : 10.8.0.1\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 192.168.2.253\n";
        assert_eq!(parse_scutil_dns(text), vec!["192.168.2.253", "1.1.1.1"]);
        let list = make_dns_list(vec![
            "192.168.2.253".into(),
            "1.1.1.1".into(),
            "2606:4700:4700::1111".into(),
            "203.113.1.1".into(),
            "1.1.1.1".into(),
        ]);
        assert_eq!(list.len(), 4);
        assert!(list[0].private && list[0].provider.is_none());
        assert_eq!(list[1].provider.as_deref(), Some("Cloudflare"));
        assert_eq!(list[2].provider.as_deref(), Some("Cloudflare"));
        assert!(!list[3].private && list[3].provider.is_none());
    }

    #[test]
    fn parses_arp_and_route() {
        let text = "? (74.125.250.247) at (incomplete) on bridge100 ifscope [bridge]\n? (192.168.2.27) at 52:ca:d0:4:62:96 on en0 ifscope [ethernet]\n? (192.168.2.253) at e8:43:68:6a:d4:74 on en0 ifscope [ethernet]\n? (192.168.2.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n? (192.168.97.0) at a6:cf:99:35:e7:65 on bridge101 ifscope permanent [bridge]\n? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n";
        let v = parse_arp_bsd(text);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mac, "52:ca:d0:04:62:96");
        assert_eq!(v[1].interface, "en0");
        assert_eq!(
            parse_route_get(
                "   route to: default\ndestination: default\n    gateway: 192.168.2.253\n  interface: en0\n"
            )
            .as_deref(),
            Some("192.168.2.253")
        );
        let w = parse_arp_windows("Interface: 192.168.1.5 --- 0xb\n  Internet Address      Physical Address      Type\n  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n");
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].interface, "192.168.1.5");
        let n =
            parse_ip_neigh("192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n192.168.1.9 dev wlan0 FAILED\n");
        assert_eq!(n.len(), 1);
    }

    #[test]
    fn classifies_wifi_security() {
        assert_eq!(classify_security("WPA2_PSK"), ("WPA2 Personal".to_string(), true));
        assert_eq!(
            classify_security("spairport_security_mode_wpa3_transition"),
            ("WPA2/WPA3 Personal".to_string(), true)
        );
        assert_eq!(classify_security("spairport_security_mode_none"), ("None".to_string(), false));
        assert!(!classify_security("WEP").1);
        assert!(!classify_security("WPA_PSK").1);
        assert!(classify_security("WPA2-Enterprise").1);
        assert!(classify_security("OWE").1);
        let (ssid, sec, wifi) = parse_ipconfig_summary("<dictionary> {\n  BSSID : <redacted>\n  InterfaceType : WiFi\n  SSID : <redacted>\n  Security : WPA2_PSK\n}");
        assert!(wifi);
        assert_eq!(sec.as_deref(), Some("WPA2_PSK"));
        assert_eq!(clean_ssid(ssid), (None, true));
        let sp = r#"{"SPAirPortDataType":[{"spairport_airport_interfaces":[{"_name":"en0","spairport_status_information":"spairport_status_connected","spairport_current_network_information":{"_name":"Home","spairport_network_channel":"100 (5GHz, 80MHz)","spairport_security_mode":"spairport_security_mode_wpa2_personal"}}]}]}"#;
        let s = parse_system_profiler(sp, "en0").unwrap();
        assert!(s.connected);
        assert_eq!(s.ssid.as_deref(), Some("Home"));
        assert_eq!(s.channel.as_deref(), Some("100 (5GHz, 80MHz)"));
        let n = parse_netsh_wlan("    Name                   : Wi-Fi\n    State                  : connected\n    SSID                   : Cafe\n    Authentication         : Open\n    Channel                : 6\n").unwrap();
        assert!(!n.secure && n.ssid.as_deref() == Some("Cafe"));
        let l = parse_nmcli_wifi("no:Other:WPA2:1:wlan0\nyes:Home:WPA2 WPA3:36:wlan0\n").unwrap();
        assert!(l.secure && l.channel.as_deref() == Some("36"));
    }

    #[test]
    fn blocklist_and_ip_helpers() {
        let v = parse_blocklist("# Feodo Tracker\n#\n1.2.3.4\n5.6.7.8:443\nnot-an-ip\n1.2.3.4\n2001:db8::1\n");
        assert_eq!(v.len(), 3);
        assert!(is_private_ip("100.100.100.100".parse().unwrap()));
        assert!(is_private_ip("fd00::1".parse().unwrap()));
        assert!(is_private_ip("fe80::1".parse().unwrap()));
        assert!(!is_private_ip("8.8.8.8".parse().unwrap()));
        assert_eq!(normalize_ip("::ffff:1.2.3.4".parse().unwrap()), "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(risky_service(22).map(|s| s.0), Some("SSH"));
    }
}
