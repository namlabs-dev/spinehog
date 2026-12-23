//! `spinehog`: the Spinehog command-line interface (shares the engine with the app).

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use spinehog_core::i18n::{self, Lang};
use spinehog_core::paths::AppPaths;
use spinehog_core::scanner::{Engine, FileReport, ScanProfile};
use spinehog_core::{
    hashdb, history, monitor, network, online, persistence, posture, privacy, processes, quarantine, service, shredder,
    tr, Verdict,
};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "spinehog", version, about = "Spinehog: multi-layer virus, trojan and malware scanner")]
struct Cli {
    /// Output language: en, vi or ja (default: the `language` setting, then the OS language)
    #[arg(long, global = true, value_name = "LANG")]
    lang: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan files/folders (default: quick scan of high-risk locations)
    Scan {
        /// Paths to scan (empty = quick scan)
        paths: Vec<PathBuf>,
        /// Full scan (user folders + applications + system libraries)
        #[arg(long)]
        full: bool,
        /// Quarantine files judged "Malicious"
        #[arg(long)]
        quarantine: bool,
        /// Show every indicator, including zero-score ones
        #[arg(short, long)]
        verbose: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// List and assess persistence items (auto-start programs)
    Persistence {
        /// Also show clean items
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Manage the quarantine
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Look up a hash on VirusTotal / MalwareBazaar (only the SHA-256 is sent)
    Lookup { target: String },
    /// Update the hash database from MalwareBazaar (needs an abuse.ch Auth-Key)
    Update {
        /// Auth-Key (defaults to the value in the configuration)
        #[arg(long)]
        key: Option<String>,
    },
    /// Import malware hashes from a txt/csv file
    Import { file: PathBuf },
    /// Real-time protection service
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },
    /// Install/uninstall the auto-start background service
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Engine, rules and database information
    Info,
    /// Recent events
    History {
        #[arg(short, long, default_value_t = 30)]
        limit: usize,
    },
    /// Security health check of this computer (firewall, encryption, updates…)
    Health {
        #[arg(long)]
        json: bool,
    },
    /// Network inspection: Wi-Fi, DNS, LAN devices, open ports, connections to known C2 servers
    Network {
        #[arg(long)]
        json: bool,
        /// Download the latest C2 IP blocklist first
        #[arg(long)]
        update: bool,
    },
    /// Running processes with signature and risk
    Processes {
        #[arg(long)]
        json: bool,
        /// Show every process, not only unsigned / risky ones
        #[arg(long)]
        all: bool,
    },
    /// Apps holding camera, microphone, screen recording and other privacy permissions
    Privacy {
        #[arg(long)]
        json: bool,
    },
    /// Securely overwrite and delete files or folders (irreversible)
    Shred {
        paths: Vec<PathBuf>,
        /// Do not ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum QuarantineAction {
    List,
    Add { path: PathBuf },
    Restore { id: String },
    Delete { id: String },
}

#[derive(Subcommand)]
enum AgentAction {
    /// Run real-time protection in the current process
    Run,
    /// Ask the running service to stop
    Stop,
    Status,
}

#[derive(Subcommand)]
enum ServiceAction {
    Install,
    Uninstall,
    Status,
}

struct Style {
    on: bool,
}

impl Style {
    fn c(&self, code: &str, s: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    fn verdict(&self, v: Verdict) -> String {
        let label = v.label();
        match v {
            Verdict::Malicious => self.c("1;31", &label.to_uppercase()),
            Verdict::Suspicious => self.c("1;33", &label.to_uppercase()),
            Verdict::Clean => self.c("32", &label),
        }
    }
}

fn human_bytes(b: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", units[i])
}

fn signed(score: i32) -> String {
    if score > 0 {
        format!("+{score}")
    } else {
        score.to_string()
    }
}

fn print_report(st: &Style, r: &FileReport, verbose: bool) {
    println!("{}  [{}/100]  {}", st.verdict(r.verdict), r.score, r.path);
    println!("    {} · {} · sha256 {}", r.kind_label, human_bytes(r.size), r.sha256);
    if let Some(s) = &r.signature {
        println!("    {}", tr!("cli.signature", value = s.summary()));
    }
    if let Some(d) = &r.downloaded_from {
        println!("    {}", tr!("cli.downloaded_from", value = d));
    }
    for f in r.findings.iter().filter(|f| verbose || f.score != 0) {
        println!(
            "    {} {:<8} {} - {}",
            st.c("2", &format!("{:>4}", signed(f.score))),
            f.engine,
            st.c("1", &f.name),
            f.description
        );
    }
    println!();
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let st = Style { on: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() };
    let paths = AppPaths::resolve()?;
    let setting = match &cli.lang {
        Some(l) => l.clone(),
        None => spinehog_core::config::Config::load(&paths).language,
    };
    i18n::set_lang(Lang::resolve(&setting));

    match cli.cmd {
        Cmd::Scan { paths: targets, full, quarantine: do_quarantine, verbose, json } => {
            let engine = Engine::load(paths.clone());
            let profile = if !targets.is_empty() {
                ScanProfile::Custom(targets.iter().map(|p| p.canonicalize().unwrap_or_else(|_| p.clone())).collect())
            } else if full {
                ScanProfile::Full
            } else {
                ScanProfile::Quick
            };
            let cancel = Arc::new(AtomicBool::new(false));
            {
                let c = cancel.clone();
                let _ = ctrlc::set_handler(move || c.store(true, Ordering::Relaxed));
            }
            let interactive = !json && std::io::stderr().is_terminal();
            if !json {
                eprintln!(
                    "{}",
                    tr!(
                        "cli.scan_banner",
                        version = spinehog_core::VERSION,
                        rules = engine.rules.info.total_rules,
                        hashes = engine.hashdb.len()
                    )
                );
                for w in &engine.rules.info.warnings {
                    eprintln!("  ! {}", tr!("cli.rule_skipped", warning = w));
                }
            }
            let summary = engine.run_scan(
                profile,
                &cancel,
                |p| {
                    if interactive {
                        let cur: String =
                            p.current.chars().rev().take(70).collect::<Vec<_>>().into_iter().rev().collect();
                        eprint!(
                            "\r\x1b[2K  {}",
                            tr!("cli.scan_progress", files = p.files_scanned, threats = p.threats, current = cur)
                        );
                    }
                },
                |_| {},
            );
            if interactive {
                eprint!("\r\x1b[2K");
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
                return Ok(());
            }
            for r in &summary.threats {
                print_report(&st, r, verbose);
            }
            let key = if summary.cancelled { "cli.scan_result_cancelled" } else { "cli.scan_result" };
            println!(
                "{} {}",
                st.c("1", &tr!("cli.result")),
                i18n::t(
                    key,
                    &[
                        ("files", &summary.files_scanned),
                        ("size", &human_bytes(summary.bytes)),
                        ("seconds", &format!("{:.1}", summary.duration_ms as f64 / 1000.0)),
                        ("skipped", &summary.files_skipped),
                        ("errors", &summary.errors),
                        ("threats", &summary.threats.len()),
                    ],
                )
            );
            if do_quarantine {
                for r in summary.threats.iter().filter(|r| r.verdict == Verdict::Malicious) {
                    match quarantine::quarantine(&paths, std::path::Path::new(&r.path), &r.headline()) {
                        Ok(it) => println!("  → {}", tr!("cli.quarantined_item", path = r.path, id = it.id)),
                        Err(e) => println!("  ✗ {}", tr!("cli.quarantine_failed", path = r.path, error = e)),
                    }
                }
            }
            if summary.threats.iter().any(|r| r.verdict == Verdict::Malicious) {
                std::process::exit(2);
            }
        }
        Cmd::Persistence { all, json } => {
            let engine = Engine::load(paths.clone());
            let items = persistence::enumerate(Some(&engine));
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(());
            }
            let flagged = items.iter().filter(|i| i.verdict != Verdict::Clean).count();
            for it in items.iter().filter(|i| all || i.verdict != Verdict::Clean || i.score >= 15) {
                println!("{}  [{}/100]  {} · {}", st.verdict(it.verdict), it.score, st.c("1", &it.kind), it.name);
                println!("    {}", tr!("cli.location", value = it.location));
                if !it.command.is_empty() {
                    println!("    {}", tr!("cli.command", value = it.command.chars().take(240).collect::<String>()));
                }
                if let Some(s) = &it.signature {
                    println!("    {}", tr!("cli.signature", value = s.summary()));
                }
                for f in it.findings.iter().filter(|f| f.score != 0) {
                    println!("    {:>4} {} - {}", signed(f.score), f.name, f.description);
                }
                println!();
            }
            let key = if all { "cli.persistence_total" } else { "cli.persistence_total_hint" };
            println!(
                "{} {}",
                st.c("1", &tr!("cli.total")),
                i18n::t(key, &[("items", &items.len()), ("flagged", &flagged)])
            );
        }
        Cmd::Quarantine { action } => match action {
            QuarantineAction::List => {
                let list = quarantine::list(&paths);
                if list.is_empty() {
                    println!("{}", tr!("cli.quarantine_empty"));
                }
                for q in list {
                    println!(
                        "{}  {}  {}\n    {} · {}",
                        q.id,
                        q.quarantined_at,
                        q.detection,
                        q.original_path,
                        human_bytes(q.size)
                    );
                }
            }
            QuarantineAction::Add { path } => {
                let it = quarantine::quarantine(&paths, &path, &tr!("cli.quarantined_by_user"))?;
                println!("{}", tr!("cli.quarantined", id = it.id));
            }
            QuarantineAction::Restore { id } => {
                println!("{}", tr!("cli.restored", path = quarantine::restore(&paths, &id)?.display()));
            }
            QuarantineAction::Delete { id } => {
                quarantine::delete(&paths, &id)?;
                println!("{}", tr!("cli.deleted"));
            }
        },
        Cmd::Lookup { target } => {
            let path = std::path::Path::new(&target);
            let sha =
                if path.is_file() { spinehog_core::util::sha256_file(path)? } else { target.to_ascii_lowercase() };
            let cfg = spinehog_core::config::Config::load(&paths);
            println!("SHA-256: {sha}");
            let mut any = false;
            if !cfg.virustotal_api_key.is_empty() {
                any = true;
                match online::virustotal(&cfg.virustotal_api_key, &sha) {
                    Ok(r) if r.found => println!(
                        "VirusTotal: {}",
                        tr!(
                            "cli.vt_found",
                            malicious = r.malicious,
                            total = r.total,
                            label = r.label.unwrap_or_default(),
                            link = r.link.unwrap_or_default()
                        )
                    ),
                    Ok(_) => println!("VirusTotal: {}", tr!("cli.vt_unknown")),
                    Err(e) => println!("VirusTotal: {}", tr!("cli.lookup_error", error = e)),
                }
            }
            if !cfg.abusech_auth_key.is_empty() {
                any = true;
                match online::malwarebazaar(&cfg.abusech_auth_key, &sha) {
                    Ok(r) if r.found => {
                        println!(
                            "MalwareBazaar: {}",
                            tr!(
                                "cli.bazaar_found",
                                label = r.label.unwrap_or_default(),
                                link = r.link.unwrap_or_default()
                            )
                        )
                    }
                    Ok(_) => println!("MalwareBazaar: {}", tr!("cli.bazaar_unknown")),
                    Err(e) => println!("MalwareBazaar: {}", tr!("cli.lookup_error", error = e)),
                }
            }
            if !any {
                bail!(tr!("cli.no_lookup_keys", path = paths.config.display()));
            }
        }
        Cmd::Update { key } => {
            let cfg = spinehog_core::config::Config::load(&paths);
            let k = key.unwrap_or(cfg.abusech_auth_key);
            let added = hashdb::update_from_malwarebazaar(&paths, &k)?;
            println!("{}", tr!("cli.hashes_added", added = added, total = hashdb::read_meta(&paths).count));
        }
        Cmd::Import { file } => {
            let r = hashdb::import_file(&paths, &file)?;
            if r.skipped_sha1 > 0 {
                println!("{}", tr!("import.skipped_sha1", count = r.skipped_sha1));
            }
            println!("{}", tr!("cli.hashes_added", added = r.added, total = hashdb::read_meta(&paths).count));
        }
        Cmd::Agent { action } => match action {
            AgentAction::Run => {
                let stop = Arc::new(AtomicBool::new(false));
                let s2 = stop.clone();
                let _ = ctrlc::set_handler(move || s2.store(true, Ordering::Relaxed));
                eprintln!("{}", tr!("cli.agent_running"));
                monitor::run_agent(paths, &stop)?;
            }
            AgentAction::Stop => {
                monitor::request_stop(&paths);
                println!("{}", tr!("cli.agent_stop_sent"));
            }
            AgentAction::Status => println!("{}", serde_json::to_string_pretty(&monitor::status(&paths))?),
        },
        Cmd::Service { action } => match action {
            ServiceAction::Install => {
                let exe = std::env::current_exe()?;
                let s = service::install(&exe, &["agent", "run"], &paths.data)?;
                println!("{}", tr!("cli.service_installed", location = s.location));
            }
            ServiceAction::Uninstall => {
                service::uninstall()?;
                println!("{}", tr!("cli.service_uninstalled"));
            }
            ServiceAction::Status => println!("{}", serde_json::to_string_pretty(&service::status())?),
        },
        Cmd::Info => {
            let engine = Engine::load(paths.clone());
            let meta = hashdb::read_meta(&paths);
            let info = &engine.rules.info;
            println!("Spinehog {}", spinehog_core::VERSION);
            println!("{}", tr!("cli.info_data", path = paths.data.display()));
            println!(
                "{}",
                tr!("cli.info_rules", total = info.total_rules, builtin = info.builtin_rules, user = info.user_files)
            );
            match &info.xprotect_version {
                Some(v) => println!("{}", tr!("cli.info_xprotect", version = v, rules = info.xprotect_rules)),
                None => println!("{}", tr!("cli.info_xprotect_none")),
            }
            println!(
                "{}",
                tr!(
                    "cli.info_hashdb",
                    count = engine.hashdb.len(),
                    updated = meta.updated_at.unwrap_or_else(|| tr!("cli.never"))
                )
            );
            println!("{}", tr!("cli.info_user_rules", path = paths.user_rules.display()));
            let a = monitor::status(&paths);
            let protection = if a.running { tr!("cli.running_pid", pid = a.pid) } else { tr!("cli.off") };
            println!("{}", tr!("cli.info_protection", value = protection));
            let svc = if service::status().installed { tr!("cli.installed") } else { tr!("cli.not_installed") };
            println!("{}", tr!("cli.info_service", value = svc));
            println!("{}", tr!("cli.info_language", value = i18n::lang().native_name()));
        }
        Cmd::History { limit } => {
            for e in history::recent(&paths, limit) {
                println!("{}  {:<16} {}  {}", e.time, e.kind, e.target, st.c("2", &e.detail));
            }
        }
        Cmd::Health { json } => {
            let r = posture::check_all();
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                println!(
                    "{}",
                    st.c(
                        "1",
                        &tr!("cli.health_score", score = r.score, os = format!("{} {}", r.os_name, r.os_version))
                    )
                );
                for c in &r.checks {
                    let (mark, color) = match c.status {
                        posture::CheckStatus::Pass => ("✓", "32"),
                        posture::CheckStatus::Warn => ("!", "33"),
                        posture::CheckStatus::Fail => ("✗", "31"),
                        posture::CheckStatus::Unknown => ("?", "2"),
                    };
                    println!("  {} {}  {}", st.c(color, mark), c.title, st.c("2", &c.detail));
                    if !matches!(c.status, posture::CheckStatus::Pass) && !c.fix.is_empty() {
                        println!("      → {}", c.fix);
                    }
                }
            }
        }
        Cmd::Network { json, update } => {
            if update {
                let n =
                    network::update_blocklist(&paths, &spinehog_core::config::Config::load(&paths).abusech_auth_key)?;
                eprintln!("{}", tr!("app.blocklist_updated", count = n));
            }
            let r = network::inspect(&paths);
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                if let Some(w) = &r.wifi {
                    println!(
                        "Wi-Fi  {}  {}",
                        w.ssid.clone().unwrap_or_default(),
                        if w.secure { st.c("32", &w.security) } else { st.c("31", &w.security) }
                    );
                }
                for d in &r.dns {
                    println!("DNS    {}  {}", d.address, st.c("2", &d.provider.clone().unwrap_or_default()));
                }
                println!(
                    "{}",
                    tr!(
                        "cli.net_summary",
                        devices = r.lan_devices.len(),
                        conns = r.connections.len(),
                        listeners = r.listeners.len(),
                        blocklist = r.blocklist_size
                    )
                );
                for l in r.listeners.iter().filter(|l| l.exposed && l.protocol.eq_ignore_ascii_case("tcp")) {
                    println!("  {} {}:{}  {}", st.c("33", "!"), l.address, l.port, l.process);
                }
                for c in r.connections.iter().filter(|c| c.blocklisted) {
                    println!("  {} {} → {}  {}", st.c("31", "✗"), c.process, c.remote, tr!("cli.net_c2"));
                }
                for f in &r.findings {
                    println!("  • {}", f.description);
                }
            }
        }
        Cmd::Processes { json, all } => {
            let engine = Engine::load(paths.clone());
            let mut list = processes::list(Some(&engine));
            if !all {
                list.retain(|p| p.verdict != Verdict::Clean || p.score > 0);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                for p in &list {
                    let signer = p.signature.as_ref().and_then(|s| s.signer.clone()).unwrap_or_else(|| "—".into());
                    println!(
                        "{:>7}  {:<28} {:>3}  {:<30} {}",
                        p.pid,
                        p.name,
                        p.score,
                        signer,
                        st.c("2", &p.findings.iter().map(|f| f.description.as_str()).collect::<Vec<_>>().join("; "))
                    );
                }
                println!("{}", tr!("cli.proc_summary", count = list.len()));
            }
        }
        Cmd::Privacy { json } => {
            let r = privacy::audit();
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                if !r.readable {
                    println!("{}", st.c("33", r.message.as_deref().unwrap_or("")));
                }
                for e in &r.entries {
                    let mark = if e.allowed { st.c("33", "●") } else { st.c("2", "○") };
                    println!(
                        "  {} {:<22} {}  {}",
                        mark,
                        e.service_label,
                        e.app_name,
                        st.c("2", e.note.as_deref().unwrap_or(""))
                    );
                }
            }
        }
        Cmd::Shred { paths: targets, yes } => {
            if targets.is_empty() {
                anyhow::bail!(tr!("cli.shred_nothing"));
            }
            if !yes {
                eprint!("{} [y/N] ", tr!("cli.shred_confirm", count = targets.len()));
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                if !matches!(line.trim(), "y" | "Y" | "yes") {
                    return Ok(());
                }
            }
            let r = shredder::shred(&paths, &targets);
            println!("{}", tr!("shred.done", files = r.files));
            for f in &r.failed {
                println!("  {} {f}", st.c("31", "✗"));
            }
        }
    }
    Ok(())
}
