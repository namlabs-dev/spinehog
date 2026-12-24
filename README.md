# Spinehog: open-source malware scanner 🦔

[![CI](https://github.com/namlabs-dev/spinehog/actions/workflows/ci.yml/badge.svg)](https://github.com/namlabs-dev/spinehog/actions/workflows/ci.yml)
[![License: GPL v3 or later](https://img.shields.io/badge/license-GPL--3.0--or--later-0b5c44)](LICENSE)
[![Pull requests welcome](https://img.shields.io/badge/pull%20requests-welcome-0b5c44)](CONTRIBUTING.md)

**Spinehog is a free, open-source malware scanner for macOS, Linux and Android.** It finds malware such as viruses,
trojans, stealers and ransomware with file hashes, YARA rules and heuristics, and it shows the reason for every
detection. It is written in Rust with a [Tauri](https://tauri.app) app, works offline, and has no account, ads or
telemetry.

![Spinehog desktop antivirus: status page with the scan button and the list of things to fix](docs/images/desktop-antivirus.png)

![Spinehog malware scanner on Android: no threats found, scanning, issues found, quarantine](docs/images/android-malware-scanner.png)

All parts share one Rust engine:

- **Spinehog app**: scan, review threats, quarantine, look files up online and read the history.
- **Real-time protection agent** (desktop): starts with the machine, watches the folders where new files arrive,
  quarantines malicious files and warns you when a new auto-start program appears.
- **`spinehog` CLI**: scans for servers, scripts and CI.

## Platform status

Spinehog is version 0.2.0 and young. Use it as a second layer, not as your only protection.

| Platform | Status |
|---|---|
| macOS | Main platform, with every feature below. Tested on Apple Silicon only. |
| Linux | The `.deb` and AppImage build and run; engine tests pass in CI. Needs testing on more distributions. |
| Android 8.0+ | On-demand scans of installed apps and shared storage. No real-time protection. |
| Windows | Engine code exists but is not tested on real machines. **Help wanted.** |

## Download

Get the files from the [latest release](https://github.com/namlabs-dev/spinehog/releases/latest):

| System | File |
|---|---|
| Debian, Ubuntu (x86-64) | `Spinehog_0.2.0_amd64.deb`, then `sudo apt install ./Spinehog_0.2.0_amd64.deb` |
| Other Linux (x86-64) | `Spinehog_0.2.0_amd64.AppImage`, then `chmod +x` it and run it |
| Android 8.0+ (arm64) | `Spinehog_0.2.0_arm64.apk`. Android asks you to allow installs from your browser or file manager |
| macOS, Windows | No download yet: [build it from source](#build) |

Check a download with `sha256sum -c SHA256SUMS --ignore-missing`.

**Want to help?** Go to [Contributing](#contributing): new detection rules, translations and Linux or Windows
testing are good first pull requests. See the
[good first issues](https://github.com/namlabs-dev/spinehog/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

## Features

| Area | What Spinehog does |
|---|---|
| **Smart Scan** | One click: quick malware scan + persistence review + security health + network check, with one combined score and a to-do list. |
| **File scanning** | SHA-256 match against MalwareBazaar, YARA-X rules, heuristics (entropy, packers, dangerous APIs, script droppers), code signature + notarization, archives. Every detection shows *why* (each indicator and its score). |
| **Real-time protection** | Background agent watching downloads, apps and auto-start folders; auto-quarantine; new auto-start programs trigger an alert. |
| **Data Shield** | Watches how much each program sends to the internet (`nettop`, no root). Alerts on unsigned programs uploading data, command-line tools sending large amounts, and any connection to a known C2 server; can suspend the program automatically. |
| **Disk images** | A `.dmg` is scanned as soon as it is mounted; if it contains malware it is ejected and quarantined before you open the installer. |
| **Ransomware Shield** | Hidden decoy files in Documents / Desktop / Pictures; detects decoy tampering, bursts of files rewritten with content that no longer matches their type, mass encrypted-looking renames and ransom notes. Suspends (SIGSTOP, reversible) the most likely culprit and lets you resume or kill it. |
| **Security Health** | Firewall, FileVault, Gatekeeper, SIP, automatic updates, screen lock, sharing services, XProtect freshness… with one-click links to the right settings page. |
| **Network Inspector** | Wi-Fi security, DNS servers, LAN devices, listening ports exposed to the network, live connections checked against the abuse.ch Feodo Tracker C2 blocklist, unsigned programs talking to the internet. |
| **Process Inspector** | Every running process with its code signature, connections and risk score; scan, suspend, resume or kill. |
| **Privacy Audit** | Which apps hold camera, microphone, screen recording, accessibility, full disk access and similar permissions (macOS TCC), with their signatures; revoke with one click. |
| **Data Shredder** | Overwrites (random + zero pass) and deletes files and folders; refuses system and home-root locations. |
| **Scheduled scans** | Daily or weekly quick scan at the hour you choose, run by the agent. |
| **Quarantine & online lookup** | Reversible quarantine; optional VirusTotal / MalwareBazaar lookup by hash only (files are never uploaded). |
| **Reports** | Export scan / health reports as HTML or JSON. |

### What Spinehog does differently from Avast

- **No data collection, no account, no ads, no upsell.** Nothing leaves the machine unless you press *Look up online*, and then only the hash. (Avast's Jumpshot subsidiary sold users' browsing data; the FTC fined Avast $16.5M in 2024.)
- **Explainable verdicts.** Every detection lists the exact indicators and their weights, not just "Threat found".
- **Persistence baseline**: alerts when a *new* auto-start item appears, the main way trojans and RATs survive reboots.
- **Privacy permission audit and security-posture checks** that consumer antivirus usually does not show on macOS.
- **Bring your own rules**: drop YARA files into the user rules folder.
- **Scriptable**: the same engine as a CLI with JSON output and exit codes for CI.
- **Small and fast**: a native Rust engine, no bundled browser runtime.

```
crates/spinehog-core          engine: hash DB, YARA-X, heuristics, code signing, persistence, quarantine, monitor, online lookup, i18n
crates/spinehog-core/rules    YARA rules (obfuscated at build time so Spinehog does not flag itself)
crates/spinehog-core/locales  translation catalogs used by the engine and CLI (en, vi, ja)
crates/spinehog-cli           the `spinehog` command-line tool
app/                        UI (TypeScript + Vite, translations in app/src/i18n) and app/src-tauri (Tauri shell, tray, --agent mode)
```

## Languages

Spinehog is available in **English, Tiếng Việt and 日本語**. By default it follows the OS language and falls back to English.

| Where | How to change it |
|---|---|
| App | Settings → Language (Automatic / English / Tiếng Việt / 日本語). The UI, tray menu and backend messages switch instantly. |
| CLI | `spinehog --lang ja scan`, or the `SPINEHOG_LANG` environment variable. Without either, the CLI uses the app's language setting, then the OS language. |
| Agent | Uses the language setting from the app's configuration. |

To add a language:
1. Add a variant to `Lang` in `crates/spinehog-core/src/i18n.rs`.
2. Add `crates/spinehog-core/locales/<code>.json` and `app/src/i18n/<code>.ts`.

The unit tests check that every catalog has the same keys and the same `{placeholders}`.

## Detection layers

| Layer | What it detects |
|---|---|
| Hash (SHA-256/MD5) | Known malware samples from MalwareBazaar. With an Auth-Key the agent refreshes them every 6 hours (the export covers the last 48 hours). |
| YARA-X (built-in) | 22 rules for families and techniques: macOS stealers (AMOS…), reverse shells, hidden/encoded PowerShell, miners, ransom notes, webshells… |
| Apple XProtect (macOS) | The YARA signatures macOS ships and keeps updating itself (about 480 rules in XProtect 5347). Spinehog reads them from the system bundle at scan time and reloads them when Apple updates them. Their names are family names such as `MACOS.OSASCRIPT.COTAAP`. |
| Heuristics | Double extensions (`.pdf.exe`), risky locations, entropy/packers (UPX), dangerous APIs in PE/Mach-O/ELF, obfuscated scripts |
| Code signing | macOS: codesign + Gatekeeper/notarization, detects tampered or revoked signatures. Windows: Authenticode |
| Origin | Files downloaded from the Internet (quarantine xattr / Zone.Identifier) |
| Persistence | LaunchAgents/Daemons, system extensions, cron, periodic/rc, shell profiles (.zshrc…), Chromium browser extensions. A baseline flags **new** items. |
| Online (optional) | VirusTotal, MalwareBazaar. **Only the hash is sent, never the file.** |

Each indicator adds or subtracts points, and the total is capped to 0–100: **≥30 is Suspicious, ≥70 is Malicious**. A valid Apple or notarized Developer ID signature lowers the score to cut false positives.

## Build

You need Rust ≥ 1.95, Node ≥ 20 and the Xcode Command Line Tools (on macOS).

```bash
cargo test -p spinehog-core                 # engine tests (including i18n catalog checks)
cargo build --release -p spinehog-cli       # → target/release/spinehog
cd app && npm install && npx tauri build  # → target/release/bundle/macos/Spinehog.app (+ .dmg)
npx tauri dev                             # run the UI in development mode
```

### Android (arm64)

Needs the Android SDK, NDK 28, JDK 17 and `rustup target add aarch64-linux-android`.

```sh
cd app && npm install
SPINEHOG_KEYSTORE_PROPERTIES=/path/keystore.properties npx tauri android build --apk --target aarch64
```

The file names the signing key: `storeFile`, `storePassword`, `keyAlias`, `keyPassword`. Without it the APK is unsigned and
Android will not install it. The Android app scans installed apps and shared storage on demand. It has no real-time
protection, Ransomware Shield or schedule, and Android does not let it read other apps' private data.

## CLI usage

```bash
spinehog scan                    # quick scan of high-risk locations
spinehog scan ~/Downloads -v     # scan a folder, show every indicator
spinehog scan --full             # full scan of user folders + /Applications
spinehog scan X --quarantine     # quarantine malicious files
spinehog persistence [--all]     # auto-start programs
spinehog quarantine list|restore <id>|delete <id>
spinehog lookup <file|sha256>    # VirusTotal / MalwareBazaar lookup
spinehog update --key <AUTH-KEY> # download new malware hashes from abuse.ch
spinehog service install         # enable real-time protection at login
spinehog agent status|stop
spinehog health                  # security health check
spinehog network [--update]      # Wi-Fi, DNS, open ports, C2 connections
spinehog processes [--all]       # unsigned / risky running processes
spinehog privacy                 # apps holding camera, mic, screen permissions…
spinehog shred <paths…>          # overwrite and delete (irreversible)
spinehog --lang vi info          # any command, in another language
```

The CLI exits with code `2` when it finds a malicious threat, so you can use it in CI.

## Recommended setup

1. **Full Disk Access:** go to System Settings → Privacy & Security → Full Disk Access and add Spinehog.app (and Terminal if you use the CLI). Without it, macOS blocks reads of Mail, Safari, Messages and similar data, and those show up as "access errors".
2. **abuse.ch Auth-Key (free):** sign up at <https://auth.abuse.ch>, then enter the key in Settings or run `spinehog update --key …`. Without a key the hash database only has a few built-in samples.
3. **VirusTotal API key (free, 4 requests/minute):** get it from your profile's API key page at <https://www.virustotal.com>.

## Limitations

- **No scanner detects 100% of malware**, Spinehog included. Signatures and hashes only catch what someone has already seen; new or targeted malware can pass every layer. Keep macOS updated, keep Gatekeeper and XProtect on, and keep an offline backup.

- **Real-time protection runs in user mode.** Spinehog detects and quarantines a file right *after* it is written (about 1–2 seconds). It does not block it *before it runs*. Pre-execution blocking like Avast or CrowdStrike needs an Endpoint Security system extension (macOS) or a minifilter driver (Windows). Both need an entitlement from Apple or Microsoft and a paid signing certificate.
- **Threat intelligence is not at commercial level.** Avast has hundreds of millions of sensors and a 24/7 analyst team. Spinehog relies on open data (MalwareBazaar, VirusTotal), YARA rules and its own heuristics. Use it as a second layer; it is strongest at reviewing persistence and code signatures.
- **Windows code has not been tested** on real machines. The Linux build (.deb, AppImage) compiles and has been run in a virtual display, not yet on a range of distributions. macOS is tested on Apple Silicon only.
- **Builds are signed ad hoc.** To distribute Spinehog you need an Apple Developer ID and notarization, otherwise Gatekeeper shows a warning. The app runs with the full hardened runtime and no exception entitlements: YARA rules are executed by wasmtime's Pulley interpreter instead of a JIT.
- **Ransomware Shield is behavioural and user-mode.** A few files may already be encrypted before the culprit is suspended; keep Time Machine (or another offline backup) on.
- **Shredding on SSDs / APFS is best effort.** Copy-on-write and wear levelling mean old blocks may survive an overwrite; FileVault is what really protects deleted data.
- **No sandbox and no web/mail proxy.** Running unknown files in a sandbox and filtering HTTPS traffic need privileged components Spinehog intentionally does not install.
- **Do not run two real-time antivirus products at once** (for example Avast and the Spinehog agent), because they can fight over file locks. Manual scans do not conflict.

## Data and privacy

Data lives in `~/Library/Application Support/app.spinehog.Spinehog`. You can override this with the `SPINEHOG_DATA_DIR` environment variable. The folder holds:
- the configuration (mode 0600)
- history
- the persistence baseline
- the quarantine (`quarantine/`)

Quarantined files are XOR-encoded so they cannot run, and they can be restored.

## Contributing

Pull requests are welcome, including your first one. Good places to start:

| You know… | You could… |
|---|---|
| Malware analysis or YARA | Add a [detection rule](CONTRIBUTING.md#writing-detection-rules) with a positive and a negative test |
| Another language | [Translate Spinehog](#languages): two text files, no Rust needed |
| Linux or Windows | Build it, run the tests and [report or fix what breaks](https://github.com/namlabs-dev/spinehog/issues/new/choose) |
| TypeScript or CSS | Improve the app. `npm run dev` runs the interface in a browser with sample data |
| Rust | Improve the scanner, the agent or the CLI |

1. [Fork the repository](https://github.com/namlabs-dev/spinehog/fork) and create a branch.
2. Make one change and run the checks in [CONTRIBUTING.md](CONTRIBUTING.md#before-you-open-a-pull-request).
3. Open a pull request against `main`. CI runs the same checks.

For a large change, [open an issue](https://github.com/namlabs-dev/spinehog/issues/new/choose) first so we can agree on the approach. A false positive is
as harmful as a missed detection, so every rule change needs tests. Report vulnerabilities in Spinehog itself privately,
as described in [SECURITY.md](SECURITY.md).

## Licence

Copyright © 2026 the Spinehog contributors.

Spinehog is free software: you can redistribute it and/or modify it under the terms of the GNU General Public
License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any
later version. It is distributed in the hope that it will be useful, but **without any warranty**; see
[LICENSE](LICENSE) for details.

