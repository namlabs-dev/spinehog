# Contributing to Spinehog

Thank you for helping. Spinehog is a security tool, so every change is judged by two questions:
**does it catch more real malware**, and **does it flag anything clean by mistake**? A false positive that
quarantines someone's work file is as serious as a missed detection.

## Ways to help

| You want to… | Start here |
|---|---|
| Report a crash or wrong behaviour | Open a **Bug report** issue |
| Report a clean file that Spinehog flags | Open a **False positive** issue (hash + rule name, never upload private files) |
| Report malware Spinehog misses | Open a **Missed detection** issue (SHA-256 + public sample link, never attach the sample) |
| Report a vulnerability in Spinehog itself | Follow [SECURITY.md](SECURITY.md), not a public issue |
| Add or improve a YARA rule | See [Writing detection rules](#writing-detection-rules) |
| Translate | Edit `crates/spinehog-core/locales/*.json` and `app/src/i18n/*.ts` |
| Test Windows or Linux | Build and run the tests on your machine and report what fails. Windows is untested on real machines; Linux needs more distributions |

## Development setup

You need Rust ≥ 1.95 and Node ≥ 20. On macOS install the Xcode Command Line Tools. On Linux install the
[Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) (`libwebkit2gtk-4.1-dev` and friends).

```bash
cargo test -p spinehog-core            # engine + rule tests
cargo run -p spinehog-cli -- scan ~/Downloads -v
cd app && npm ci && npx tauri dev    # desktop app with hot reload
npm run dev                          # UI only, with a mock backend, in the browser
```

## Your first pull request

1. [Fork the repository](https://github.com/namlabs-dev/spinehog/fork), then clone your fork and create a branch:

   ```bash
   git clone https://github.com/<your-user>/spinehog.git
   cd spinehog
   git switch -c my-change
   ```
2. Make one change and commit it.
3. Run the checks below, then push with `git push -u origin my-change`.
4. Open the link that `git push` prints, and choose `main` of `namlabs-dev/spinehog` as the base.

CI may wait for a maintainer's approval the first time you contribute. That is GitHub's default for new contributors.

## Before you open a pull request

Run the same checks as CI:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd app && npm run build              # tsc + vite
```

- Keep one topic per pull request. Small PRs are reviewed faster.
- Explain **why** in the description, and say how you tested it (the PR template asks for this).
- Every user-visible string goes through i18n. Add the key to **all** locale files (`en`, `vi`, `ja`); the
  tests fail if one is missing.
- Never add telemetry, network calls without user consent, or code that uploads files. Online lookups send
  hashes only.
- New dependencies must be under a licence compatible with GPL-3.0 (MIT, Apache-2.0, BSD, ISC, MPL-2.0,
  Zlib…). Say why the dependency is needed.

## Writing detection rules

Built-in YARA rules live in `crates/spinehog-core/rules/` and are compiled into the binary.

| File | Scope |
|---|---|
| `00_test.yar` | EICAR test string only |
| `10_generic.yar` | Cross-platform techniques (reverse shells, miners, ransom notes, webshells…) |
| `20_macos.yar` / `30_windows.yar` / `40_linux.yar` | Platform-specific families and techniques |

Each rule needs `description`, `severity` (`low` · `medium` · `high` · `critical`) and `category` in `meta`.
Rules must be **your own work** or come from a source whose licence allows GPL redistribution; credit the source
in `meta` (`author`, `reference`). Never copy rules from commercial feeds or from Apple's XProtect bundle.
Spinehog reads XProtect from the user's own system at runtime and does not ship it.

A rule PR is accepted only with tests in `crates/spinehog-core/tests/engine.rs`:

1. **A positive test**: a minimal, *harmless* text that triggers the rule (never real malware in the repo).
2. **A negative test**: the closest legitimate content you can think of (installer scripts, minified JS,
   documentation that quotes the command…) must **not** trigger it. See
   `official_installer_one_liners_are_not_flagged` and `no_false_positives_on_developer_packages`.
3. Scan a large clean folder before submitting and say the result in the PR, for example:
   `cargo run --release -p spinehog-cli -- scan /Applications ~/Library/Application\ Support -v`.
   It must report no new findings from your rule.

Prefer `medium` severity for behaviour that legitimate software also shows. Only `high`/`critical` rules can
push a file to *Malicious* on their own, so they must be precise.

## Commit messages

Short imperative subject (≤ 72 characters), for example `Exempt official installers from cradle rule`. Add a
body only to explain why.

## Licence

Spinehog is licensed under GPL-3.0-or-later. By opening a pull request you agree that your contribution is
licensed under the same terms.

## Conduct

Be respectful and assume good intent. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
