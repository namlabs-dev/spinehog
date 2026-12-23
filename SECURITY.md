# Security policy

Spinehog runs with access to your files and can quarantine or delete them, so vulnerabilities in Spinehog itself
matter. Thank you for reporting them responsibly.

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private reporting instead:
*Security* tab → *Report a vulnerability* on this repository.

Please include:

- the affected version or commit, and the operating system;
- what an attacker can do (for example: run code, escape the quarantine, make Spinehog delete arbitrary files,
  disable real-time protection, read data it should not);
- steps or a minimal proof of concept. Use harmless test files such as EICAR, never live malware.

We aim to acknowledge reports within 7 days and to agree on a disclosure date with you, normally within
90 days. We credit reporters in the release notes unless you ask us not to.

## In scope

- Code execution, privilege escalation or path traversal through scanned files, archives, disk images or
  configuration.
- Ways to restore, run or read a quarantined file without the user's action.
- Ways for a local unprivileged process to silently turn off protection or edit Spinehog's configuration
  beyond what the operating system already allows.
- Data leaving the machine without the user's consent (Spinehog must only ever send hashes).

## Not vulnerabilities

- Malware that Spinehog does not detect: open a *Missed detection* issue.
- Clean files that Spinehog flags: open a *False positive* issue.
- Limits already listed in the README (user-mode real-time protection, no pre-execution blocking).

## Supported versions

Only the latest release and the `main` branch receive security fixes.
