# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a Vulnerability

Please report vulnerabilities privately through
[GitHub Security Advisories](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository (Security → Report a vulnerability). Do not open a public
issue for an unpatched vulnerability.

A useful report includes:

- the affected version or commit and the component (parser, rules, cold
  channel, store, notifier, web UI, review mode);
- reproduction steps or a minimal fixture;
- expected impact and any prerequisites (for example, local shell access or a
  reachable review endpoint).

Please do not include real OpenClaw Session logs, API keys, tokens, passwords or
other personal data in your report; use synthetic fixtures where possible.

## Scope

OpenClaw Guard is designed to read Session JSONL logs only, default to
loopback binding, redact common secret patterns during parsing and store alert
evidence rather than full raw conversation text. Vulnerabilities that break
these boundaries are in scope, including:

- authentication or authorization bypass in review mode;
- path traversal or symlink escape when reading Session or demo directories;
- secret disclosure through the UI, API, notifications or exported evidence;
- XSS or HTML injection in the audit UI;
- hash-chain verification bypass.

Out of scope: vulnerabilities in OpenClaw itself, in third-party services
configured as notification channels, or issues that require an attacker to
already control the local database or the host account running the service.
