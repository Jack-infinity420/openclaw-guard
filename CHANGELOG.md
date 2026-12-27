# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Hot-channel detection: incremental Session JSONL tailing with `watchdog`,
  startup scanning of existing files, 13 default rules, SQLite deduplication and
  first-seen callbacks.
- Cold-channel detection: session-level feature extraction with median/MAD
  robust baselines, `log1p` transform, p99 thresholds, robust z-scores and a
  heuristic fallback when no baseline is available.
- Multi-channel alerting for generic webhook, Slack, DingTalk, WeCom and SMTP
  email, with severity filtering and environment-variable secrets.
- Flask + Waitress audit UI (Tabler light theme) with alert filtering,
  acknowledgement workflow, session replay, statistics and hash-chain
  verification.
- SHA-256 audit hash chain for alert records.
- Parser-level redaction of API keys, tokens, passwords and Bearer credentials.
- Read-only live status snapshot (`openclaw_guard.monitor`) and isolated
  review mode with per-user credentials and synthetic demo cases.
- Reproducible evaluation tooling: synthetic benchmark, public trajectory
  evaluation, private aggregate evaluation, full-dataset evaluation and soak
  testing.
- Dockerfile, Docker Compose profiles, deployment templates, GitHub Actions CI
  and 90 automated tests.
