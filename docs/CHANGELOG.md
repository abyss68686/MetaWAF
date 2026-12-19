# Changelog

All notable changes to MetaWAF are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project adheres to
semantic versioning.

## [1.0.0] - 2026-12-19

### Added
- `auxiliary/scanner/http/metawaf` Metasploit module with three actions:
  - **Detect** (default) — fingerprints the WAF/CDN in front of a target using
    a baseline + noisy request pair, with high/medium/low confidence scoring and
    a vendor-agnostic behavioural fallback for unknown WAFs.
  - **Test** — measures WAF blocking efficacy across 14 evasion profiles and
    four attack classes (SQLi, XSS, LFI, RCE), with a block-rate summary and a
    per-profile bypass report.
  - **All** — runs Detect then Test.
- 150-WAF fingerprint database (`data/metawaf/waf_fingerprints.json`, 139
  distinct vendors) with a documented, regex-free literal-substring matching
  schema; grounded in the public wafw00f / Awesome-WAF corpus and corrected.
- Compact embedded fallback (~20 top WAFs) so the module works before the data
  file is deployed.
- `tools/build_fingerprints.py` — reproducible generator for the database.
- `install.sh` — native Unix installer (Linux / macOS / *BSD) with
  install / uninstall / status, per-user and system/Pro targets, and
  auto-detection of the Metasploit framework tree. No Python/Ruby required.
- `install.ps1` — native Windows PowerShell installer (5.1+, no WSL) with the
  same feature set, plus `PATH`, common-directory, and registry auto-detection.
- Documentation: `README.md`, `docs/USAGE.md`, `LICENSE` (BSD-3-Clause).

### Findings
- Results are stored via `report_note` under types `metawaf.detect` and
  `metawaf.test` for the Metasploit database and the Pro UI.
