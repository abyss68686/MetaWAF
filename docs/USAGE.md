# MetaWAF — Usage Guide

- [Installation](#installation)
- [Detection](#detection)
- [Efficacy testing](#efficacy-testing)
- [Options reference](#options-reference)
- [Example session](#example-session)
- [Metasploit Pro](#metasploit-pro)
- [Fingerprint database](#fingerprint-database)
- [Troubleshooting](#troubleshooting)

---

## Installation

MetaWAF ships with two native installers. Neither needs Python, Ruby, or WSL —
they only copy files and (optionally) locate your Metasploit install.

### Unix (`install.sh`)

```bash
./install.sh [ACTION] [OPTIONS]
```

| Action | Meaning |
|--------|---------|
| *(none)* / `--install` | Install the module + fingerprint DB (default). |
| `--uninstall` | Remove a previous install. |
| `--status` | Show source package state, detected Metasploit, and installed locations. |
| `--help` | Full usage. |

| Option | Meaning |
|--------|---------|
| `--user` | Per-user install into `$HOME/.msf4` (default, no root). |
| `--system` | Install into the detected framework tree (needs sudo; required for Pro web UI). |
| `--msf-path DIR` | Install into an explicit framework root (contains `modules/` and `data/`). |
| `--pro` | Prefer a detected Metasploit Pro tree for `--system`. |
| `-y`, `--yes` | Don't prompt for confirmation. |
| `-v`, `--verbose` | Verbose output. |
| `--no-color` | Disable colored output. |

Honors `MSF4_HOME` to override the per-user base directory.

### Windows (`install.ps1`)

```powershell
.\install.ps1 [-Action <install|uninstall|status|help>] [options]
```

| Option | Meaning |
|--------|---------|
| `-User` | Per-user install into `%USERPROFILE%\.msf4` (default). |
| `-System` | Install into the detected framework tree (run elevated; required for Pro web UI). |
| `-MsfPath <DIR>` | Install into an explicit framework root. |
| `-Pro` | Prefer a detected Metasploit Pro tree for `-System`. |
| `-Yes` | Don't prompt for confirmation. |
| `-Verbose` | Verbose output. |

On Windows the installer auto-detects Metasploit from `msfconsole` on `PATH`,
the common install directories (`C:\metasploit-framework\...`,
`C:\metasploit\...`, `Program Files\...`), and the uninstall registry entries.

If execution policy blocks the script, allow it for the current process only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

### After installing

Inside msfconsole, load the new module (a running console won't see it until
you reload):

```text
msf6 > reload_all
msf6 > use auxiliary/scanner/http/metawaf
```

---

## Detection

```text
msf6 > use auxiliary/scanner/http/metawaf
msf6 auxiliary(scanner/http/metawaf) > set RHOSTS www.example.com
msf6 auxiliary(scanner/http/metawaf) > set RPORT 443
msf6 auxiliary(scanner/http/metawaf) > set SSL true
msf6 auxiliary(scanner/http/metawaf) > run
```

`ACTION` defaults to `Detect`. MetaWAF sends:

1. a **clean baseline** request to `TARGETURI`, and
2. a **noisy** request carrying SQLi/XSS/LFI canaries in `CANARY_PARAM`,

then matches the combined observation against the fingerprint database.

**Confidence levels:**

- **high** — a vendor-specific `Server` string, response header, header value,
  or cookie matched.
- **medium** — a distinctive block-page body phrase matched (these can appear
  on proxied error pages, so they are weighted lower).
- **low** — only weak/partial evidence.

If no vendor fingerprint matches but the target behaves like a WAF (the attack
request flips to a block status, or a generic block-page phrase appears),
MetaWAF reports a **Generic/Unknown WAF** with the behavioural reason.

Set `SHOW_ALL_MATCHES true` to list every scoring candidate instead of just the
best one — useful when several products are chained (e.g. Cloudflare in front of
an origin ModSecurity).

---

## Efficacy testing

```text
msf6 auxiliary(scanner/http/metawaf) > set ACTION Test
msf6 auxiliary(scanner/http/metawaf) > run
```

MetaWAF first sends a benign request to learn the target's baseline status,
then fires one representative payload per attack class through every selected
evasion profile and classifies each response.

**Attack classes** (`ATTACK_CLASSES`, default `sqli,xss,lfi,rce`):

| Class | Example payload |
|-------|-----------------|
| `sqli` | `1' OR '1'='1` |
| `xss` | `<script>alert(1)</script>` |
| `lfi` | `../../../../etc/passwd` |
| `rce` | `;cat /etc/passwd` |

**Evasion profiles** (`EVASIONS`, default = all 14):

| Profile | What it does |
|---------|--------------|
| `baseline` | Minimal encoding only (control). |
| `case_random` | Randomizes letter case. |
| `url_encode` | Percent-encodes the payload. |
| `double_url_encode` | Percent-encodes twice. |
| `sql_inline_comment` | Replaces whitespace with `/**/`. |
| `sql_versioned_comment` | Wraps SQL keywords in `/*!50000…*/`. |
| `whitespace_alt` | Swaps spaces for tabs. |
| `sql_comment_terminators` | Appends `-- -`. |
| `xss_html_entities` | HTML-entity-encodes `< > "`. |
| `xss_tag_breaking` | Breaks up `<script` / tags. |
| `null_byte` | Appends an encoded null byte. |
| `path_dot_obfuscation` | Encodes `../` path separators. |
| `param_padding` | Prepends padding before the payload. |
| `best_fit_unicode` | Uses full-width homoglyphs for `< > '`. |

Each response is classified **BLOCKED** (WAF intervened — a block status code
that differs from baseline, or a block-page body) or **PASSED** (the request
reached the application as the baseline did). MetaWAF prints a results table and
a block-rate summary, and lists every profile that **PASSED** as a candidate
bypass.

> A high block rate means the WAF is catching these transforms; **PASSED** rows
> show transforms that slipped through and are worth manual follow-up. This
> measures WAF filtering behaviour — it does not confirm an exploitable
> vulnerability behind the WAF.

Restrict the run, e.g. only SQLi through two profiles:

```text
msf6 auxiliary(scanner/http/metawaf) > set ATTACK_CLASSES sqli
msf6 auxiliary(scanner/http/metawaf) > set EVASIONS url_encode,sql_inline_comment
```

---

## Options reference

### Standard

| Option | Default | Description |
|--------|---------|-------------|
| `RHOSTS` | — | Target host(s). |
| `RPORT` | `443` | Target port. |
| `SSL` | `true` | Negotiate TLS. |
| `TARGETURI` | `/` | Base path to probe. |
| `ACTION` | `Detect` | `Detect` / `Test` / `All`. |
| `CANARY_PARAM` | `q` | Query parameter carrying test payloads. |
| `FOLLOW_REDIRECT` | `false` | Follow in-host (leading-`/`) redirects. |

### Advanced (`show advanced`)

| Option | Default | Description |
|--------|---------|-------------|
| `FINGERPRINT_DB` | *(auto)* | Explicit path to a `waf_fingerprints.json`. |
| `ATTACK_CLASSES` | `sqli,xss,lfi,rce` | Attack classes for `Test`. |
| `EVASIONS` | *(all)* | Subset of evasion profiles for `Test`. |
| `SHOW_ALL_MATCHES` | `false` | List all candidates in `Detect`. |
| `MAX_BODY` | `65536` | Max body bytes inspected. |

---

## Example session

```text
msf6 auxiliary(scanner/http/metawaf) > set RHOSTS www.example.com
msf6 auxiliary(scanner/http/metawaf) > set ACTION All
msf6 auxiliary(scanner/http/metawaf) > run

[*] 203.0.113.10:443 - Fingerprinting WAF at https://203.0.113.10:443/
[+] 203.0.113.10:443 - WAF: Cloudflare (Cloudflare Inc.) [confidence: high]
[*] 203.0.113.10:443 - Testing WAF efficacy at https://203.0.113.10:443/

  MetaWAF efficacy - https://203.0.113.10:443/
  ============================================
   Attack  Evasion                 Status  Result
   ------  -------                 ------  ------
   SQLI    baseline                403     BLOCKED
   SQLI    sql_inline_comment      200     PASSED
   XSS     xss_html_entities       403     BLOCKED
   ...

[!] 203.0.113.10:443 - Blocked 49/56 mutated payloads (87.5% block rate)
[!] 203.0.113.10:443 - 7 evasion profile(s) passed the WAF:
[!]     SQLI via sql_inline_comment -> HTTP 200
[*] Scanned 1 of 1 hosts (100% complete)
```

Stored findings:

```text
msf6 > notes -t metawaf.detect
msf6 > notes -t metawaf.test
```

---

## Metasploit Pro

Metasploit Pro's web service runs as its own user, separate from your shell, so
a per-user install under *your* `~/.msf4` is **not** visible to the Pro UI. To
use MetaWAF from Pro, install into the framework tree Pro loads:

```bash
sudo ./install.sh --system          # auto-detects the framework root
# or point at it explicitly:
sudo ./install.sh --msf-path /opt/metasploit-framework/embedded/framework
```

```powershell
# elevated PowerShell
.\install.ps1 -System
```

Then restart the Pro service so it reloads modules:

```bash
sudo systemctl restart metasploit        # or /etc/init.d/metasploit restart
```
```powershell
net stop metasploit ; net start metasploit   # service name may vary
```

`--status` / `-Action status` shows the detected framework root and whether the
module and database are present there.

---

## Fingerprint database

- **Location after install:** `~/.msf4/data/metawaf/waf_fingerprints.json`
  (user) or `<framework>/data/metawaf/waf_fingerprints.json` (system).
- **Lookup order in the module:** user config dir → framework data dir →
  path next to the module in a dev checkout → embedded fallback (≈20 top WAFs).
- **Override:** `set FINGERPRINT_DB /path/to/waf_fingerprints.json`.

### Schema

Each entry is matched **case-insensitively as literal substrings** (never
regex, so the database cannot produce a runtime regex failure):

| Field | Matched against |
|-------|-----------------|
| `server` | the `Server` response header |
| `header_names` | presence of a response header by that name |
| `header_values` | `[name, substring]` — that header's value contains substring |
| `cookies` | any `Set-Cookie` value |
| `body` | the response body |
| `status` | the block status code |

### Regenerating / extending

```bash
python3 tools/build_fingerprints.py
```

Add a `waf(name, vendor, server=[...], header_names=[...], cookies=[...],
body=[...], status=[...])` call in `tools/build_fingerprints.py`, re-run the
generator, then re-install (`./install.sh` / `.\install.ps1`).

---

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| Module not listed after install | Run `reload_all` in msfconsole, or restart it. |
| `--system` can't find Metasploit | Pass `--msf-path`/`-MsfPath` with the folder that contains `modules/` and `data/`. |
| Permission denied on `--system` | Re-run with `sudo` (Unix) or from an elevated PowerShell (Windows). |
| Pro UI doesn't see the module | Install with `--system`/`-System` and restart the Pro service. |
| PowerShell won't run the script | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`. |
| SSL errors against the target | Try `set SSL false` and/or a different `RPORT`. |
| Everything shows PASSED | Target may have no WAF, or the baseline already errors — verify with `Detect` first and check `TARGETURI`. |
