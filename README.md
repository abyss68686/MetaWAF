# MetaWAF

**WAF fingerprinting and efficacy testing for Metasploit Framework & Metasploit Pro.**

MetaWAF is a single, self-contained Metasploit auxiliary module plus two native
installers (Unix and Windows) that let you **detect** which Web Application
Firewall / CDN / security gateway sits in front of an HTTP(S) target and
**test** how effectively that WAF blocks mutated attack payloads (SQLi, XSS,
LFI, RCE) delivered through common evasion transforms.

It ships with a database of **150 WAF fingerprints** (139 distinct vendors),
grounded in the public [wafw00f](https://github.com/EnableSecurity/wafw00f) /
[Awesome-WAF](https://github.com/0xInfection/Awesome-WAF) detection corpus,
cross-checked and corrected. The module also carries a compact embedded
fallback so it works even before the data file is deployed.

> **Authorized use only.** MetaWAF is for security testing of systems you own
> or have explicit, written permission to assess (pentest engagements, your own
> infrastructure, CTFs, lab targets). You are responsible for staying within
> the scope of your authorization.

---

## Highlights

- **One module, two jobs** — `auxiliary/scanner/http/metawaf` with actions
  `Detect` (default), `Test`, and `All`.
- **150-WAF fingerprint database** with a documented, regex-free matching schema
  (literal case-insensitive substrings → no runtime regex failures).
- **Confidence scoring** — vendor-specific header/cookie/`Server` hits are
  *high* confidence; block-page body phrases are *medium*; plus a vendor-agnostic
  behavioural heuristic for unknown WAFs.
- **Evasion efficacy testing** — 14 payload-mutation profiles across four attack
  classes, with a block-rate summary and a per-profile bypass report.
- **Metasploit Pro ready** — installs into the per-user tree *or* the system
  framework tree so both `msfconsole` and the Pro web UI can load it.
- **Native installers, no WSL, no Python/Ruby to install** — `install.sh`
  (Linux / macOS / *BSD) and `install.ps1` (Windows PowerShell 5.1+). Each
  supports `install` / `uninstall` / `status` and auto-detects your Metasploit
  installation.

---

## Quick start

### Linux / macOS

```bash
git clone https://github.com/abyss68686/MetaWAF.git
cd MetaWAF

# Per-user install (works for msfconsole, no root):
./install.sh

# ...or system-wide so Metasploit Pro's web UI also sees it:
sudo ./install.sh --system
```

### Windows (PowerShell, no WSL)

```powershell
git clone https://github.com/abyss68686/MetaWAF.git
cd MetaWAF

# Per-user install:
.\install.ps1

# ...or system-wide (run from an elevated PowerShell) for Metasploit Pro:
.\install.ps1 -System
```

> If PowerShell blocks the script, allow it for the current process only:
> `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

### Then, in msfconsole

```text
msfconsole -q
msf6 > reload_all                              # pick up the new module
msf6 > use auxiliary/scanner/http/metawaf
msf6 > set RHOSTS www.example.com
msf6 > set RPORT 443
msf6 > set SSL true
msf6 > run                                     # ACTION defaults to Detect

# Test the WAF's blocking efficacy:
msf6 auxiliary(scanner/http/metawaf) > set ACTION Test
msf6 auxiliary(scanner/http/metawaf) > run

# Do both in one go:
msf6 auxiliary(scanner/http/metawaf) > set ACTION All
msf6 auxiliary(scanner/http/metawaf) > run
```

---

## What gets installed, and where

| Target | Module | Fingerprint DB |
|--------|--------|----------------|
| **User** (default) | `~/.msf4/modules/auxiliary/scanner/http/metawaf.rb` | `~/.msf4/data/metawaf/waf_fingerprints.json` |
| **System / Pro** | `<framework>/modules/auxiliary/scanner/http/metawaf.rb` | `<framework>/data/metawaf/waf_fingerprints.json` |

The module looks for its database in both locations (user config dir and the
framework data dir) and falls back to the embedded fingerprint set if neither
is present. See [docs/USAGE.md](docs/USAGE.md) for details and
[Metasploit Pro notes](docs/USAGE.md#metasploit-pro).

Check status or remove at any time:

```bash
./install.sh --status
./install.sh --uninstall            # or: --uninstall --system
```
```powershell
.\install.ps1 -Action status
.\install.ps1 -Action uninstall     # or: -Action uninstall -System
```

---

## Module options

| Option | Default | Description |
|--------|---------|-------------|
| `RHOSTS` | — | Target host(s) (standard Metasploit scanner option). |
| `RPORT` | `443` | Target port. |
| `SSL` | `true` | Use TLS. Set `false` for plain HTTP. |
| `TARGETURI` | `/` | Base path to probe. |
| `ACTION` | `Detect` | `Detect`, `Test`, or `All`. |
| `CANARY_PARAM` | `q` | Query parameter used to carry test payloads. |
| `FOLLOW_REDIRECT` | `false` | Follow in-host redirects while probing. |

Advanced:

| Option | Default | Description |
|--------|---------|-------------|
| `FINGERPRINT_DB` | *(auto)* | Explicit path to a `waf_fingerprints.json`. |
| `ATTACK_CLASSES` | `sqli,xss,lfi,rce` | Attack classes for `Test` mode. |
| `EVASIONS` | *(all)* | Comma-separated subset of evasion profiles. |
| `SHOW_ALL_MATCHES` | `false` | In `Detect`, list every candidate, not just the best. |
| `MAX_BODY` | `65536` | Max response-body bytes inspected for fingerprints. |

Findings from both actions are stored via `report_note` (types
`metawaf.detect` and `metawaf.test`) so they land in the Metasploit database
and the Pro UI.

---

## How it works

**Detect** sends a clean baseline request and a deliberately noisy request
engineered to trip a WAF, then matches the combined observation (`Server`
header, all response header names/values, `Set-Cookie`, body, status code)
against the fingerprint database. Each candidate is scored and labelled
*high* / *medium* / *low* confidence. If no vendor matches but the target
behaves like a WAF (status flips to a block code on the attack request, or a
generic block-page phrase appears), it reports a generic/unknown WAF.

**Test** establishes a benign baseline, then fires one representative payload
per attack class through **14 evasion profiles**
(`baseline`, `case_random`, `url_encode`, `double_url_encode`,
`sql_inline_comment`, `sql_versioned_comment`, `whitespace_alt`,
`sql_comment_terminators`, `xss_html_entities`, `xss_tag_breaking`,
`null_byte`, `path_dot_obfuscation`, `param_padding`, `best_fit_unicode`),
classifying each response as **BLOCKED** or **PASSED**. It prints a results
table and a block-rate summary, and flags every profile that slipped past the
WAF as a potential bypass.

Full walkthrough, example output, and guidance on extending the database are in
[docs/USAGE.md](docs/USAGE.md).

---

## Extending the fingerprint database

The database is generated reproducibly from
[`tools/build_fingerprints.py`](tools/build_fingerprints.py):

```bash
python3 tools/build_fingerprints.py        # rewrites data/metawaf/waf_fingerprints.json
```

Add a `waf(...)` entry for a new signature, re-run the generator, and
re-install. The schema and matching semantics are documented at the top of the
generator and in the JSON's `match` field.

---

## Repository layout

```
MetaWAF/
├── install.sh                                  # Unix installer (bash)
├── install.ps1                                 # Windows installer (PowerShell)
├── VERSION
├── modules/auxiliary/scanner/http/metawaf.rb   # the Metasploit module
├── data/metawaf/waf_fingerprints.json          # 150-WAF fingerprint database
├── tools/build_fingerprints.py                 # reproducible DB generator
└── docs/
    ├── USAGE.md
    └── CHANGELOG.md
```

---

## License

MetaWAF is released under the 3-clause BSD license, consistent with the
Metasploit Framework. See [LICENSE](LICENSE).

## Credits

Fingerprint data is derived from the public
[wafw00f](https://github.com/EnableSecurity/wafw00f) and
[Awesome-WAF](https://github.com/0xInfection/Awesome-WAF) research corpora.
