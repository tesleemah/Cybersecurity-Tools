# Nginx Sentinel

[![Nginx Sentinel CI](https://github.com/tesleemah/Cybersecurity-Tools/actions/workflows/nginx-sentinel-ci.yml/badge.svg?branch=nginx-sentinel)](https://github.com/tesleemah/Cybersecurity-Tools/actions/workflows/nginx-sentinel-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](../LICENSE)

A hybrid **Bash + Python** Nginx access-log monitoring, deduplicated webhook alerting, and safe-remediation tool designed with **zero duplicated detection logic**.

---

## Problem Statement

Running a one-shot log analyzer on a production web server (for example, every 5 minutes via `cron`) introduces four operational challenges:

1. **Re-scanning old logs & broken offsets:** Re-parsing full access logs wastes CPU and re-triggers old incidents, while naive line-count bookmarks break whenever `logrotate` rotates or truncates the log.
2. **Self-lockout risk:** Automated alerting or blocking without a strict allowlist can block an admin workstation, office VPN, or uptime probe.
3. **Alert fatigue:** Without cooldown tracking, a sustained scanner burst fires repeated alerts on every cron tick.
4. **Unsafe firewall/Nginx edits:** Blindly appending rules creates duplicates, risks config/command injection from malformed log tokens, and can take Nginx offline if syntax is not validated before reload.

**Nginx Sentinel** solves all four inside a standalone Bash 4+ engine (requiring **no Python or `jq`** on headless servers) while pairing it with an interactive Streamlit dashboard that consumes the exact same engine over a `shell=False` JSON bridge.

---

## Architecture

```text
                       ┌─────────────────────────────────────────────┐
                       │   Streamlit Dashboard (gui/app.py)          │
                       │   Overview │ Threat Triage │ Alert/Remediate│
                       └──────────────────────┬──────────────────────┘
                                              │ subprocess.run(..., shell=False)
                                              ▼
                       ┌─────────────────────────────────────────────┐
                       │   Python Subprocess Bridge (gui/bridge.py)  │
                       │   Temp staging (.log/.gz/allowlist) + JSON  │
                       └──────────────────────┬──────────────────────┘
                                              │ --json (stdout)
                                              ▼
┌──────────────────┐   ┌─────────────────────────────────────────────┐
│ access.log / .gz ├──►│  Standalone Bash Engine (bin/nginx-sentinel)│
│ (CLI or cron)    │   │  • lib/state.sh     (inode + line offset)   │
└──────────────────┘   │  • lib/allowlist.sh (exact-match exclusion) │
                       │  • lib/alert.sh     (Discord/Slack cooldown)│
                       │  • lib/remediate.sh (idempotent Nginx/UFW)  │
                       │  • lib/json.sh      (pure Bash/awk JSON)    │
                       └─────────────────────────────────────────────┘
```

### Folder Layout

```text
Nginx_Sentinel/
├── bin/
│   └── nginx-sentinel.sh          # Executable standalone Bash CLI
├── lib/
│   ├── json.sh                    # Pure Bash/awk RFC 8259 JSON serializer
│   ├── state.sh                   # Inode + line-offset tracking (--since-last-run)
│   ├── allowlist.sh               # Exact-match trusted IP guardrail
│   ├── alert.sh                   # Deduplicated Discord/Slack webhooks with cooldown
│   └── remediate.sh               # Safe, idempotent Nginx & UFW rule generator
├── gui/
│   ├── .streamlit/config.toml     # Dark theme (#0E1117 bg, #161B22 panel, #1F6FEB accent)
│   ├── bridge.py                  # Command-injection-safe subprocess wrapper (shell=False)
│   └── app.py                     # 3-tab interactive Streamlit dashboard
├── tests/
│   ├── fixtures/
│   │   ├── sample_access.log
│   │   └── sample_access.log.gz
│   └── test_suite.py              # 25 pytest tests (Bash CLI + Python bridge)
├── screenshots/                   # Dashboard screenshots
├── allowlist.example.txt
└── requirements.txt
```

---

## Standalone Bash CLI Quick Start

No Python installation is required to run the Bash CLI on a server:

```bash
cd Nginx_Sentinel

# 1. Human-readable report (plain .log or compressed .gz)
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log.gz

# 2. Structured JSON output (--json)
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log --json

# 3. Incremental cron mode (run twice to see 0 new lines on the second run)
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log \
  --since-last-run --state-file /tmp/sentinel.state

# 4. Allowlist + dry-run webhook preview + idempotent Nginx blocklist
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log \
  --allowlist allowlist.example.txt \
  --alert-dry-run --alert-state /tmp/sentinel.alerts \
  --remediate nginx --remediate-out /tmp/blocklist.conf
```

### CLI Options

| Flag | Description | Default |
|---|---|---|
| `-f <file>` | Nginx combined access log (`.log` or `.gz`) | `/var/log/nginx/access.log` |
| `-n <num>` | Entries shown in each Top-*N* list | `5` |
| `-t <num>` | Minimum `4xx` responses per IP to flag | `5` |
| `-o <file>` | Save report output to file | *(stdout only)* |
| `--json` | Emit structured RFC 8259 JSON to stdout | off |
| `--since-last-run` | Analyze only new lines since previous run | off |
| `--state-file <path>` | Inode + line-offset state bookmark file | `.nginx_sentinel.state` |
| `--allowlist <file>` | Trusted IP allowlist (`#` comments ignored) | *(none)* |
| `--webhook <url>` | Discord/Slack webhook URL (`http://` or `https://`) | *(none)* |
| `--cooldown <sec>` | Per-IP alert suppression window in seconds | `3600` |
| `--alert-state <path>` | `IP TIMESTAMP` cooldown history file | `.nginx_sentinel.alerts` |
| `--alert-dry-run` | Generate alert payloads without HTTP requests | off |
| `--remediate <nginx\|ufw>` | Generate idempotent Nginx or UFW rules (dry-run default) | *(none)* |
| `--remediate-out <file>` | Write/update block rules idempotently (no duplicates) | *(stdout)* |
| `--apply` | Apply live remediation (requires `root` + `--remediate`) | off |
| `-h`, `--help` | Show CLI usage help | — |

### 5-Minute `crontab` Example

Create your local allowlist first so admin and monitoring IPs are never blocked:

```bash
sudo mkdir -p /etc/nginx-sentinel /var/lib/nginx-sentinel
sudo cp Nginx_Sentinel/allowlist.example.txt /etc/nginx-sentinel/allowlist.txt
```

Then add a cron job (`sudo crontab -e`) to scan newly appended log entries every 5 minutes, suppress repeat webhook alerts for 1 hour, and maintain a dry-run Nginx blocklist (add `--apply` only after verifying your allowlist and dry-run output):

```cron
*/5 * * * * /opt/Cybersecurity-Tools/Nginx_Sentinel/bin/nginx-sentinel.sh -f /var/log/nginx/access.log --since-last-run --state-file /var/lib/nginx-sentinel/access.state --allowlist /etc/nginx-sentinel/allowlist.txt --webhook "https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN" --cooldown 3600 --alert-state /var/lib/nginx-sentinel/alerts.state --remediate nginx --remediate-out /var/lib/nginx-sentinel/proposed_blocklist.conf >> /var/log/nginx-sentinel.log 2>&1
```

---

## Streamlit GUI Quick Start

```bash
# 1. Create a virtual environment and install Python dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r Nginx_Sentinel/requirements.txt

# 2. Launch from Nginx_Sentinel/gui/ so Streamlit loads .streamlit/config.toml
cd Nginx_Sentinel/gui
streamlit run app.py
```

In the sidebar, click **Load Sample Log** (or upload any `.log`/`.gz` access log), adjust the `4xx` threshold or allowlist, and explore:

- **Tab 1 — Overview:** KPI cards, status-code breakdown chart, hourly traffic chart, and Top IPs / Paths / User-Agents tables.
- **Tab 2 — Threat Triage:** Filterable flagged-IP table with hit counts, matched detection reasons (`4xx_errors`, `attack_pattern`, `scanner_ua`), and allowlist status badges.
- **Tab 3 — Alert & Remediate:** Discord/Slack webhook dry-run preview or live send, plus side-by-side Nginx (`deny <IP>;`) and UFW (`ufw insert 1 deny from <IP> comment "nginx-sentinel"`) preview panels with one-click Download buttons.

---

## Safety Guardrails

1. **Allowlist First:** Trusted IPs are loaded into an exact-match associative array (immune to prefix collisions such as `203.0.113.5` vs `203.0.113.50`) and excluded before alerts or remediation execute.
2. **Dry-Run by Default:** Both webhook previews (`--alert-dry-run`) and remediation (`--remediate nginx|ufw`) leave live configs and firewalls untouched unless `--apply` is explicitly passed as `root`.
3. **Strict IP Validation & Idempotency:** Every candidate IP passes strict IPv4/IPv6 validation before formatting any rule (preventing directive or shell injection), and existing blocklists are scanned so duplicate rules are never appended.
4. **Backup + `nginx -t` Rollback:** Under `--remediate nginx --apply`, the existing blocklist is backed up first, updated atomically, and validated with `nginx -t`; if validation fails, the backup is automatically restored and Nginx is never reloaded with a broken config.
5. **Injection-Safe Python Bridge:** `gui/bridge.py` invokes `subprocess.run(..., shell=False)` exclusively with list arguments and cleans up staged uploads automatically via `tempfile.TemporaryDirectory`.

---

## Running Automated Tests

```bash
# Bash syntax checks
bash -n Nginx_Sentinel/bin/nginx-sentinel.sh Nginx_Sentinel/lib/*.sh

# Full pytest suite (Bash CLI + Python bridge)
pytest -v Nginx_Sentinel/tests/test_suite.py
```

All tests also run automatically on every `push` and `pull_request` via [.github/workflows/nginx-sentinel-ci.yml](../.github/workflows/nginx-sentinel-ci.yml).

---

## Screenshots

> Add GUI screenshots to [`screenshots/`](screenshots/) after launching `streamlit run app.py`.

| Overview Dashboard | Threat Triage & Remediation |
|---|---|
| ![Overview Dashboard](screenshots/overview.png) | ![Threat Triage & Remediation](screenshots/triage_remediate.png) |

---

## License & Authorization

Released under the [MIT License](../LICENSE). Only monitor logs and apply firewall or Nginx block rules on systems you own or have explicit authorization to administer.
