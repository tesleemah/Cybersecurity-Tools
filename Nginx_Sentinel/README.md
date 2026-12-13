# Nginx Sentinel

[![Nginx Sentinel CI](https://github.com/tesleemah/Cybersecurity-Tools/actions/workflows/nginx-sentinel-ci.yml/badge.svg?branch=nginx-sentinel)](https://github.com/tesleemah/Cybersecurity-Tools/actions/workflows/nginx-sentinel-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](../LICENSE)

**Nginx Sentinel** is a hybrid **Bash + Python** security monitoring tool that reads Nginx web server access logs (`.log` or `.gz`), spots malicious activity, sends deduplicated Discord/Slack alerts, and generates safe **Nginx** or **UFW** block rules—available both as a **zero-dependency Bash CLI** for servers/cron and an **interactive dark-theme Streamlit GUI** for analysts.

---

## Table of Contents
1. [What Nginx Sentinel Does](#what-nginx-sentinel-does)
2. [How It Works](#how-it-works)
3. [Requirements](#requirements)
4. [How to Use It — Step by Step](#how-to-use-it--step-by-step)
   - [Option 1: Standalone Bash CLI (Terminal & Servers)](#option-1-standalone-bash-cli-terminal--servers)
   - [Option 2: Automated Monitoring with `cron` (Every 5 Minutes)](#option-2-automated-monitoring-with-cron-every-5-minutes)
   - [Option 3: Interactive Streamlit GUI (Browser Dashboard)](#option-3-interactive-streamlit-gui-browser-dashboard)
5. [Complete CLI Reference](#complete-cli-reference)
6. [Example Output](#example-output)
7. [Built-In Safety Guardrails](#built-in-safety-guardrails)
8. [Running Automated Tests](#running-automated-tests)
9. [Troubleshooting & Common Questions](#troubleshooting--common-questions)
10. [Screenshots (Bash CLI & Streamlit GUI)](#screenshots-bash-cli--streamlit-gui)

---

## What Nginx Sentinel Does

When an Nginx server is exposed to the internet, attackers constantly probe it for `.env` files, WordPress logins, SQL injection points, and directory traversals. Manually reading thousands of log lines is impractical, while naive auto-blocking scripts risk locking out admins, flooding Slack/Discord with duplicate alerts, or breaking live Nginx configs.

**Nginx Sentinel** turns raw Nginx combined access logs into actionable security intelligence and safe defensive actions:

### 1. Traffic Visibility
- Counts **valid requests**, **skipped/corrupted lines** (never crashes on malformed entries), **unique IP addresses**, **total data transferred (MB)**, and **first/last request timestamps**.
- Breaks down **Top *N* IPs**, **Top *N* requested paths**, **HTTP methods**, **Top *N* User-Agents**, **status code classes (`2xx`–`5xx`)**, **Top *N* status codes**, and **requests per hour**.

### 2. Automated Threat Detection
Flags suspicious source IPs across three independent checks:
1. **High `4xx` Error Bursts:** Any IP generating at least `-t` client errors (default `5`), a strong signal of directory scanning or brute-force guessing.
2. **Web Attack Patterns:** Requests matching traversal (`../`, `%2e%2e`), sensitive file probes (`/etc/passwd`, `.env`, `.git/`, `wp-login`, `wp-admin`, `xmlrpc.php`, `phpmyadmin`), SQL injection (`UNION SELECT`, `%27`, `' OR '`), XSS (`<script>`), or command injection (`cmd.exe`, `/bin/sh`).
3. **Known Scanner User-Agents:** Requests identifying as automated offensive tools (`sqlmap`, `nikto`, `nmap`, `masscan`, `gobuster`, `dirbuster`, `wpscan`, `hydra`, `zgrab`).

### 3. Production Automation & Response
- **Incremental scanning (`--since-last-run`):** Remembers the log file's inode and last processed line so repeat runs only analyze newly appended traffic—and automatically resets if `logrotate` rotates or truncates the log.
- **Trusted IP allowlist (`--allowlist`):** Guarantees your own admin IPs, VPNs, and uptime monitors are never alerted on or blocked.
- **Deduplicated webhook alerts (`--webhook`, `--cooldown`):** Sends clean Discord/Slack JSON alerts while suppressing repeat alerts for the same IP during the cooldown window.
- **Safe, idempotent remediation (`--remediate nginx|ufw`):** Previews or writes duplicate-free `deny <IP>;` or `ufw insert 1 deny from <IP> comment "nginx-sentinel"` rules in **dry-run mode by default**, and validates with `nginx -t` + automatic backup rollback when `--apply` is explicitly used as `root`.

---

## How It Works

Nginx Sentinel uses a **single-source-of-truth architecture** with **zero duplicated detection logic**:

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
│ (CLI or cron)    │   │  1. Decompress .gz (if needed) & slice new  │
└──────────────────┘   │     lines via lib/state.sh                  │
                       │  2. Filter valid Nginx combined log entries │
                       │  3. Compute metrics & flag threats          │
                       │  4. Exclude trusted IPs via lib/allowlist.sh│
                       │  5. Send cooled-down alerts via lib/alert.sh│
                       │  6. Build safe rules via lib/remediate.sh   │
                       │  7. Output text report OR lib/json.sh JSON  │
                       └─────────────────────────────────────────────┘
```

### Step-by-Step Pipeline
1. **Input & Decompression (`bin/nginx-sentinel.sh`):** Validates flags and log readability. Plain `.log` files are read directly; compressed `.gz` archives are decompressed transparently via `gzip -dc` into a temporary file that is always cleaned up via `trap ... EXIT`.
2. **Incremental Offset Slicing (`lib/state.sh`):** When `--since-last-run` is active, compares the file's current inode (`stat`) and line count against `--state-file`. If unchanged, it exits cleanly with 0 new lines. If the inode changed (rename rotation) or line count shrank (`copytruncate` rotation), it resets to line 1 and sets `log_rotated: true`.
3. **Parsing & Threat Detection (`bin/nginx-sentinel.sh`):** Filters out corrupted lines without crashing, extracts traffic metrics with SIGPIPE-safe `awk` pipelines, and aggregates every flagged IP along with its exact hit counts and matched reasons.
4. **Allowlist Guardrail (`lib/allowlist.sh`):** Loads trusted IPs into an exact-key Bash associative array (preventing substring/prefix false matches like `203.0.113.5` matching `203.0.113.50`) and separates flagged IPs into `allowlisted_ips` (skipped) and `actionable` threats.
5. **Webhook Alerting (`lib/alert.sh`):** Formats Discord (`content`) and Slack (`text`) compatible JSON payloads for actionable IPs, checks `--alert-state` against `--cooldown`, skips recently alerted IPs, and handles `curl`/HTTP errors gracefully without crashing the report.
6. **Remediation (`lib/remediate.sh`):** Validates every IP against strict IPv4/IPv6 syntax, formats Nginx or UFW rules, avoids writing duplicates into `--remediate-out`, and only modifies live configs if `--apply` is passed as `root` (with backup + `nginx -t` rollback for Nginx).
7. **Text or JSON Output (`lib/json.sh`):** Prints either a clean human-readable report or pure RFC 8259 JSON (`--json`) consumed by automation pipelines or `gui/bridge.py`.

### Project Structure
```text
Nginx_Sentinel/
├── bin/
│   └── nginx-sentinel.sh          # Executable standalone Bash CLI
├── lib/
│   ├── json.sh                    # Pure Bash/awk RFC 8259 JSON escaping & serializer
│   ├── state.sh                   # Inode + line-offset tracking (--since-last-run)
│   ├── allowlist.sh               # Exact-match trusted IP guardrail
│   ├── alert.sh                   # Deduplicated Discord/Slack webhook alerts
│   └── remediate.sh               # Safe, idempotent Nginx & UFW rule generator
├── gui/
│   ├── .streamlit/config.toml     # Dark theme (#0E1117 bg, #161B22 panel, #1F6FEB accent)
│   ├── bridge.py                  # Command-injection-safe subprocess wrapper (shell=False)
│   └── app.py                     # 3-tab interactive Streamlit dashboard
├── tests/
│   ├── fixtures/
│   │   ├── sample_access.log      # Realistic test log (normal traffic + attacks + 1 bad line)
│   │   └── sample_access.log.gz   # Gzipped version of the sample log
│   └── test_suite.py              # 25 pytest tests covering CLI + Python bridge
├── screenshots/                   # Captured GUI screenshots
├── allowlist.example.txt          # Starter allowlist template
└── requirements.txt               # Python dependencies for GUI & tests (streamlit, pandas, pytest)
```

---

## Requirements

| Mode | Required Software |
|---|---|
| **Standalone Bash CLI / `cron`** | Linux or macOS with **Bash 4+**, standard coreutils (`awk`, `grep`, `sed`, `sort`, `uniq`, `gzip`, `stat`, `mktemp`, `tail`, `head`), and `curl` *(only if sending live `--webhook` alerts)*. **No Python or `jq` required.** |
| **Interactive Streamlit GUI & `pytest`** | Everything above + **Python 3.10+** and packages in `requirements.txt` (`streamlit`, `pandas`, `pytest`). |
| **Live Remediation (`--apply`)** | `root` / `sudo` privileges plus `nginx` or `ufw` installed on the target host. |

---

## How to Use It — Step by Step

First, clone the repository and switch to the `nginx-sentinel` branch:

```bash
git clone -b nginx-sentinel https://github.com/tesleemah/Cybersecurity-Tools.git
cd Cybersecurity-Tools/Nginx_Sentinel
```

---

### Option 1: Standalone Bash CLI (Terminal & Servers)

#### Step 1 — Run a basic report on the included sample log
The included `tests/fixtures/sample_access.log` contains normal traffic, a vulnerability scanner (`203.0.113.50`), a `sqlmap` SQLi attacker (`198.51.100.23`), and 1 intentionally corrupted line so you can safely test every feature right away:

```bash
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log
```

#### Step 2 — Analyze a compressed `.gz` log or tune thresholds
```bash
# Works identically on rotated .gz archives
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log.gz

# Show Top 10 lists, flag IPs with >= 3 client errors, and save report to a file
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log -n 10 -t 3 -o /tmp/sentinel_report.txt

# Emit structured JSON (for SIEM ingestion, scripts, or jq)
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log --json
```

#### Step 3 — Protect trusted IPs with an allowlist
Copy the example allowlist and add your own IP, office VPN, or uptime monitor (one IP per line; `#` comments are ignored):

```bash
cp allowlist.example.txt allowlist.txt
# Edit allowlist.txt, then pass --allowlist:
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log --allowlist allowlist.txt
```

*(Note: `allowlist.txt` is automatically gitignored so your internal IPs are never accidentally committed.)*

#### Step 4 — Test incremental tracking (`--since-last-run`)
```bash
# Run 1: processes all 135 lines and records inode + offset in /tmp/sentinel.state
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log \
  --since-last-run --state-file /tmp/sentinel.state

# Run 2: immediately detects 0 new lines and skips re-scanning
./bin/nginx-sentinel.sh -f tests/fixtures/sample_access.log \
  --since-last-run --state-file /tmp/sentinel.state
```

#### Step 5 — Preview webhook alerts & remediation rules safely (Dry-Run)
```bash
# Preview Discord/Slack JSON alert payloads and generate an idempotent Nginx blocklist
./bin/nginx-sentinel.sh \
  -f tests/fixtures/sample_access.log \
  --allowlist allowlist.example.txt \
  --alert-dry-run --alert-state /tmp/sentinel.alerts --cooldown 3600 \
  --remediate nginx --remediate-out /tmp/proposed_blocklist.conf

# Inspect the generated Nginx rules
cat /tmp/proposed_blocklist.conf

# Or preview UFW firewall commands instead
./bin/nginx-sentinel.sh \
  -f tests/fixtures/sample_access.log \
  --allowlist allowlist.example.txt \
  --remediate ufw
```

#### Step 6 — Run on a real Nginx server (Live Webhook & Optional `--apply`)
```bash
# Live Discord/Slack alerting + dry-run Nginx blocklist file (safe, does not touch live Nginx)
sudo ./bin/nginx-sentinel.sh \
  -f /var/log/nginx/access.log \
  --since-last-run --state-file /var/lib/nginx-sentinel/access.state \
  --allowlist /etc/nginx-sentinel/allowlist.txt \
  --webhook "https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN" \
  --cooldown 3600 --alert-state /var/lib/nginx-sentinel/alerts.state \
  --remediate nginx --remediate-out /var/lib/nginx-sentinel/proposed_blocklist.conf

# OPTIONAL: Live blocking (requires root; backs up blocklist, runs `nginx -t`, rolls back on error)
sudo ./bin/nginx-sentinel.sh \
  -f /var/log/nginx/access.log \
  --allowlist /etc/nginx-sentinel/allowlist.txt \
  --remediate nginx --remediate-out /etc/nginx/conf.d/blocklist.conf --apply
```

---

### Option 2: Automated Monitoring with `cron` (Every 5 Minutes)

1. Prepare persistent directories and your trusted allowlist:
   ```bash
   sudo mkdir -p /etc/nginx-sentinel /var/lib/nginx-sentinel
   sudo cp allowlist.example.txt /etc/nginx-sentinel/allowlist.txt
   sudo nano /etc/nginx-sentinel/allowlist.txt   # Add your admin/SSH IP!
   ```
2. Open root's crontab (`sudo crontab -e`) and add:
   ```cron
   # Run Nginx Sentinel every 5 minutes: incremental scan, allowlist, 1h alert cooldown, dry-run Nginx blocklist
   */5 * * * * /opt/Cybersecurity-Tools/Nginx_Sentinel/bin/nginx-sentinel.sh -f /var/log/nginx/access.log --since-last-run --state-file /var/lib/nginx-sentinel/access.state --allowlist /etc/nginx-sentinel/allowlist.txt --webhook "https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN" --cooldown 3600 --alert-state /var/lib/nginx-sentinel/alerts.state --remediate nginx --remediate-out /var/lib/nginx-sentinel/proposed_blocklist.conf >> /var/log/nginx-sentinel.log 2>&1
   ```
   *(Only add `--apply` after verifying your allowlist and reviewing `/var/lib/nginx-sentinel/proposed_blocklist.conf` in dry-run mode first.)*

---

### Option 3: Interactive Streamlit GUI (Browser Dashboard)

If you prefer visual log analysis, interactive filtering, and one-click rule downloads:

```bash
# From the repository root (Cybersecurity-Tools/)
python3 -m venv .venv
source .venv/bin/activate
pip install -r Nginx_Sentinel/requirements.txt

# Launch from Nginx_Sentinel/gui/ so Streamlit automatically applies .streamlit/config.toml
cd Nginx_Sentinel/gui
streamlit run app.py
```

Open the local URL shown in your terminal (default: `http://localhost:8501`):

1. **Left Sidebar:**
   - Click **Load Sample Log** to explore immediately, or drag-and-drop any `.log` or `.gz` Nginx access log.
   - Adjust the **4xx Error Threshold (`-t`)** and **Top-N Entries (`-n`)** sliders.
   - Edit the **Trusted IP Allowlist** text box (pre-loaded from `allowlist.example.txt`) — all charts, threat counts, alerts, and block rules update live via the Bash engine.
2. **Tab 1 — 📊 Overview:** Review the 4 KPI cards (`Valid Requests`, `Skipped Lines`, `Unique IPs`, `Actionable Threats`), status-code distribution chart, hourly traffic bar chart, and Top IPs / Paths / User-Agents tables.
3. **Tab 2 — 🚨 Threat Triage:** Filter flagged IPs by detection type (`4xx Burst`, `Attack Probe`, `Scanner UA`), filter by allowlist status (`Actionable Only` vs `Allowlisted Only`), or search by IP prefix.
4. **Tab 3 — 🔔 Alert & Remediate:**
   - Click **Preview Alert (Dry Run)** to inspect the exact Discord/Slack JSON payloads without making any network call, or paste a real Webhook URL and click **Send Alert**.
   - Review side-by-side **Nginx `deny` rules** and **UFW firewall commands** (dry-run only; allowlisted IPs are automatically excluded) and click **Download blocklist.conf** or **Download ufw_blocklist.sh**.

---

## Complete CLI Reference

| Flag | Description | Default |
|---|---|---|
| `-f <file>` | Nginx combined access log (`.log` or `.gz`) | `/var/log/nginx/access.log` |
| `-n <num>` | Entries shown in each Top-*N* list | `5` |
| `-t <num>` | Minimum `4xx` responses per IP before flagging | `5` |
| `-o <file>` | Save output report (text or JSON) to file | *(stdout only)* |
| `--json` | Emit structured RFC 8259 JSON to stdout | off |
| `--since-last-run` | Analyze only newly appended lines since previous run | off |
| `--state-file <path>` | Inode + line-offset state bookmark file | `.nginx_sentinel.state` |
| `--allowlist <file>` | Trusted IP allowlist (`#` comments ignored) | *(none)* |
| `--webhook <url>` | Discord/Slack webhook URL (`http://` or `https://`) | *(none)* |
| `--cooldown <sec>` | Per-IP alert suppression window in seconds | `3600` |
| `--alert-state <path>` | `IP TIMESTAMP` cooldown history file | `.nginx_sentinel.alerts` |
| `--alert-dry-run` | Build/display webhook payloads without sending HTTP requests | off |
| `--remediate <nginx\|ufw>` | Generate idempotent Nginx or UFW block rules (dry-run default) | *(none)* |
| `--remediate-out <file>` | Write/update block rules idempotently (never duplicates) | *(stdout)* |
| `--apply` | Apply live remediation (requires `root` + `--remediate`) | off |
| `-h`, `--help` | Show CLI usage help | — |

---

## Example Output

```text
NGINX SENTINEL ANALYSIS REPORT (v2.0.0)
File:      tests/fixtures/sample_access.log
Generated: 2026-12-13 10:30:00

=== SUMMARY ===
  Valid requests:        134
  Skipped lines:         1
  Unique IPs:            8
  Data sent:             2.98 MB
  First request:         01/Dec/2026:03:04:16 +0000
  Last request:          01/Dec/2026:22:54:49 +0000
  Actionable threats:    2

=== SECURITY FINDINGS ===
[1] IPs with >= 5 client errors (4xx):
  [!] 203.0.113.50     10 errors

[2] Requests matching attack patterns (traversal, SQLi, XSS, admin probes):
  10 suspicious request(s). Top sources:
       7  203.0.113.50
       3  198.51.100.23

[3] Known scanner tools in User-Agent:
       4  198.51.100.23 sqlmap/1.7.11#stable (https://sqlmap.org)
```

---

## Built-In Safety Guardrails

1. **Allowlist First:** Trusted IPs are matched via exact-key Bash associative array lookup (immune to prefix collisions such as `203.0.113.5` vs `203.0.113.50`) and excluded before alerting or remediation runs.
2. **Dry-Run by Default:** Neither `--alert-dry-run` nor `--remediate` modifies live firewalls or Nginx configurations unless you explicitly pass `--webhook URL` (for live alerts) or `--apply` as `root` (for live blocking).
3. **Strict IP Validation & Idempotency:** Every candidate IP passes strict IPv4/IPv6 syntax validation before any rule is formatted (preventing config or shell injection), and existing blocklists are checked so repeated runs never create duplicate entries.
4. **Backup + `nginx -t` Rollback:** Under `--remediate nginx --apply`, existing configs are backed up first, updated atomically, and validated with `nginx -t`. If validation fails, the backup is automatically restored and Nginx is never reloaded with a broken config.
5. **Command-Injection-Safe Python Bridge:** `gui/bridge.py` calls `subprocess.run(..., shell=False)` strictly with list arguments and stages uploaded files inside auto-cleaned `tempfile.TemporaryDirectory` workspaces.

---

## Running Automated Tests

```bash
# From the repository root (Cybersecurity-Tools/)

# 1. Verify Bash syntax across all scripts
bash -n Nginx_Sentinel/bin/nginx-sentinel.sh Nginx_Sentinel/lib/*.sh

# 2. Run the full 25-test pytest suite (Bash CLI + Python bridge)
pytest -v Nginx_Sentinel/tests/test_suite.py
```

The test suite verifies `.log` & `.gz` parity, corrupted-line skipping, RFC 8259 JSON escaping, incremental offsets, rename & `copytruncate` log rotation, allowlist prefix safety, webhook cooldown suppression, idempotent Nginx/UFW rule generation, malformed-IP rejection, CLI error codes, and `bridge.py` `shell=False` safety.

Every `push` and `pull_request` automatically runs these checks in GitHub Actions via [`.github/workflows/nginx-sentinel-ci.yml`](../.github/workflows/nginx-sentinel-ci.yml).

---

## Troubleshooting & Common Questions

- **`Cannot read /var/log/nginx/access.log`:** Nginx logs are typically owned by `root` or `adm`. Run with `sudo` or add your user to the `adm` group.
- **`--since-last-run` says `0 new lines` during local testing:** That means the state file already recorded the end of the file. Delete the state file (e.g., `rm -f /tmp/sentinel.state`) or append new lines to the log to trigger a fresh incremental scan.
- **Dark theme didn't load in Streamlit:** Make sure you start Streamlit from inside `Nginx_Sentinel/gui/` (`cd Nginx_Sentinel/gui && streamlit run app.py`) so Streamlit picks up `gui/.streamlit/config.toml`.
- **`--apply requires root privileges`:** Live Nginx/UFW modifications intentionally require `sudo` and `--remediate <nginx|ufw>`. Omit `--apply` to preview or write dry-run rules as a regular user.

---

## Screenshots (Bash CLI & Streamlit GUI)

### Standalone Bash CLI
![Nginx Sentinel Bash CLI](screenshots/cli_output.png)

### Interactive Streamlit Dashboard
| Overview Dashboard | Threat Triage & Remediation |
|---|---|
| ![Overview Dashboard](screenshots/overview.png) | ![Threat Triage & Remediation](screenshots/triage_remediate.png) |

---

## License & Responsible Use

Released under the [MIT License](../LICENSE). Only monitor logs and apply firewall or Nginx block rules on systems you own or have explicit written authorization to administer.
