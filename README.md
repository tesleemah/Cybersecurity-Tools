# Cybersecurity Tools — Nginx Sentinel

[![Nginx Sentinel CI](https://github.com/tesleemah/Cybersecurity-Tools/actions/workflows/nginx-sentinel-ci.yml/badge.svg?branch=nginx-sentinel)](https://github.com/tesleemah/Cybersecurity-Tools/actions/workflows/nginx-sentinel-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

This repository contains practical defensive cybersecurity tools built across two phases, featuring **[Nginx Sentinel](Nginx_Sentinel/)** — a hybrid **Bash + Python** Nginx access-log monitor, threat detector, webhook alerter, and safe firewall/Nginx remediation tool.

---

## What Is `Nginx Sentinel` Used For?

Web servers running **Nginx** generate thousands of lines of raw access logs every day. Reading those logs by hand is slow, and missing early reconnaissance can let attackers probe admin panels, inject SQL/XSS payloads, or brute-force endpoints unnoticed.

**Nginx Sentinel** automates that entire workflow for system administrators, SOC analysts, and DevSecOps engineers:

- **Summarizes traffic at a glance:** valid requests, skipped/corrupted lines, unique IPs, bandwidth sent (MB), HTTP methods, status code breakdown (`2xx`–`5xx`), top IPs/paths/user-agents, and hourly traffic distribution.
- **Detects active web attacks automatically:**
  1. **4xx error bursts** (scanning, forced browsing, or brute-force attempts exceeding a configurable threshold).
  2. **Web attack payloads** (path traversal `../`, `/etc/passwd`, `wp-login`, `.env`, `.git/`, SQL injection, XSS `<script>`, shell probes).
  3. **Known vulnerability scanners** (`sqlmap`, `nikto`, `nmap`, `masscan`, `gobuster`, `dirbuster`, `wpscan`, `hydra`, `zgrab`).
- **Runs safely in production automation (`cron`):** tracks file inode + line offsets so scheduled runs only inspect *new* log entries (and automatically recover from `logrotate`), protects trusted IPs with an exact-match allowlist, prevents alert fatigue with per-IP webhook cooldowns, and generates duplicate-free **Nginx** or **UFW** block rules in **dry-run mode by default**.
- **Gives you two ways to use it:** a **100% standalone Bash CLI** (zero Python needed on servers) and an **interactive dark-theme Streamlit GUI** for visual triage.

### Standalone Bash CLI
![Nginx Sentinel Bash CLI](Nginx_Sentinel/screenshots/cli_output.png)

### Interactive Streamlit Dashboard
| Overview Dashboard | Threat Triage & Remediation |
|---|---|
| ![Nginx Sentinel Overview](Nginx_Sentinel/screenshots/overview.png) | ![Nginx Sentinel Threat Triage & Remediation](Nginx_Sentinel/screenshots/triage_remediate.png) |

---

## How It Works (Zero Duplicated Logic)

```text
access.log / access.log.gz
          │
          ▼
  Nginx_Sentinel/bin/nginx-sentinel.sh   ◄── Runs standalone in terminal or cron (Bash 4+ only)
   ├── lib/state.sh      ── Reads only new lines (--since-last-run) & detects log rotation
   ├── lib/allowlist.sh  ── Removes trusted IPs before any alert or block rule runs
   ├── lib/alert.sh      ── Sends deduplicated Discord/Slack JSON alerts with cooldown
   ├── lib/remediate.sh  ── Generates idempotent Nginx / UFW rules (dry-run by default)
   └── lib/json.sh       ── Emits valid structured JSON (--json)
          │
          ▼  (subprocess.run(..., shell=False))
  Nginx_Sentinel/gui/bridge.py  ──►  Nginx_Sentinel/gui/app.py (Interactive Streamlit Dashboard)
```

All parsing, detection, allowlisting, alerting, and rule generation live in the **Bash engine**. The Python GUI does not duplicate a single detection rule—it runs `bin/nginx-sentinel.sh --json` through a command-injection-safe wrapper (`shell=False`) and visualizes the JSON response.

---

## Quick Start (Try It in Under 2 Minutes)

### 1. Clone the repository
```bash
git clone -b nginx-sentinel https://github.com/tesleemah/Cybersecurity-Tools.git
cd Cybersecurity-Tools
```

### 2. Run the Standalone Bash CLI (no Python setup needed)
```bash
# Analyze the included sample log (human-readable report)
./Nginx_Sentinel/bin/nginx-sentinel.sh -f Nginx_Sentinel/tests/fixtures/sample_access.log

# Analyze a compressed .gz log and output structured JSON
./Nginx_Sentinel/bin/nginx-sentinel.sh -f Nginx_Sentinel/tests/fixtures/sample_access.log.gz --json

# Dry-run full pipeline: allowlist + webhook preview + Nginx blocklist preview
./Nginx_Sentinel/bin/nginx-sentinel.sh \
  -f Nginx_Sentinel/tests/fixtures/sample_access.log \
  --allowlist Nginx_Sentinel/allowlist.example.txt \
  --alert-dry-run \
  --remediate nginx
```

### 3. Or Launch the Interactive Streamlit Dashboard (GUI)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r Nginx_Sentinel/requirements.txt

cd Nginx_Sentinel/gui
streamlit run app.py
```
Then open `http://localhost:8501` in your browser and click **Load Sample Log** in the left sidebar (or upload your own `.log` / `.gz` file).

> **Full walkthrough, CLI flag table, 5-minute `crontab` setup, safety guardrails, and test instructions:** see **[`Nginx_Sentinel/README.md`](Nginx_Sentinel/README.md)**.

---

## Repository Contents

| Phase | Folder | Stack | Purpose |
|---|---|---|---|
| **Phase 2 (Current)** | **[`Nginx_Sentinel/`](Nginx_Sentinel/)** | Bash + Python (Streamlit) | Production-ready Nginx log monitor with incremental state tracking, allowlist, webhook cooldown alerts, safe Nginx/UFW remediation, GUI, 25 `pytest` tests, and GitHub Actions CI. |
| **Phase 1** | [`Bash_Tool/`](Bash_Tool/) | Bash | Original single-shot Nginx access log analyzer (v1.0). |
| **Phase 1** | [`Python_Tool/`](Python_Tool/password_generator/) | Python | Command-line secure password generator. |

---

## License & Responsible Use

Released under the [MIT License](LICENSE). Only analyze logs and apply firewall or Nginx blocking rules on servers you own or have explicit written authorization to administer.
