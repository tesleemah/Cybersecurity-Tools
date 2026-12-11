# Nginx Log Analyzer (v2.0)

A modular Bash 4+ security automation tool that analyzes Nginx combined access logs incrementally, filters trusted IPs through an allowlist, sends deduplicated Discord/Slack webhook alerts, and generates safe, idempotent Nginx or UFW block rules—while remaining 100% backwards-compatible with Phase 1.

## Problem Statement (Why v2.0?)

In Phase 1, this tool solved manual log reading by generating a single-shot traffic and security report. Running a one-shot analyzer in production on a schedule (e.g., every 5 minutes via `cron`) introduces four operational problems:

1. **Re-scanning old log lines:** Re-reading the entire access log on every run wastes CPU and repeatedly re-reports old incidents—yet naive line-number tracking breaks when `logrotate` rotates or truncates the log overnight.
2. **Self-lockout risk:** Automated alerting or blocking without a trusted IP allowlist can lock out your own admin workstation, VPN, or uptime monitor.
3. **Alert fatigue:** Without deduplication and a cooldown window, a 30-minute scanner burst on a 5-minute cron schedule fires 6 duplicate alerts for the same IP.
4. **Unsafe config edits:** Appending firewall or Nginx `deny` rules blindly creates duplicates, risks injecting malformed tokens into live configs, and can crash Nginx if syntax isn't validated before reload.

**v2.0 solves all four** using standard Linux utilities + `curl` and zero heavy third-party dependencies.

---

## Architecture & File Layout

```text
Cybersecurity-Tools/
├── LICENSE                        # MIT License
├── .gitignore                     # Ignores .state, .alerts, reports, local allowlist.txt
└── Bash_Tool/
    ├── tool.sh                    # CLI entrypoint, validation, orchestration (set -euo pipefail)
    ├── lib/
    │   ├── report.sh              # Phase 1 log parsers, rank(), and report section renderers
    │   ├── state.sh               # Inode + line-offset state tracking & log-rotation detection
    │   ├── alert.sh               # Exact-match allowlist loader & cooldown webhook alerting
    │   └── remediate.sh           # Idempotent Nginx/UFW rule generator, backup & nginx -t rollback
    ├── tests/
    │   └── run_tests.sh           # Self-contained automated Bash test suite (61 assertions)
    ├── allowlist.example.txt      # Sample trusted IP allowlist with '#' comment support
    ├── sample_access.log          # Realistic fixture with normal traffic, scanner, attack & bad line
    └── screenshots/               # Tool run screenshots
```

### Data Flow

```text
access.log
   │
   ▼
[lib/state.sh]     ──► Check inode & line count; slice only new lines (tail -n +OFFSET)
   │                    (auto-resets to line 1 on inode change or copytruncate shrink)
   ▼
[lib/report.sh]    ──► Filter corrupted lines; generate traffic & security report
   │
   ▼
[lib/alert.sh]     ──► Collect flagged IPs ─► Exclude --allowlist IPs FIRST
   │                    └─► Send deduplicated JSON webhook (respects --cooldown)
   ▼
[lib/remediate.sh] ──► Dry-run by default: emit idempotent Nginx/UFW rules
                        └─► With --apply (root): backup ─► write ─► nginx -t ─► reload (or rollback)
```

---

## Features

### Phase 1 Core (100% Backwards-Compatible)
- Traffic summary: valid requests, skipped (corrupted) lines, unique IPs, data sent in MB, and first/last timestamp
- Top *N* IP addresses, requested paths, HTTP methods, and user agents
- Status code breakdown by class (`2xx`–`5xx`) and top status codes with HTTP descriptions
- Requests per hour rendered as an ASCII bar chart
- Security findings: high 4xx error sources, web attack patterns (traversal, SQLi, XSS, `.env`, `wp-login`, shell probes), and known scanner User-Agents (`sqlmap`, `nikto`, `nmap`, `gobuster`, etc.)

### Phase 2 Automation & DevSecOps Upgrades
- **Incremental state tracking (`--since-last-run`, `--state-file`):** Saves the log's OS inode and last processed line number atomically (`mktemp` + `mv`); automatically resets on both rename-based rotation (inode change) and `copytruncate` rotation (line count shrink).
- **Pre-action IP allowlist (`--allowlist`):** Exact-key associative array lookup (immune to regex wildcards and prefix collisions like `203.0.113.5` vs `203.0.113.50`) filters trusted IPs *before* any alert or block rule runs.
- **Deduplicated webhook alerting (`--webhook`, `--cooldown`, `--alert-dry-run`, `--alert-history`):** Pure-Bash JSON escaping builds Discord (`content`) and Slack (`text`) compatible payloads; per-IP cooldown suppresses repeat alerts, while network/HTTP failures warn gracefully without crashing the report or poisoning retry history.
- **Safe, idempotent remediation (`--remediate nginx|ufw`, `--remediate-out`, `--apply`):** Dry-run by default; validates strict IPv4/IPv6 syntax before emitting rules; prevents duplicate entries across repeated runs; `--apply` requires root, creates a timestamped backup, validates with `nginx -t`, and rolls back automatically if validation fails.
- **Automated test suite (`tests/run_tests.sh`):** 61 pure-Bash assertions covering Phase 1 compatibility, corrupted lines, incremental runs, log rotation, allowlist safety, webhook cooldowns, idempotent remediation, and CLI error handling.

---

## Safety Model

Every automated action passes through four explicit guardrails:

1. **Allowlist First (`--allowlist`):** Trusted IPs are removed from the action queue *before* alerting or remediation sees them, and remediation re-checks the allowlist as defense-in-depth.
2. **Dry-Run by Default:** Neither `--alert-dry-run` nor `--remediate` modifies live firewalls or Nginx configs unless you explicitly pass `--webhook URL` (for alerts) or `--apply` as `root` (for live blocking).
3. **Strict IP Validation & Idempotency:** Every IP is validated against strict IPv4/IPv6 syntax before writing any rule (blocking config/command injection), and existing blocklists are checked so repeated runs never produce duplicate rules.
4. **Backup + Validate-Before-Reload (`nginx -t`):** Under `--remediate nginx --apply`, the existing blocklist is backed up first, updated atomically, and tested with `nginx -t`. If `nginx -t` returns non-zero, the backup is restored automatically and Nginx is never reloaded with a broken config.

---

## Requirements

- Linux or macOS with **Bash 4+**
- Standard utilities: `awk`, `grep`, `sort`, `uniq`, `head`, `tail`, `wc`, `stat`, `mktemp`, `tee`
- `curl` (only required when sending live `--webhook` alerts)
- `nginx` or `ufw` + `sudo` (only required when running live `--apply`)

---

## CLI Options

| Option | Description | Default |
|---|---|---|
| `-f <file>` | Nginx access log to analyze | `/var/log/nginx/access.log` |
| `-n <num>` | Number of entries in each top list | `5` |
| `-t <num>` | 4xx errors from one IP before it is flagged | `5` |
| `-o <file>` | Also save the report to this file | *(stdout only)* |
| `-h`, `--help` | Show help message and exit | — |
| `--since-last-run` | Analyze only newly appended lines since the previous run | off |
| `--state-file <path>` | Path to incremental inode/offset bookmark file | `.nginx_analyzer.state` |
| `--allowlist <file>` | File of trusted IPs to exclude before alerting or blocking | *(none)* |
| `--webhook <url>` | Send JSON alerts to a Discord/Slack webhook (`http://` or `https://`) | *(none)* |
| `--cooldown <sec>` | Minimum seconds before re-alerting the same IP | `3600` |
| `--alert-dry-run` | Print webhook JSON payloads to stdout without network calls | off |
| `--alert-history <path>` | Path to `IP TIMESTAMP` alert cooldown history file | `.nginx_analyzer.alerts` |
| `--remediate <nginx\|ufw>` | Generate idempotent block rules (`nginx` or `ufw`; dry-run by default) | *(none)* |
| `--remediate-out <file>` | Write/update idempotent block rules in this file | *(stdout)* |
| `--apply` | Apply live Nginx/UFW remediation (requires `root` + `--remediate`) | off |

---

## Quick Start & Example Usage

```bash
# 1. Enter the Bash_Tool folder and ensure scripts are executable
cd Bash_Tool
chmod +x tool.sh tests/run_tests.sh

# 2. Phase 1 report (100% backwards-compatible)
./tool.sh -f sample_access.log

# 3. Incremental mode (run twice to see "0 new lines" on run 2)
./tool.sh -f sample_access.log --since-last-run --state-file /tmp/demo.state
./tool.sh -f sample_access.log --since-last-run --state-file /tmp/demo.state

# 4. Allowlist + dry-run webhook alerting + idempotent Nginx blocklist generation
./tool.sh -f sample_access.log \
  --allowlist allowlist.example.txt \
  --alert-dry-run --alert-history /tmp/demo.alerts \
  --remediate nginx --remediate-out /tmp/blocklist.conf

# 5. Clean up demo temp files
rm -f /tmp/demo.state /tmp/demo.alerts /tmp/blocklist.conf
```

---

## Ready-to-Copy `crontab` Example (Every 5 Minutes)

Create your allowlist from the example first:

```bash
cp /opt/Cybersecurity-Tools/Bash_Tool/allowlist.example.txt /etc/nginx/analyzer_allowlist.txt
```

Then add a cron job (`sudo crontab -e`) to inspect new Nginx log entries every 5 minutes, suppress repeat alerts for 1 hour, and maintain a dry-run review blocklist (add `--apply` only after verifying your allowlist and dry-run output):

```cron
# Analyze new Nginx access log lines every 5 minutes with allowlist, webhook cooldown, and idempotent blocklist generation
*/5 * * * * /opt/Cybersecurity-Tools/Bash_Tool/tool.sh -f /var/log/nginx/access.log --since-last-run --state-file /var/lib/nginx-analyzer/access.state --allowlist /etc/nginx/analyzer_allowlist.txt --webhook "https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN" --cooldown 3600 --alert-history /var/lib/nginx-analyzer/alerts.history --remediate nginx --remediate-out /var/lib/nginx-analyzer/proposed_blocklist.conf >> /var/log/nginx-analyzer.log 2>&1
```

---

## Sample Output (v2.0)

```text
NGINX LOG ANALYSIS REPORT
File:      sample_access.log
Generated: 2026-12-11 17:00:00
State:     First incremental run; analyzing from line 1 (135 new line(s)).

=== SUMMARY ===
  Valid requests:        134
  Skipped lines:         1
  Unique IPs:            8
  Data sent:             2.98 MB
  First request:         01/Dec/2026:03:04:16 +0000
  Last request:          01/Dec/2026:22:54:49 +0000

...

=== SECURITY FINDINGS ===
[1] IPs with >= 5 client errors (4xx):
  [!] 203.0.113.50     10 errors

[2] Requests matching attack patterns (traversal, SQLi, XSS, admin probes):
  9 suspicious request(s). Top sources:
       7  203.0.113.50
       2  198.51.100.23

[3] Known scanner tools in User-Agent:
       4  198.51.100.23 sqlmap/1.7.11#stable (https://sqlmap.org)

=== ALLOWLIST & ACTION QUEUE ===
  Allowlist file:              allowlist.example.txt (2 trusted IP(s))
  Flagged IPs skipped:         0
  Actionable IPs queued:       2
    [QUEUE] 198.51.100.23    (attack_pattern(2), scanner_ua(4))
    [QUEUE] 203.0.113.50     (4xx_errors(10), attack_pattern(7))

=== WEBHOOK ALERTS ===
  Alert mode:              dry-run (no network call)
  Cooldown window:         3600s
  History file:            /tmp/demo.alerts
  [DRY-RUN]    198.51.100.23    {"content":"[Nginx Alert] IP 198.51.100.23 flagged (6 hits): attack_pattern(2), scanner_ua(4)","text":"[Nginx Alert] IP 198.51.100.23 flagged (6 hits): attack_pattern(2), scanner_ua(4)","ip":"198.51.100.23","reason":"attack_pattern(2), scanner_ua(4)","hits":6,"log_file":"sample_access.log","timestamp":"2026-12-11T17:00:00+0100"}
  [DRY-RUN]    203.0.113.50     {"content":"[Nginx Alert] IP 203.0.113.50 flagged (17 hits): 4xx_errors(10), attack_pattern(7)","text":"[Nginx Alert] IP 203.0.113.50 flagged (17 hits): 4xx_errors(10), attack_pattern(7)","ip":"203.0.113.50","reason":"4xx_errors(10), attack_pattern(7)","hits":17,"log_file":"sample_access.log","timestamp":"2026-12-11T17:00:00+0100"}
  Summary: 2 alerted, 0 suppressed (cooldown), 0 failed

=== REMEDIATION (nginx) ===
  Engine:                  nginx
  Execution mode:          dry-run (no live config changes)
  Output file:             /tmp/blocklist.conf
  [ADDED]    198.51.100.23    deny 198.51.100.23;
  [ADDED]    203.0.113.50     deny 203.0.113.50;
  Summary: 2 added, 0 already present, 0 invalid skipped
```

---

## Running the Automated Test Suite

```bash
cd Bash_Tool
./tests/run_tests.sh
```

All tests use isolated temporary fixtures cleaned up automatically via `trap` and exit with status `0` on full pass (`Results: 61 passed, 0 failed`).

---

## License & Safety

Released under the [MIT License](../LICENSE). Only analyze logs and apply firewall/Nginx rules on systems you own or have explicit authorization to administer.
