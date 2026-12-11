#!/usr/bin/env bash
# =============================================================================
# tool.sh - Nginx Access Log Analyzer
#
# Reads an Nginx access log (default "combined" format) and reports:
#   - traffic summary (requests, unique IPs, bandwidth, time range)
#   - top IPs, requested paths, status codes and user agents
#   - traffic per hour
#   - security findings (scanners, attack patterns, brute-force-like errors)
#   - Phase 2: incremental state tracking (--since-last-run), IP allowlist (--allowlist),
#              deduplicated webhook alerting (--webhook, --cooldown, --alert-dry-run),
#              safe idempotent remediation (--remediate nginx|ufw, --remediate-out, --apply)
#
# Combined log line example:
#   203.0.113.5 - - [01/Dec/2026:10:01:01 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
# =============================================================================

set -euo pipefail

VERSION="2.0"

# Resolve script directory so lib/ modules load regardless of caller's CWD
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="$SCRIPT_DIR/lib"

# ---------- Default settings ----------
DEFAULT_LOG="/var/log/nginx/access.log"
DEFAULT_STATE_FILE=".nginx_analyzer.state"
DEFAULT_ALERT_HISTORY=".nginx_analyzer.alerts"
DEFAULT_COOLDOWN=3600
LOG_FILE=""              # log file to analyze
TOP_N=5                  # how many entries to show in each "top" list
THRESHOLD=5              # client errors (4xx) from one IP before it is flagged
OUTPUT_FILE=""           # optional file to save the report to
SINCE_LAST_RUN=0         # 1 to analyze only new lines since previous run
STATE_FILE="$DEFAULT_STATE_FILE"
ALLOWLIST_FILE=""        # optional file of trusted IPs excluded from alerts/blocking
WEBHOOK_URL=""           # optional Discord/Slack webhook URL
ALERT_COOLDOWN="$DEFAULT_COOLDOWN"
ALERT_DRY_RUN=0          # 1 to print JSON payloads without making network calls
ALERT_HISTORY_FILE="$DEFAULT_ALERT_HISTORY"
REMEDIATE_MODE=""        # optional: "nginx" or "ufw"
REMEDIATE_OUT=""         # optional: output file for idempotent block rules
REMEDIATE_APPLY=0        # 1 to apply live Nginx/UFW changes (requires root)

# Runtime state initialized upfront for `set -u` safety
SLICE_LOG=""
VALID_LOG=""
TOTAL_LINES=0
VALID_LINES=0
CURRENT_INODE=""
CURRENT_LINES=0
SAVED_INODE=""
SAVED_LAST_LINE=""
START_LINE=1
NEW_LINE_COUNT=0
PROCESSED_END_LINE=0
STATE_NOTE=""

# Patterns used by the security checks (case-insensitive, extended regex)
ATTACK_PATTERN='(\.\./|%2e%2e|/etc/passwd|/etc/shadow|wp-login|wp-admin|xmlrpc\.php|\.env|\.git/|phpmyadmin|union[+ ]+select|union%20select|%27|<script|cmd\.exe|/bin/(ba)?sh)'
SCANNER_PATTERN='(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|hydra|zgrab)'

# ---------- Error and cleanup helpers ----------
die() {
    echo "[ERROR] $1" >&2
    echo "Use -h for help." >&2
    exit 1
}

cleanup() {
    if [[ -n "${SLICE_LOG:-}" ]]; then
        rm -f "$SLICE_LOG"
    fi
    if [[ -n "${VALID_LOG:-}" ]]; then
        rm -f "$VALID_LOG"
    fi
}
trap cleanup EXIT

# ---------- Load modular libraries ----------
for lib in report.sh state.sh alert.sh remediate.sh; do
    if [[ ! -r "$LIB_DIR/$lib" ]]; then
        die "Missing required library: $LIB_DIR/$lib"
    fi
    # shellcheck source=/dev/null
    source "$LIB_DIR/$lib"
done

# ---------- Help / usage ----------
usage() {
    cat << USAGE
Nginx Log Analyzer v$VERSION

USAGE:
    $0 [-f <logfile>] [-n <top>] [-t <threshold>] [-o <report.txt>]
       [--since-last-run] [--state-file <path>] [--allowlist <file>]
       [--webhook <url>] [--cooldown <sec>] [--alert-dry-run] [--alert-history <path>]
       [--remediate <nginx|ufw>] [--remediate-out <file>] [--apply]

OPTIONS:
    -f <file>               Nginx access log to analyze (default: $DEFAULT_LOG)
    -n <num>                Number of entries in each top list (default: $TOP_N)
    -t <num>                4xx errors from one IP before it is flagged (default: $THRESHOLD)
    -o <file>               Also save the report to this file
    -h, --help              Show this help message

  Phase 2 Automation Options:
    --since-last-run        Analyze only new log lines since the last run (tracks inode + line offset)
    --state-file <path>     Path to incremental state file (default: $DEFAULT_STATE_FILE)
    --allowlist <file>      Trusted IP allowlist file (skipped before alerts or remediation)
    --webhook <url>         Send JSON alerts for flagged IPs to a Discord/Slack webhook URL
    --cooldown <sec>        Minimum seconds before re-alerting the same IP (default: $DEFAULT_COOLDOWN)
    --alert-dry-run         Print webhook JSON payloads to stdout without making network calls
    --alert-history <path>  Path to alert cooldown history file (default: $DEFAULT_ALERT_HISTORY)
    --remediate <mode>      Generate idempotent block rules: 'nginx' or 'ufw' (dry-run by default)
    --remediate-out <file>  Write/update idempotent block rules to this file (no duplicates)
    --apply                 Apply remediation live (requires root; validates Nginx via 'nginx -t')

EXAMPLES:
    $0 -f sample_access.log
    $0 -f /var/log/nginx/access.log -n 10 -t 3 -o report.txt
    $0 -f sample_access.log --since-last-run
    $0 -f sample_access.log --allowlist allowlist.example.txt --alert-dry-run
    $0 -f sample_access.log --remediate nginx --remediate-out /tmp/blocklist.conf
    sudo $0                      # uses the default log path
USAGE
}

# ---------- Parse command-line options ----------
# Manual parser supports both Phase 1 short flags (-f, -n, -t, -o, -h) and
# Phase 2 GNU-style long options (--flag value or --flag=value) in any order.
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -f)
                [[ $# -ge 2 && -n "$2" ]] || die "Option -f requires a value."
                LOG_FILE="$2"; shift 2 ;;
            -f*)
                LOG_FILE="${1#-f}"; shift ;;
            -n)
                [[ $# -ge 2 && -n "$2" ]] || die "Option -n requires a value."
                TOP_N="$2"; shift 2 ;;
            -n*)
                TOP_N="${1#-n}"; shift ;;
            -t)
                [[ $# -ge 2 && -n "$2" ]] || die "Option -t requires a value."
                THRESHOLD="$2"; shift 2 ;;
            -t*)
                THRESHOLD="${1#-t}"; shift ;;
            -o)
                [[ $# -ge 2 && -n "$2" ]] || die "Option -o requires a value."
                OUTPUT_FILE="$2"; shift 2 ;;
            -o*)
                OUTPUT_FILE="${1#-o}"; shift ;;
            -h|--help)
                usage; exit 0 ;;
            --since-last-run)
                SINCE_LAST_RUN=1; shift ;;
            --state-file)
                [[ $# -ge 2 && -n "$2" ]] || die "Option --state-file requires a value."
                STATE_FILE="$2"; shift 2 ;;
            --state-file=*)
                STATE_FILE="${1#--state-file=}"
                [[ -n "$STATE_FILE" ]] || die "Option --state-file requires a value."
                shift ;;
            --allowlist)
                [[ $# -ge 2 && -n "$2" ]] || die "Option --allowlist requires a value."
                ALLOWLIST_FILE="$2"; shift 2 ;;
            --allowlist=*)
                ALLOWLIST_FILE="${1#--allowlist=}"
                [[ -n "$ALLOWLIST_FILE" ]] || die "Option --allowlist requires a value."
                shift ;;
            --webhook)
                [[ $# -ge 2 && -n "$2" ]] || die "Option --webhook requires a value."
                WEBHOOK_URL="$2"; shift 2 ;;
            --webhook=*)
                WEBHOOK_URL="${1#--webhook=}"
                [[ -n "$WEBHOOK_URL" ]] || die "Option --webhook requires a value."
                shift ;;
            --cooldown)
                [[ $# -ge 2 && -n "$2" ]] || die "Option --cooldown requires a value."
                ALERT_COOLDOWN="$2"; shift 2 ;;
            --cooldown=*)
                ALERT_COOLDOWN="${1#--cooldown=}"
                [[ -n "$ALERT_COOLDOWN" ]] || die "Option --cooldown requires a value."
                shift ;;
            --alert-dry-run)
                ALERT_DRY_RUN=1; shift ;;
            --alert-history)
                [[ $# -ge 2 && -n "$2" ]] || die "Option --alert-history requires a value."
                ALERT_HISTORY_FILE="$2"; shift 2 ;;
            --alert-history=*)
                ALERT_HISTORY_FILE="${1#--alert-history=}"
                [[ -n "$ALERT_HISTORY_FILE" ]] || die "Option --alert-history requires a value."
                shift ;;
            --remediate)
                [[ $# -ge 2 && -n "$2" ]] || die "Option --remediate requires a value."
                REMEDIATE_MODE="$2"; shift 2 ;;
            --remediate=*)
                REMEDIATE_MODE="${1#--remediate=}"
                [[ -n "$REMEDIATE_MODE" ]] || die "Option --remediate requires a value."
                shift ;;
            --remediate-out)
                [[ $# -ge 2 && -n "$2" ]] || die "Option --remediate-out requires a value."
                REMEDIATE_OUT="$2"; shift 2 ;;
            --remediate-out=*)
                REMEDIATE_OUT="${1#--remediate-out=}"
                [[ -n "$REMEDIATE_OUT" ]] || die "Option --remediate-out requires a value."
                shift ;;
            --apply)
                REMEDIATE_APPLY=1; shift ;;
            --)
                shift
                if [[ $# -gt 0 ]]; then
                    die "Unexpected argument: $1"
                fi ;;
            -*)
                die "Unknown option: $1" ;;
            *)
                die "Unexpected argument: $1" ;;
        esac
    done
}

# ---------- Validate input ----------
validate_inputs() {
    if [[ -z "$LOG_FILE" ]]; then
        LOG_FILE="$DEFAULT_LOG"
    fi
    if [[ ! -e "$LOG_FILE" ]]; then
        die "File not found: $LOG_FILE"
    fi
    if [[ ! -f "$LOG_FILE" ]]; then
        die "Not a regular file: $LOG_FILE"
    fi
    if [[ ! -r "$LOG_FILE" ]]; then
        die "Cannot read $LOG_FILE (try running with sudo)."
    fi
    # In Phase 1 mode, an empty log is an error; in incremental mode, an empty
    # freshly-rotated log is handled gracefully by state_plan_incremental.
    if [[ "$SINCE_LAST_RUN" -eq 0 && ! -s "$LOG_FILE" ]]; then
        die "Log file is empty: $LOG_FILE"
    fi
    if [[ ! "$TOP_N" =~ ^[1-9][0-9]*$ ]]; then
        die "-n must be a positive whole number."
    fi
    if [[ ! "$THRESHOLD" =~ ^[1-9][0-9]*$ ]]; then
        die "-t must be a positive whole number."
    fi
    if [[ -n "$ALLOWLIST_FILE" ]]; then
        if [[ ! -e "$ALLOWLIST_FILE" ]]; then
            die "Allowlist file not found: $ALLOWLIST_FILE"
        fi
        if [[ ! -f "$ALLOWLIST_FILE" ]]; then
            die "Allowlist path is not a regular file: $ALLOWLIST_FILE"
        fi
        if [[ ! -r "$ALLOWLIST_FILE" ]]; then
            die "Cannot read allowlist file: $ALLOWLIST_FILE"
        fi
    fi
    if [[ -n "$WEBHOOK_URL" && ! "$WEBHOOK_URL" =~ ^https?:// ]]; then
        die "--webhook URL must start with http:// or https://"
    fi
    if [[ ! "$ALERT_COOLDOWN" =~ ^[0-9]+$ ]]; then
        die "--cooldown must be a non-negative whole number of seconds."
    fi
    if [[ -n "$REMEDIATE_MODE" && "$REMEDIATE_MODE" != "nginx" && "$REMEDIATE_MODE" != "ufw" ]]; then
        die "Invalid --remediate mode: '$REMEDIATE_MODE' (expected 'nginx' or 'ufw')."
    fi
    if [[ -n "$REMEDIATE_OUT" && -z "$REMEDIATE_MODE" ]]; then
        die "--remediate-out requires --remediate <nginx|ufw>."
    fi
    if [[ "$REMEDIATE_APPLY" -eq 1 && -z "$REMEDIATE_MODE" ]]; then
        die "--apply requires --remediate <nginx|ufw>."
    fi
    if [[ "$REMEDIATE_APPLY" -eq 1 && "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "--apply requires root privileges (run with sudo)."
    fi
}

# ---------- Prepare a cleaned copy of the log ----------
# Keep only lines that look like real log entries (a quoted request followed by
# a 3-digit status code). Corrupted lines are counted and skipped.
prepare_valid_log() {
    local source_file="$LOG_FILE"

    if [[ "$SINCE_LAST_RUN" -eq 1 ]]; then
        SLICE_LOG=$(mktemp) || die "Could not create a temporary file."
        tail -n +"$START_LINE" "$LOG_FILE" > "$SLICE_LOG"
        source_file="$SLICE_LOG"
        TOTAL_LINES=$(state_count_lines "$SLICE_LOG")
        # Track the exact end line actually read so concurrent appends aren't skipped
        PROCESSED_END_LINE=$((START_LINE + TOTAL_LINES - 1))
    else
        TOTAL_LINES=$(wc -l < "$LOG_FILE")
    fi

    VALID_LOG=$(mktemp) || die "Could not create a temporary file."
    awk -F'"' 'NF >= 3 { split($3, s, " "); if (s[1] ~ /^[0-9][0-9][0-9]$/) print }' \
        "$source_file" > "$VALID_LOG"

    VALID_LINES=$(wc -l < "$VALID_LOG")
    if [[ "$VALID_LINES" -eq 0 && "$SINCE_LAST_RUN" -eq 0 ]]; then
        die "No valid Nginx log entries found in $LOG_FILE."
    fi
}

# Print a report function to stdout, and also to OUTPUT_FILE if -o was provided
emit_report() {
    local report_fn="$1"
    shift

    if [[ -n "$OUTPUT_FILE" ]]; then
        if ! "$report_fn" "$@" | tee "$OUTPUT_FILE"; then
            die "Could not write to $OUTPUT_FILE"
        fi
        echo
        echo "Report saved to: $OUTPUT_FILE"
    else
        "$report_fn" "$@"
    fi
}

# ---------- Main ----------
main() {
    parse_args "$@"
    validate_inputs

    if [[ "$SINCE_LAST_RUN" -eq 1 ]]; then
        state_plan_incremental "$LOG_FILE" "$STATE_FILE"

        if [[ "$NEW_LINE_COUNT" -eq 0 ]]; then
            emit_report generate_empty_incremental_report \
                "No new log entries to analyze (0 new lines)."
            # Persist state if this was a first run or rotation to an empty file
            if [[ "$SAVED_INODE" != "$CURRENT_INODE" || "$SAVED_LAST_LINE" != "$CURRENT_LINES" ]]; then
                state_save "$STATE_FILE" "$CURRENT_INODE" "$CURRENT_LINES" "$LOG_FILE"
            fi
            return 0
        fi
    fi

    prepare_valid_log

    if [[ "$SINCE_LAST_RUN" -eq 1 && "$VALID_LINES" -eq 0 ]]; then
        emit_report generate_empty_incremental_report \
            "0 valid Nginx log entries found in new lines ($TOTAL_LINES skipped line(s))."
        state_save "$STATE_FILE" "$CURRENT_INODE" "$PROCESSED_END_LINE" "$LOG_FILE"
        return 0
    fi

    allowlist_load "$ALLOWLIST_FILE"
    collect_flagged_ips

    emit_report generate_report

    if [[ "$SINCE_LAST_RUN" -eq 1 ]]; then
        state_save "$STATE_FILE" "$CURRENT_INODE" "$PROCESSED_END_LINE" "$LOG_FILE"
    fi
}

main "$@"
