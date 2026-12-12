#!/usr/bin/env bash
# =============================================================================
# nginx-sentinel.sh - Standalone Nginx Log Monitoring, Alerting & Remediation
#
# Analyzes Nginx combined access logs (.log and .gz) using only Bash 4+ and
# standard Linux utilities (no Python or jq required). Supports incremental
# cron tracking, trusted IP allowlists, deduplicated webhook alerting, safe
# idempotent Nginx/UFW remediation, and structured JSON output (--json).
# =============================================================================

set -euo pipefail

VERSION="2.0.0"

# Resolve paths relative to this script so it works from any working directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LIB_DIR="$ROOT_DIR/lib"

# ---------- Default settings ----------
DEFAULT_LOG="/var/log/nginx/access.log"
DEFAULT_STATE_FILE=".nginx_sentinel.state"
DEFAULT_ALERT_STATE=".nginx_sentinel.alerts"
DEFAULT_COOLDOWN=3600

LOG_FILE=""
TOP_N=5
THRESHOLD=5
OUTPUT_FILE=""
JSON_MODE=0

# Phase 2 automation options
SINCE_LAST_RUN=0
STATE_FILE="$DEFAULT_STATE_FILE"
ALLOWLIST_FILE=""
WEBHOOK_URL=""
ALERT_COOLDOWN="$DEFAULT_COOLDOWN"
ALERT_STATE_FILE="$DEFAULT_ALERT_STATE"
ALERT_DRY_RUN=0
REMEDIATE_MODE=""
REMEDIATE_OUT=""
REMEDIATE_APPLY=0

# Runtime temp files & state globals (initialized for `set -u` safety)
RAW_LOG=""
SLICE_LOG=""
VALID_LOG=""
PLAIN_SOURCE=""
TOTAL_LINES=0
VALID_LINES=0
CURRENT_INODE=""
CURRENT_LINES=0
SAVED_INODE=""
SAVED_LAST_LINE=""
START_LINE=1
NEW_LINE_COUNT=0
PROCESSED_END_LINE=0
LOG_ROTATED=0
STATE_NOTE=""
JSON_ALERTS_BLOCK=""
JSON_REMEDIATION_BLOCK=""

# Threat findings state (populated by collect_security_findings)
declare -A ALLOWLIST_IPS=()
declare -A FLAGGED_4XX=()
declare -A FLAGGED_ATTACK=()
declare -A FLAGGED_SCANNER=()
declare -A FLAGGED_REASONS=()
declare -A FLAGGED_HITS=()
declare -a ALL_FLAGGED_IPS=()
declare -a ACTIONABLE_IPS=()
declare -a ALLOWLIST_SKIPPED_IPS=()

# Detection patterns (case-insensitive extended regex)
ATTACK_PATTERN='(\.\./|%2e%2e|/etc/passwd|/etc/shadow|wp-login|wp-admin|xmlrpc\.php|\.env|\.git/|phpmyadmin|union[+ ]+select|union%20select|%27|'\''[+ ]+or[+ ]+'\''|<script|%3cscript|cmd\.exe|/bin/(ba)?sh)'
SCANNER_PATTERN='(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|hydra|zgrab)'

# ---------- Error & cleanup helpers ----------
die() {
    echo "[ERROR] $1" >&2
    echo "Use -h or --help for usage." >&2
    exit 1
}

cleanup() {
    local rc=$?
    if [[ -n "${RAW_LOG:-}" ]]; then
        rm -f "$RAW_LOG"
    fi
    if [[ -n "${SLICE_LOG:-}" ]]; then
        rm -f "$SLICE_LOG"
    fi
    if [[ -n "${VALID_LOG:-}" ]]; then
        rm -f "$VALID_LOG"
    fi
    return "$rc"
}
trap cleanup EXIT

# ---------- Load modular libraries ----------
for lib in json.sh state.sh allowlist.sh alert.sh remediate.sh; do
    if [[ ! -r "$LIB_DIR/$lib" ]]; then
        die "Missing required library: $LIB_DIR/$lib"
    fi
    # shellcheck source=/dev/null
    source "$LIB_DIR/$lib"
done

# ---------- Usage ----------
usage() {
    cat << USAGE
Nginx Sentinel v$VERSION

USAGE:
    $0 [-f <logfile>] [-n <top>] [-t <threshold>] [-o <report.txt>] [--json]
       [--since-last-run] [--state-file <path>] [--allowlist <file>]
       [--webhook <url>] [--cooldown <sec>] [--alert-state <path>] [--alert-dry-run]
       [--remediate <nginx|ufw>] [--remediate-out <file>] [--apply]

OPTIONS:
    -f <file>               Nginx combined access log (.log or .gz) (default: $DEFAULT_LOG)
    -n <num>                Number of entries in top lists (default: $TOP_N)
    -t <num>                Minimum 4xx errors per IP to flag (default: $THRESHOLD)
    -o <file>               Save report output to file
    --json                  Print valid structured JSON to stdout
    -h, --help              Show this help message

  Automation & Guardrail Options:
    --since-last-run        Analyze only newly appended lines (tracks inode + line offset)
    --state-file <path>     Path to incremental state file (default: $DEFAULT_STATE_FILE)
    --allowlist <file>      Trusted IP allowlist file (excluded from alerts & remediation)
    --webhook <url>         Discord/Slack webhook URL for JSON threat alerts
    --cooldown <sec>        Minimum seconds before re-alerting the same IP (default: $DEFAULT_COOLDOWN)
    --alert-state <path>    Path to alert cooldown state file (default: $DEFAULT_ALERT_STATE)
    --alert-dry-run         Generate/print webhook JSON payloads without network requests
    --remediate <nginx|ufw> Generate idempotent block rules (dry-run by default)
    --remediate-out <file>  Write/update idempotent block rules in file (no duplicates)
    --apply                 Apply live remediation (requires root; validates Nginx with nginx -t)

EXAMPLES:
    $0 -f tests/fixtures/sample_access.log
    $0 -f tests/fixtures/sample_access.log.gz --json
    $0 -f sample.log --since-last-run --state-file /tmp/sentinel.state
    $0 -f sample.log --allowlist allowlist.example.txt --alert-dry-run
    $0 -f sample.log --remediate nginx --remediate-out /tmp/blocklist.conf
USAGE
}

# ---------- CLI Argument Parsing ----------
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
            --json)
                JSON_MODE=1; shift ;;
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
            --alert-state)
                [[ $# -ge 2 && -n "$2" ]] || die "Option --alert-state requires a value."
                ALERT_STATE_FILE="$2"; shift 2 ;;
            --alert-state=*)
                ALERT_STATE_FILE="${1#--alert-state=}"
                [[ -n "$ALERT_STATE_FILE" ]] || die "Option --alert-state requires a value."
                shift ;;
            --alert-dry-run)
                ALERT_DRY_RUN=1; shift ;;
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
            -h|--help)
                usage; exit 0 ;;
            --)
                shift
                [[ $# -eq 0 ]] || die "Unexpected argument: $1" ;;
            -*)
                die "Unknown option: $1" ;;
            *)
                die "Unexpected argument: $1" ;;
        esac
    done
}

# ---------- Input Validation ----------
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

# ---------- Log Loading & Cleaning ----------
# Count lines accurately even when the final line lacks a trailing newline
count_lines() {
    awk 'END {print NR}' "$1"
}

# Detect whether the input file is gzip-compressed (by extension or magic bytes)
is_gzip_file() {
    local file="$1"
    if [[ "$file" == *.gz ]]; then
        return 0
    fi
    if [[ -s "$file" ]] && command -v gzip >/dev/null 2>&1 && gzip -t "$file" 2>/dev/null; then
        return 0
    fi
    return 1
}

# Resolve plain-text source (decompressing .gz if necessary)
prepare_plain_source() {
    PLAIN_SOURCE="$LOG_FILE"
    if is_gzip_file "$LOG_FILE"; then
        if ! command -v gzip >/dev/null 2>&1; then
            die "gzip command not found; cannot read compressed log: $LOG_FILE"
        fi
        RAW_LOG=$(mktemp) || die "Could not create temporary file."
        if ! gzip -dc "$LOG_FILE" > "$RAW_LOG" 2>/dev/null; then
            die "Failed to decompress gzip log file: $LOG_FILE"
        fi
        PLAIN_SOURCE="$RAW_LOG"
    fi
}

# Filter valid Nginx combined/common log entries from either full log or incremental slice.
prepare_valid_log() {
    local source_file="$PLAIN_SOURCE"

    if [[ "$SINCE_LAST_RUN" -eq 1 ]]; then
        SLICE_LOG=$(mktemp) || die "Could not create temporary file."
        tail -n +"$START_LINE" "$PLAIN_SOURCE" > "$SLICE_LOG"
        source_file="$SLICE_LOG"
        TOTAL_LINES=$(count_lines "$SLICE_LOG")
        PROCESSED_END_LINE=$(( START_LINE + TOTAL_LINES - 1 ))
    else
        TOTAL_LINES=$(count_lines "$source_file")
        if [[ "$TOTAL_LINES" -eq 0 ]]; then
            die "Log file is empty: $LOG_FILE"
        fi
    fi

    VALID_LOG=$(mktemp) || die "Could not create temporary file."
    awk -F'"' 'NF >= 3 { split($3, s, " "); if (s[1] ~ /^[0-9][0-9][0-9]$/) print }' \
        "$source_file" > "$VALID_LOG"

    VALID_LINES=$(count_lines "$VALID_LOG")
    if [[ "$VALID_LINES" -eq 0 && "$SINCE_LAST_RUN" -eq 0 ]]; then
        die "No valid Nginx log entries found in $LOG_FILE."
    fi
}

# ---------- Field Extractors & Helpers ----------
section() {
    echo
    echo "=== $1 ==="
}

# SIGPIPE-safe top-N ranker (limits inside awk instead of piping into head)
rank() {
    sort | uniq -c | sort -rn \
        | awk -v limit="$TOP_N" '
            NR <= limit {
                c = $1
                $1 = ""
                sub(/^ /, "")
                printf "  %6d  %s\n", c, $0
            }'
}

get_ips()     { awk '{print $1}' "$VALID_LOG"; }
get_paths()   { awk -F'"' '{split($2, r, " "); print r[2]}' "$VALID_LOG"; }
get_methods() { awk -F'"' '{split($2, r, " "); print r[1]}' "$VALID_LOG"; }
get_status()  { awk -F'"' '{split($3, s, " "); print s[1]}' "$VALID_LOG"; }
get_agents()  { awk -F'"' '$6 != "" {print $6}' "$VALID_LOG"; }

# ---------- Security Detection Engine ----------
_record_flag() {
    local ip="$1"
    local reason="$2"
    local count="$3"

    if [[ -n "${FLAGGED_REASONS[$ip]+x}" ]]; then
        FLAGGED_REASONS["$ip"]="${FLAGGED_REASONS[$ip]}, ${reason}(${count})"
        FLAGGED_HITS["$ip"]=$(( FLAGGED_HITS["$ip"] + count ))
    else
        FLAGGED_REASONS["$ip"]="${reason}(${count})"
        FLAGGED_HITS["$ip"]="$count"
    fi
}

collect_security_findings() {
    FLAGGED_4XX=()
    FLAGGED_ATTACK=()
    FLAGGED_SCANNER=()
    FLAGGED_REASONS=()
    FLAGGED_HITS=()
    ALL_FLAGGED_IPS=()
    ACTIONABLE_IPS=()
    ALLOWLIST_SKIPPED_IPS=()

    [[ "$VALID_LINES" -eq 0 ]] && return 0

    local count ip

    # 1. IPs with >= THRESHOLD client errors (4xx)
    while read -r count ip; do
        [[ -z "$ip" ]] && continue
        FLAGGED_4XX["$ip"]="$count"
        _record_flag "$ip" "4xx_errors" "$count"
    done < <(
        awk -F'"' '{split($3, s, " "); if (s[1] ~ /^4/) {split($1, a, " "); print a[1]}}' "$VALID_LOG" \
            | sort | uniq -c | sort -rn \
            | awk -v t="$THRESHOLD" '$1 >= t {print $1, $2}'
    )

    # 2. Requests matching web attack patterns
    while read -r count ip; do
        [[ -z "$ip" ]] && continue
        FLAGGED_ATTACK["$ip"]="$count"
        _record_flag "$ip" "attack_pattern" "$count"
    done < <(
        { grep -Ei "$ATTACK_PATTERN" "$VALID_LOG" || true; } \
            | awk '{print $1}' | sort | uniq -c | sort -rn \
            | awk '{print $1, $2}'
    )

    # 3. Known scanner User-Agents
    while read -r count ip; do
        [[ -z "$ip" ]] && continue
        FLAGGED_SCANNER["$ip"]="$count"
        _record_flag "$ip" "scanner_ua" "$count"
    done < <(
        awk -F'"' -v p="$SCANNER_PATTERN" 'tolower($6) ~ p {split($1, a, " "); print a[1]}' "$VALID_LOG" \
            | sort | uniq -c | sort -rn \
            | awk '{print $1, $2}'
    )

    if [[ "${#FLAGGED_REASONS[@]}" -eq 0 ]]; then
        return 0
    fi

    while IFS= read -r ip; do
        [[ -z "$ip" ]] && continue
        ALL_FLAGGED_IPS+=("$ip")
        if allowlist_contains "$ip"; then
            ALLOWLIST_SKIPPED_IPS+=("$ip")
        else
            ACTIONABLE_IPS+=("$ip")
        fi
    done < <(printf '%s\n' "${!FLAGGED_REASONS[@]}" | sort)
}

# ---------- Text Report Renderers ----------
report_summary() {
    local unique_ips first last mb
    unique_ips=$(get_ips | sort -u | awk 'END {print NR}')
    first=$(head -n 1 "$VALID_LOG" | awk '{print substr($4, 2) " " substr($5, 1, length($5) - 1)}')
    last=$(tail -n 1 "$VALID_LOG" | awk '{print substr($4, 2) " " substr($5, 1, length($5) - 1)}')
    mb=$(awk -F'"' '{split($3, s, " "); if (s[2] ~ /^[0-9]+$/) sum += s[2]} END {printf "%.2f", sum / 1048576}' "$VALID_LOG")

    section "SUMMARY"
    printf "  %-22s %s\n" "Valid requests:"     "$VALID_LINES"
    printf "  %-22s %s\n" "Skipped lines:"      "$((TOTAL_LINES - VALID_LINES))"
    printf "  %-22s %s\n" "Unique IPs:"         "$unique_ips"
    printf "  %-22s %s MB\n" "Data sent:"       "$mb"
    printf "  %-22s %s\n" "First request:"      "$first"
    printf "  %-22s %s\n" "Last request:"       "$last"
    printf "  %-22s %s\n" "Actionable threats:" "${#ACTIONABLE_IPS[@]}"
}

report_top_ips() {
    section "TOP $TOP_N IP ADDRESSES"
    get_ips | rank
}

report_top_paths() {
    section "TOP $TOP_N REQUESTED PATHS"
    get_paths | rank
}

report_methods() {
    section "HTTP METHODS"
    get_methods | rank
}

report_status() {
    section "STATUS CODE CLASSES"
    get_status | awk -v total="$VALID_LINES" '
        {n[substr($1, 1, 1) "xx"]++}
        END {for (k in n) printf "  %-6s %6d  (%.1f%%)\n", k, n[k], n[k] * 100 / total}' | sort

    section "TOP $TOP_N STATUS CODES"
    get_status | sort | uniq -c | sort -rn | awk -v limit="$TOP_N" '
        BEGIN {
            d[200]="OK"; d[201]="Created"; d[204]="No Content";
            d[301]="Moved Permanently"; d[302]="Found"; d[304]="Not Modified";
            d[400]="Bad Request"; d[401]="Unauthorized"; d[403]="Forbidden";
            d[404]="Not Found"; d[405]="Method Not Allowed"; d[429]="Too Many Requests";
            d[500]="Internal Server Error"; d[502]="Bad Gateway";
            d[503]="Service Unavailable"; d[504]="Gateway Timeout"
        }
        NR <= limit {printf "  %6d  %s  %s\n", $1, $2, ($2 in d) ? d[$2] : ""}'
}

report_agents() {
    section "TOP $TOP_N USER AGENTS"
    if ! awk -F'"' '$6 != "" {found=1; exit} END {exit !found}' "$VALID_LOG"; then
        echo "  Not available (log is not in combined format)."
    else
        get_agents | rank
    fi
}

report_hourly() {
    section "REQUESTS PER HOUR"
    awk '{print substr($4, 14, 2)}' "$VALID_LOG" | sort | uniq -c | awk '
        {h[NR] = $2; c[NR] = $1; if ($1 > max) max = $1}
        END {
            for (i = 1; i <= NR; i++) {
                bar = ""
                for (j = 0; j < int(c[i] * 30 / max); j++) bar = bar "#"
                printf "  %s:00  %5d  %s\n", h[i], c[i], bar
            }
        }'
}

report_security() {
    section "SECURITY FINDINGS"

    echo "[1] IPs with >= $THRESHOLD client errors (4xx):"
    local flagged
    flagged=$(awk -F'"' '{split($3, s, " "); if (s[1] ~ /^4/) {split($1, a, " "); print a[1]}}' "$VALID_LOG" \
        | sort | uniq -c | sort -rn \
        | awk -v t="$THRESHOLD" '$1 >= t {printf "  [!] %-16s %d errors\n", $2, $1}')
    if [[ -z "$flagged" ]]; then
        echo "  None."
    else
        echo "$flagged"
    fi

    echo
    echo "[2] Requests matching attack patterns (traversal, SQLi, XSS, admin probes):"
    local hits
    hits=$(grep -Eic "$ATTACK_PATTERN" "$VALID_LOG" || true)
    if [[ "$hits" -eq 0 ]]; then
        echo "  None."
    else
        echo "  $hits suspicious request(s). Top sources:"
        grep -Ei "$ATTACK_PATTERN" "$VALID_LOG" | awk '{print $1}' | rank
    fi

    echo
    echo "[3] Known scanner tools in User-Agent:"
    local tools
    tools=$(awk -F'"' -v p="$SCANNER_PATTERN" 'tolower($6) ~ p {split($1, a, " "); print a[1] "  " $6}' "$VALID_LOG")
    if [[ -z "$tools" ]]; then
        echo "  None."
    else
        echo "$tools" | rank
    fi
}

generate_text_report() {
    echo "NGINX SENTINEL ANALYSIS REPORT (v$VERSION)"
    echo "File:      $LOG_FILE"
    echo "Generated: $(date '+%Y-%m-%d %H:%M:%S')"
    if [[ -n "${STATE_NOTE:-}" ]]; then
        echo "State:     $STATE_NOTE"
    fi
    report_summary
    report_top_ips
    report_top_paths
    report_methods
    report_status
    report_agents
    report_hourly
    report_security
    if [[ -n "${ALLOWLIST_FILE:-}" ]]; then
        report_allowlist_summary
    fi
    if [[ "${ALERT_DRY_RUN:-0}" -eq 1 || -n "${WEBHOOK_URL:-}" ]]; then
        report_webhook_alerts
    fi
    if [[ -n "${REMEDIATE_MODE:-}" ]]; then
        report_remediation
    fi
}

generate_empty_incremental_text() {
    local message="$1"
    echo "NGINX SENTINEL ANALYSIS REPORT (v$VERSION)"
    echo "File:      $LOG_FILE"
    echo "Generated: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "State:     $STATE_NOTE"
    echo
    echo "$message"
}

emit_output() {
    local text_fn="${1:-generate_text_report}"
    shift || true

    if [[ "$JSON_MODE" -eq 1 ]]; then
        if [[ -n "$OUTPUT_FILE" ]]; then
            json_emit_report | tee "$OUTPUT_FILE" || die "Could not write to $OUTPUT_FILE"
        else
            json_emit_report
        fi
    else
        if [[ -n "$OUTPUT_FILE" ]]; then
            "$text_fn" "$@" | tee "$OUTPUT_FILE" || die "Could not write to $OUTPUT_FILE"
            echo
            echo "Report saved to: $OUTPUT_FILE"
        else
            "$text_fn" "$@"
        fi
    fi
}

# ---------- Main ----------
main() {
    parse_args "$@"
    validate_inputs
    prepare_plain_source
    allowlist_load "$ALLOWLIST_FILE"

    if [[ "$SINCE_LAST_RUN" -eq 1 ]]; then
        state_plan_incremental "$LOG_FILE" "$PLAIN_SOURCE" "$STATE_FILE"

        if [[ "$NEW_LINE_COUNT" -eq 0 ]]; then
            TOTAL_LINES=0
            VALID_LINES=0
            alert_process
            remediate_process
            emit_output generate_empty_incremental_text \
                "No new log entries to analyze (0 new lines)."
            if [[ "$SAVED_INODE" != "$CURRENT_INODE" || "$SAVED_LAST_LINE" != "$CURRENT_LINES" ]]; then
                state_save "$STATE_FILE" "$CURRENT_INODE" "$CURRENT_LINES" "$LOG_FILE"
            fi
            return 0
        fi
    fi

    prepare_valid_log

    if [[ "$SINCE_LAST_RUN" -eq 1 && "$VALID_LINES" -eq 0 ]]; then
        alert_process
        remediate_process
        emit_output generate_empty_incremental_text \
            "0 valid Nginx log entries found in new lines ($TOTAL_LINES skipped line(s))."
        state_save "$STATE_FILE" "$CURRENT_INODE" "$PROCESSED_END_LINE" "$LOG_FILE"
        return 0
    fi

    collect_security_findings
    alert_process
    remediate_process

    emit_output generate_text_report

    if [[ "$SINCE_LAST_RUN" -eq 1 ]]; then
        state_save "$STATE_FILE" "$CURRENT_INODE" "$PROCESSED_END_LINE" "$LOG_FILE"
    fi
}

main "$@"
