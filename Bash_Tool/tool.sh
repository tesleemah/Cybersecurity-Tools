#!/usr/bin/env bash
# =============================================================================
# tool.sh - Nginx Access Log Analyzer
#
# Reads an Nginx access log (default "combined" format) and reports:
#   - traffic summary (requests, unique IPs, bandwidth, time range)
#   - top IPs, requested paths, status codes and user agents
#   - traffic per hour
#   - security findings (scanners, attack patterns, brute-force-like errors)
#
# Combined log line example:
#   203.0.113.5 - - [01/Dec/2026:10:01:01 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
# =============================================================================

VERSION="1.0"

# ---------- Default settings ----------
DEFAULT_LOG="/var/log/nginx/access.log"
LOG_FILE=""        # log file to analyze
TOP_N=5            # how many entries to show in each "top" list
THRESHOLD=5        # client errors (4xx) from one IP before it is flagged
OUTPUT_FILE=""     # optional file to save the report to

# Patterns used by the security checks (case-insensitive, extended regex)
ATTACK_PATTERN='(\.\./|%2e%2e|/etc/passwd|/etc/shadow|wp-login|wp-admin|xmlrpc\.php|\.env|\.git/|phpmyadmin|union[+ ]+select|union%20select|%27|<script|cmd\.exe|/bin/(ba)?sh)'
SCANNER_PATTERN='(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|hydra|zgrab)'

# ---------- Help / usage ----------
usage() {
    cat << USAGE
Nginx Log Analyzer v$VERSION

USAGE:
    $0 [-f <logfile>] [-n <top>] [-t <threshold>] [-o <report.txt>]

OPTIONS:
    -f  Nginx access log to analyze (default: $DEFAULT_LOG)
    -n  Number of entries in each top list (default: $TOP_N)
    -t  4xx errors from one IP before it is flagged (default: $THRESHOLD)
    -o  Also save the report to this file
    -h  Show this help message

EXAMPLES:
    $0 -f sample_access.log
    $0 -f /var/log/nginx/access.log -n 10 -t 3 -o report.txt
    sudo $0                      # uses the default log path
USAGE
}

# ---------- Error helper ----------
die() {
    echo "[ERROR] $1" >&2
    echo "Use -h for help." >&2
    exit 1
}

# ---------- Parse command-line options ----------
while getopts ":f:n:t:o:h" opt; do
    case "$opt" in
        f) LOG_FILE="$OPTARG" ;;
        n) TOP_N="$OPTARG" ;;
        t) THRESHOLD="$OPTARG" ;;
        o) OUTPUT_FILE="$OPTARG" ;;
        h) usage; exit 0 ;;
        :) die "Option -$OPTARG requires a value." ;;
        \?) die "Unknown option: -$OPTARG" ;;
    esac
done

# ---------- Validate input ----------
[ -z "$LOG_FILE" ] && LOG_FILE="$DEFAULT_LOG"
[ ! -e "$LOG_FILE" ] && die "File not found: $LOG_FILE"
[ ! -f "$LOG_FILE" ] && die "Not a regular file: $LOG_FILE"
[ ! -r "$LOG_FILE" ] && die "Cannot read $LOG_FILE (try running with sudo)."
[ ! -s "$LOG_FILE" ] && die "Log file is empty: $LOG_FILE"
[[ "$TOP_N" =~ ^[1-9][0-9]*$ ]]     || die "-n must be a positive whole number."
[[ "$THRESHOLD" =~ ^[1-9][0-9]*$ ]] || die "-t must be a positive whole number."

# ---------- Prepare a cleaned copy of the log ----------
# Keep only lines that look like real log entries (a quoted request followed by
# a 3-digit status code). Corrupted lines are counted and skipped.
VALID_LOG=$(mktemp) || die "Could not create a temporary file."
trap 'rm -f "$VALID_LOG"' EXIT      # always clean up the temp file

awk -F'"' 'NF >= 3 { split($3, s, " "); if (s[1] ~ /^[0-9][0-9][0-9]$/) print }' \
    "$LOG_FILE" > "$VALID_LOG"

TOTAL_LINES=$(wc -l < "$LOG_FILE")
VALID_LINES=$(wc -l < "$VALID_LOG")
[ "$VALID_LINES" -eq 0 ] && die "No valid Nginx log entries found in $LOG_FILE."

# ---------- Helper functions ----------

# Print a section heading
section() { echo; echo "=== $1 ==="; }

# Read values on stdin; print the TOP_N most common as "  count  value"
rank() {
    sort | uniq -c | sort -rn | head -n "$TOP_N" \
        | awk '{c=$1; $1=""; sub(/^ /, ""); printf "  %6d  %s\n", c, $0}'
}

# Field extractors (each reads the cleaned log and prints one value per line)
get_ips()      { awk '{print $1}' "$VALID_LOG"; }
get_paths()    { awk -F'"' '{split($2, r, " "); print r[2]}' "$VALID_LOG"; }
get_methods()  { awk -F'"' '{split($2, r, " "); print r[1]}' "$VALID_LOG"; }
get_status()   { awk -F'"' '{split($3, s, " "); print s[1]}' "$VALID_LOG"; }
get_agents()   { awk -F'"' '$6 != "" {print $6}' "$VALID_LOG"; }

# ---------- Report sections ----------

report_summary() {
    local unique_ips first last mb
    unique_ips=$(get_ips | sort -u | wc -l)
    first=$(head -n 1 "$VALID_LOG" | awk '{print substr($4, 2) " " substr($5, 1, length($5) - 1)}')
    last=$(tail -n 1 "$VALID_LOG"  | awk '{print substr($4, 2) " " substr($5, 1, length($5) - 1)}')
    # Sum the bytes-sent column and convert to MB
    mb=$(awk -F'"' '{split($3, s, " "); if (s[2] ~ /^[0-9]+$/) sum += s[2]} END {printf "%.2f", sum / 1048576}' "$VALID_LOG")

    section "SUMMARY"
    printf "  %-22s %s\n" "Valid requests:"   "$VALID_LINES"
    printf "  %-22s %s\n" "Skipped lines:"    "$((TOTAL_LINES - VALID_LINES))"
    printf "  %-22s %s\n" "Unique IPs:"       "$unique_ips"
    printf "  %-22s %s MB\n" "Data sent:"     "$mb"
    printf "  %-22s %s\n" "First request:"    "$first"
    printf "  %-22s %s\n" "Last request:"     "$last"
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
    get_status | sort | uniq -c | sort -rn | head -n "$TOP_N" | awk '
        BEGIN {
            d[200]="OK"; d[301]="Moved Permanently"; d[302]="Found"; d[304]="Not Modified";
            d[400]="Bad Request"; d[401]="Unauthorized"; d[403]="Forbidden"; d[404]="Not Found";
            d[405]="Method Not Allowed"; d[429]="Too Many Requests";
            d[500]="Internal Server Error"; d[502]="Bad Gateway"; d[503]="Service Unavailable"
        }
        {printf "  %6d  %s  %s\n", $1, $2, ($2 in d) ? d[$2] : ""}'
}

report_agents() {
    section "TOP $TOP_N USER AGENTS"
    if [ -z "$(get_agents | head -n 1)" ]; then
        echo "  Not available (log is not in combined format)."
    else
        get_agents | rank
    fi
}

report_hourly() {
    section "REQUESTS PER HOUR"
    # $4 looks like [01/Dec/2026:10:01:01 -> characters 14-15 are the hour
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

    # 1. IPs generating many client errors (scanning / brute forcing)
    echo "[1] IPs with >= $THRESHOLD client errors (4xx):"
    local flagged
    flagged=$(awk -F'"' '{split($3, s, " "); if (s[1] ~ /^4/) {split($1, a, " "); print a[1]}}' "$VALID_LOG" \
        | sort | uniq -c | sort -rn \
        | awk -v t="$THRESHOLD" '$1 >= t {printf "  [!] %-16s %d errors\n", $2, $1}')
    [ -z "$flagged" ] && echo "  None." || echo "$flagged"

    # 2. Requests containing known attack patterns
    echo
    echo "[2] Requests matching attack patterns (traversal, SQLi, XSS, admin probes):"
    local hits
    hits=$(grep -Ei "$ATTACK_PATTERN" "$VALID_LOG" | wc -l)
    if [ "$hits" -eq 0 ]; then
        echo "  None."
    else
        echo "  $hits suspicious request(s). Top sources:"
        grep -Ei "$ATTACK_PATTERN" "$VALID_LOG" | awk '{print $1}' | rank
    fi

    # 3. Known scanner / attack tool user agents
    echo
    echo "[3] Known scanner tools in User-Agent:"
    local tools
    tools=$(awk -F'"' -v p="$SCANNER_PATTERN" 'tolower($6) ~ p {split($1, a, " "); print a[1] "  " $6}' "$VALID_LOG")
    if [ -z "$tools" ]; then
        echo "  None."
    else
        echo "$tools" | rank
    fi
}

generate_report() {
    echo "NGINX LOG ANALYSIS REPORT"
    echo "File:      $LOG_FILE"
    echo "Generated: $(date '+%Y-%m-%d %H:%M:%S')"
    report_summary
    report_top_ips
    report_top_paths
    report_methods
    report_status
    report_agents
    report_hourly
    report_security
}

# ---------- Main ----------
if [ -n "$OUTPUT_FILE" ]; then
    generate_report | tee "$OUTPUT_FILE" || die "Could not write to $OUTPUT_FILE"
    echo
    echo "Report saved to: $OUTPUT_FILE"
else
    generate_report
fi
