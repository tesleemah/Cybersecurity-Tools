# shellcheck shell=bash
# =============================================================================
# lib/report.sh - Core log parsing helpers and report generators
#
# Sourced by tool.sh. Expects LOG_FILE, VALID_LOG, TOTAL_LINES, VALID_LINES,
# TOP_N, THRESHOLD, ATTACK_PATTERN, and SCANNER_PATTERN to be set by caller.
# =============================================================================

# Print a formatted section heading
section() {
    echo
    echo "=== $1 ==="
}

# Read values on stdin and print the TOP_N most common as "  count  value".
# Filtering the limit inside awk (instead of piping into head) avoids SIGPIPE
# exit status 141 from sort under `set -o pipefail`.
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

# Field extractors (each reads the cleaned log and prints one value per line)
get_ips()     { awk '{print $1}' "$VALID_LOG"; }
get_paths()   { awk -F'"' '{split($2, r, " "); print r[2]}' "$VALID_LOG"; }
get_methods() { awk -F'"' '{split($2, r, " "); print r[1]}' "$VALID_LOG"; }
get_status()  { awk -F'"' '{split($3, s, " "); print s[1]}' "$VALID_LOG"; }
get_agents()  { awk -F'"' '$6 != "" {print $6}' "$VALID_LOG"; }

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
    # Apply TOP_N inside awk to stay SIGPIPE-safe under pipefail
    get_status | sort | uniq -c | sort -rn | awk -v limit="$TOP_N" '
        BEGIN {
            d[200]="OK"; d[301]="Moved Permanently"; d[302]="Found"; d[304]="Not Modified";
            d[400]="Bad Request"; d[401]="Unauthorized"; d[403]="Forbidden"; d[404]="Not Found";
            d[405]="Method Not Allowed"; d[429]="Too Many Requests";
            d[500]="Internal Server Error"; d[502]="Bad Gateway"; d[503]="Service Unavailable"
        }
        NR <= limit {printf "  %6d  %s  %s\n", $1, $2, ($2 in d) ? d[$2] : ""}'
}

report_agents() {
    section "TOP $TOP_N USER AGENTS"
    # Read file directly with awk so early exit cannot cause SIGPIPE
    if ! awk -F'"' '$6 != "" {found=1; exit} END {exit !found}' "$VALID_LOG"; then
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
    if [[ -z "$flagged" ]]; then
        echo "  None."
    else
        echo "$flagged"
    fi

    # 2. Requests containing known attack patterns
    echo
    echo "[2] Requests matching attack patterns (traversal, SQLi, XSS, admin probes):"
    local hits
    # grep -c exits 1 on zero matches; guard with || true under set -e
    hits=$(grep -Eic "$ATTACK_PATTERN" "$VALID_LOG" || true)
    if [[ "$hits" -eq 0 ]]; then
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
    if [[ -z "$tools" ]]; then
        echo "  None."
    else
        echo "$tools" | rank
    fi
}

generate_report() {
    echo "NGINX LOG ANALYSIS REPORT"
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

generate_empty_incremental_report() {
    local message="$1"
    echo "NGINX LOG ANALYSIS REPORT"
    echo "File:      $LOG_FILE"
    echo "Generated: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "State:     $STATE_NOTE"
    echo
    echo "$message"
}
