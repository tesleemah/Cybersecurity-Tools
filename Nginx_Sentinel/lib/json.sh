# shellcheck shell=bash
# =============================================================================
# lib/json.sh - Pure Bash/awk RFC 8259 JSON escaping & report serializer
#
# Zero Python or jq dependency: safely escapes quotes, backslashes, and all
# ASCII control characters (0x01-0x1F) using ENVIRON to avoid awk `-v`
# backslash-interpretation pitfalls.
# =============================================================================

# Escape an arbitrary string for safe inclusion inside JSON double quotes.
json_escape() {
    local raw="${1-}"
    JSON_RAW="$raw" awk '
        BEGIN {
            s = ENVIRON["JSON_RAW"]
            # Build lookup map for ASCII control chars 0x01..0x1F
            for (i = 1; i < 32; i++) {
                ch = sprintf("%c", i)
                if (i == 8)       esc[ch] = "\\b"
                else if (i == 9)  esc[ch] = "\\t"
                else if (i == 10) esc[ch] = "\\n"
                else if (i == 12) esc[ch] = "\\f"
                else if (i == 13) esc[ch] = "\\r"
                else              esc[ch] = sprintf("\\u%04x", i)
            }
            out = ""
            n = length(s)
            for (i = 1; i <= n; i++) {
                c = substr(s, i, 1)
                if (c == "\\")      out = out "\\\\"
                else if (c == "\"") out = out "\\\""
                else if (c in esc)  out = out esc[c]
                else                out = out c
            }
            printf "%s", out
        }
    '
}

# Print a JSON double-quoted string literal.
json_quote() {
    printf '"%s"' "$(json_escape "${1-}")"
}

# Print a JSON boolean from 0/1 flag.
json_bool() {
    if [[ "${1:-0}" -eq 1 ]]; then
        printf 'true'
    else
        printf 'false'
    fi
}

# Print a JSON array of strings from positional arguments.
json_string_array() {
    local first=1 item
    printf '['
    for item in "$@"; do
        if [[ "$first" -eq 0 ]]; then
            printf ','
        fi
        json_quote "$item"
        first=0
    done
    printf ']'
}

# Convert lines of "<count> <value...>" on stdin (e.g. from `sort | uniq -c | sort -rn`)
# into a JSON array of {"<key_name>": "...", "count": N} capped at limit.
# SIGPIPE-safe: applies limit inside awk instead of piping into `head`.
json_ranked_objects() {
    local key_name="$1"
    local limit="$2"

    JSON_KEY="$key_name" awk -v limit="$limit" '
        function jesc(s,    out, i, n, c) {
            out = ""
            n = length(s)
            for (i = 1; i <= n; i++) {
                c = substr(s, i, 1)
                if (c == "\\")      out = out "\\\\"
                else if (c == "\"") out = out "\\\""
                else if (c in esc)  out = out esc[c]
                else                out = out c
            }
            return out
        }
        BEGIN {
            key = ENVIRON["JSON_KEY"]
            for (i = 1; i < 32; i++) {
                ch = sprintf("%c", i)
                if (i == 8)       esc[ch] = "\\b"
                else if (i == 9)  esc[ch] = "\\t"
                else if (i == 10) esc[ch] = "\\n"
                else if (i == 12) esc[ch] = "\\f"
                else if (i == 13) esc[ch] = "\\r"
                else              esc[ch] = sprintf("\\u%04x", i)
            }
            printf "["
            emitted = 0
        }
        {
            if (limit > 0 && emitted >= limit) next
            count = $1 + 0
            $1 = ""
            sub(/^ /, "")
            if (emitted > 0) printf ","
            printf "{\"%s\":\"%s\",\"count\":%d}", jesc(key), jesc($0), count
            emitted++
        }
        END {
            printf "]"
        }
    '
}

# Serialize status code classes from VALID_LOG into JSON array:
# [{"class":"2xx","count":86,"percent":64.2}, ...]
json_status_classes() {
    if [[ "${VALID_LINES:-0}" -eq 0 ]]; then
        printf '[]'
        return 0
    fi
    get_status | awk -v total="$VALID_LINES" '
        { n[substr($1, 1, 1) "xx"]++ }
        END {
            for (k in n) printf "%s %d %.1f\n", k, n[k], (n[k] * 100 / total)
        }
    ' | sort | awk '
        BEGIN { printf "["; first = 1 }
        {
            if (!first) printf ","
            printf "{\"class\":\"%s\",\"count\":%d,\"percent\":%s}", $1, $2 + 0, $3
            first = 0
        }
        END { printf "]" }
    '
}

# Serialize top status codes from VALID_LOG into JSON array:
# [{"code":200,"description":"OK","count":86}, ...]
json_top_status_codes() {
    if [[ "${VALID_LINES:-0}" -eq 0 ]]; then
        printf '[]'
        return 0
    fi
    get_status | sort | uniq -c | sort -rn | awk -v limit="$TOP_N" '
        BEGIN {
            d[200]="OK"; d[201]="Created"; d[204]="No Content";
            d[301]="Moved Permanently"; d[302]="Found"; d[304]="Not Modified";
            d[400]="Bad Request"; d[401]="Unauthorized"; d[403]="Forbidden";
            d[404]="Not Found"; d[405]="Method Not Allowed"; d[429]="Too Many Requests";
            d[500]="Internal Server Error"; d[502]="Bad Gateway";
            d[503]="Service Unavailable"; d[504]="Gateway Timeout";
            printf "["
            emitted = 0
        }
        {
            if (emitted >= limit) next
            cnt = $1 + 0
            code = $2 + 0
            desc = ($2 in d) ? d[$2] : "Unknown"
            if (emitted > 0) printf ","
            printf "{\"code\":%d,\"description\":\"%s\",\"count\":%d}", code, desc, cnt
            emitted++
        }
        END { printf "]" }
    '
}

# Serialize hourly request counts from VALID_LOG into JSON array:
# [{"hour":"03:00","count":10}, ...]
json_hourly_requests() {
    if [[ "${VALID_LINES:-0}" -eq 0 ]]; then
        printf '[]'
        return 0
    fi
    awk '{print substr($4, 14, 2)}' "$VALID_LOG" | sort | uniq -c | awk '
        BEGIN { printf "["; first = 1 }
        {
            if (!first) printf ","
            printf "{\"hour\":\"%s:00\",\"count\":%d}", $2, $1 + 0
            first = 0
        }
        END { printf "]" }
    '
}

# Serialize known scanner User-Agent matches from VALID_LOG:
# [{"ip":"198.51.100.23","user_agent":"sqlmap/...","count":4}, ...]
json_scanner_agents() {
    if [[ "${VALID_LINES:-0}" -eq 0 ]]; then
        printf '[]'
        return 0
    fi
    awk -F'"' -v p="$SCANNER_PATTERN" '
        tolower($6) ~ p {
            split($1, a, " ")
            print a[1] "\t" $6
        }
    ' "$VALID_LOG" | sort | uniq -c | sort -rn | awk -v limit="$TOP_N" '
        function jesc(s,    out, i, n, c) {
            out = ""
            n = length(s)
            for (i = 1; i <= n; i++) {
                c = substr(s, i, 1)
                if (c == "\\")      out = out "\\\\"
                else if (c == "\"") out = out "\\\""
                else if (c in esc)  out = out esc[c]
                else                out = out c
            }
            return out
        }
        BEGIN {
            for (i = 1; i < 32; i++) {
                ch = sprintf("%c", i)
                if (i == 8)       esc[ch] = "\\b"
                else if (i == 9)  esc[ch] = "\\t"
                else if (i == 10) esc[ch] = "\\n"
                else if (i == 12) esc[ch] = "\\f"
                else if (i == 13) esc[ch] = "\\r"
                else              esc[ch] = sprintf("\\u%04x", i)
            }
            printf "["
            emitted = 0
        }
        {
            if (emitted >= limit) next
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sp = index(line, " ")
            cnt = substr(line, 1, sp - 1) + 0
            rest = substr(line, sp + 1)
            tb = index(rest, "\t")
            ip = substr(rest, 1, tb - 1)
            ua = substr(rest, tb + 1)
            if (emitted > 0) printf ","
            printf "{\"ip\":\"%s\",\"user_agent\":\"%s\",\"count\":%d}", jesc(ip), jesc(ua), cnt
            emitted++
        }
        END { printf "]" }
    '
}

# Serialize unified flagged_ips array for CLI/GUI threat triage.
json_flagged_ips() {
    local first=1 ip c4 ca cs hits reason_text is_al
    local -a reasons=()

    printf '['
    for ip in "${ALL_FLAGGED_IPS[@]}"; do
        c4="${FLAGGED_4XX[$ip]:-0}"
        ca="${FLAGGED_ATTACK[$ip]:-0}"
        cs="${FLAGGED_SCANNER[$ip]:-0}"
        hits="${FLAGGED_HITS[$ip]:-0}"
        reason_text="${FLAGGED_REASONS[$ip]:-}"

        reasons=()
        (( c4 > 0 )) && reasons+=("4xx_errors(${c4})")
        (( ca > 0 )) && reasons+=("attack_pattern(${ca})")
        (( cs > 0 )) && reasons+=("scanner_ua(${cs})")

        is_al=0
        if [[ -n "${ALLOWLIST_IPS[$ip]+x}" ]]; then
            is_al=1
        fi

        if [[ "$first" -eq 0 ]]; then
            printf ','
        fi
        printf '{"ip":%s,"hits":%d,"fourxx_errors":%d,"attack_hits":%d,"scanner_hits":%d,"reasons":%s,"reason_text":%s,"allowlisted":%s}' \
            "$(json_quote "$ip")" \
            "$hits" \
            "$c4" \
            "$ca" \
            "$cs" \
            "$(json_string_array "${reasons[@]}")" \
            "$(json_quote "$reason_text")" \
            "$(json_bool "$is_al")"
        first=0
    done
    printf ']'
}

# Emit the full Nginx Sentinel JSON contract to stdout.
json_emit_report() {
    local generated_at skipped_lines
    local unique_ips=0 data_bytes=0 data_mb="0.00" first_req="" last_req=""
    local attack_total=0

    generated_at="$(date '+%Y-%m-%dT%H:%M:%S%z')"
    skipped_lines=$(( TOTAL_LINES - VALID_LINES ))

    if [[ "$VALID_LINES" -gt 0 ]]; then
        unique_ips="$(get_ips | sort -u | awk 'END {print NR}')"
        first_req="$(head -n 1 "$VALID_LOG" | awk '{print substr($4, 2) " " substr($5, 1, length($5) - 1)}')"
        last_req="$(tail -n 1 "$VALID_LOG" | awk '{print substr($4, 2) " " substr($5, 1, length($5) - 1)}')"
        data_bytes="$(awk -F'"' '{split($3, s, " "); if (s[2] ~ /^[0-9]+$/) sum += s[2]} END {printf "%.0f", sum + 0}' "$VALID_LOG")"
        data_mb="$(awk -v b="$data_bytes" 'BEGIN {printf "%.2f", b / 1048576}')"
        attack_total="$(grep -Eic "$ATTACK_PATTERN" "$VALID_LOG" || true)"
    fi

    local top_ips_json="[]" top_paths_json="[]" methods_json="[]" agents_json="[]"
    local high_4xx_json="[]" attack_sources_json="[]"

    if [[ "$VALID_LINES" -gt 0 ]]; then
        top_ips_json="$(get_ips | sort | uniq -c | sort -rn | json_ranked_objects "ip" "$TOP_N")"
        top_paths_json="$(get_paths | sort | uniq -c | sort -rn | json_ranked_objects "path" "$TOP_N")"
        methods_json="$(get_methods | sort | uniq -c | sort -rn | json_ranked_objects "method" "$TOP_N")"
        if awk -F'"' '$6 != "" {found=1; exit} END {exit !found}' "$VALID_LOG"; then
            agents_json="$(get_agents | sort | uniq -c | sort -rn | json_ranked_objects "user_agent" "$TOP_N")"
        fi
        high_4xx_json="$(
            awk -F'"' '{split($3, s, " "); if (s[1] ~ /^4/) {split($1, a, " "); print a[1]}}' "$VALID_LOG" \
                | sort | uniq -c | sort -rn \
                | awk -v t="$THRESHOLD" '$1 >= t {print $1, $2}' \
                | json_ranked_objects "ip" 0
        )"
        attack_sources_json="$(
            { grep -Ei "$ATTACK_PATTERN" "$VALID_LOG" || true; } \
                | awk '{print $1}' | sort | uniq -c | sort -rn \
                | json_ranked_objects "ip" "$TOP_N"
        )"
    fi

    local allowlisted_json
    if [[ "${#ALLOWLIST_SKIPPED_IPS[@]}" -gt 0 ]]; then
        allowlisted_json="$(json_string_array "${ALLOWLIST_SKIPPED_IPS[@]}")"
    else
        allowlisted_json="[]"
    fi

    local alerts_json="${JSON_ALERTS_BLOCK:-}"
    if [[ -z "$alerts_json" ]]; then
        alerts_json=$(printf '{"enabled":false,"dry_run":false,"cooldown":%d,"sent":[],"suppressed":[],"failed":[]}' "${ALERT_COOLDOWN:-3600}")
    fi

    local remediation_json="${JSON_REMEDIATION_BLOCK:-}"
    if [[ -z "$remediation_json" ]]; then
        remediation_json='{"mode":null,"apply":false,"output_file":null,"rules":[],"nginx_rules":[],"ufw_rules":[],"added":[],"existing":[],"invalid":[]}'
    fi

    printf '{\n'
    printf '  "version": %s,\n' "$(json_quote "$VERSION")"
    printf '  "summary": {\n'
    printf '    "log_file": %s,\n' "$(json_quote "$LOG_FILE")"
    printf '    "generated_at": %s,\n' "$(json_quote "$generated_at")"
    printf '    "valid_requests": %d,\n' "$VALID_LINES"
    printf '    "skipped_lines": %d,\n' "$skipped_lines"
    printf '    "unique_ips": %d,\n' "$unique_ips"
    printf '    "data_sent_bytes": %s,\n' "$data_bytes"
    printf '    "data_sent_mb": %s,\n' "$data_mb"
    printf '    "first_request": %s,\n' "$(json_quote "$first_req")"
    printf '    "last_request": %s,\n' "$(json_quote "$last_req")"
    printf '    "top_n": %d,\n' "$TOP_N"
    printf '    "threshold": %d,\n' "$THRESHOLD"
    printf '    "total_flagged_ips": %d,\n' "${#ALL_FLAGGED_IPS[@]}"
    printf '    "actionable_threats": %d,\n' "${#ACTIONABLE_IPS[@]}"
    printf '    "incremental": %s,\n' "$(json_bool "${SINCE_LAST_RUN:-0}")"
    printf '    "log_rotated": %s,\n' "$(json_bool "${LOG_ROTATED:-0}")"
    printf '    "state_note": %s\n' "$(json_quote "${STATE_NOTE:-}")"
    printf '  },\n'
    printf '  "top_ips": %s,\n' "$top_ips_json"
    printf '  "top_paths": %s,\n' "$top_paths_json"
    printf '  "methods": %s,\n' "$methods_json"
    printf '  "top_user_agents": %s,\n' "$agents_json"
    printf '  "status_classes": %s,\n' "$(json_status_classes)"
    printf '  "top_status_codes": %s,\n' "$(json_top_status_codes)"
    printf '  "hourly_requests": %s,\n' "$(json_hourly_requests)"
    printf '  "findings": {\n'
    printf '    "high_4xx_ips": %s,\n' "$high_4xx_json"
    printf '    "attack_requests_total": %d,\n' "$attack_total"
    printf '    "attack_sources": %s,\n' "$attack_sources_json"
    printf '    "scanner_agents": %s,\n' "$(json_scanner_agents)"
    printf '    "flagged_ips": %s\n' "$(json_flagged_ips)"
    printf '  },\n'
    printf '  "allowlisted_ips": %s,\n' "$allowlisted_json"
    printf '  "alerts": %s,\n' "$alerts_json"
    printf '  "remediation": %s\n' "$remediation_json"
    printf '}\n'
}
