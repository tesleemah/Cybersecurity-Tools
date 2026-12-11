# shellcheck shell=bash
# =============================================================================
# lib/alert.sh - Allowlist filtering and deduplicated webhook alerting
#
# Step 3: Loads trusted IPs from --allowlist and filters flagged IPs before
#         any alerting or remediation actions run.
# Step 4: Sends Discord/Slack-compatible JSON webhook alerts via curl with
#         per-IP cooldown deduplication and --alert-dry-run support.
# =============================================================================

# Associative arrays and lists populated at runtime (Bash 4+)
declare -A ALLOWLIST_IPS=()
declare -A FLAGGED_REASONS=()
declare -A FLAGGED_HITS=()
declare -A ALERT_LAST_SENT=()
declare -a ACTIONABLE_IPS=()
declare -a ALLOWLIST_SKIPPED_IPS=()
ALLOWLIST_ENTRY_COUNT=0
ALLOWLIST_SKIPPED_COUNT=0

# Load trusted IP addresses from an allowlist file into ALLOWLIST_IPS.
# Strips comments (# ...), carriage returns, and surrounding whitespace.
# Uses an associative array for exact-match lookups (prevents substring false
# matches like 10.0.0.1 accidentally matching 10.0.0.10).
allowlist_load() {
    local file="$1"
    ALLOWLIST_IPS=()
    ALLOWLIST_ENTRY_COUNT=0

    if [[ -z "$file" ]]; then
        return 0
    fi

    local line
    while IFS= read -r line || [[ -n "$line" ]]; do
        # Strip Windows CRLF and inline comments starting with '#'
        line="${line%$'\r'}"
        line="${line%%#*}"
        # Trim leading and trailing whitespace
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"

        [[ -z "$line" ]] && continue

        # Reject lines with internal spaces so malformed lines fail loudly
        if [[ "$line" =~ [[:space:]] ]]; then
            die "Invalid allowlist entry (expected one IP per line): '$line'"
        fi

        if [[ -z "${ALLOWLIST_IPS[$line]+x}" ]]; then
            ALLOWLIST_IPS["$line"]=1
            ALLOWLIST_ENTRY_COUNT=$((ALLOWLIST_ENTRY_COUNT + 1))
        fi
    done < "$file"
}

# Return 0 if the given IP is in the loaded allowlist, 1 otherwise
allowlist_contains() {
    local ip="$1"
    [[ -n "${ALLOWLIST_IPS[$ip]+x}" ]]
}

# Internal helper: record a security trigger for an IP
_record_flagged_ip() {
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

# Collect all IPs that tripped any Phase 1 security check and split them into:
#   - ALLOWLIST_SKIPPED_IPS : trusted IPs excluded from alerts & remediation
#   - ACTIONABLE_IPS        : untrusted IPs queued for alerts & remediation
collect_flagged_ips() {
    FLAGGED_REASONS=()
    FLAGGED_HITS=()
    ACTIONABLE_IPS=()
    ALLOWLIST_SKIPPED_IPS=()
    ALLOWLIST_SKIPPED_COUNT=0

    local ip count

    # 1. IPs with >= THRESHOLD client errors (4xx)
    while read -r count ip; do
        [[ -z "$ip" ]] && continue
        _record_flagged_ip "$ip" "4xx_errors" "$count"
    done < <(
        awk -F'"' '{split($3, s, " "); if (s[1] ~ /^4/) {split($1, a, " "); print a[1]}}' "$VALID_LOG" \
            | sort | uniq -c | sort -rn \
            | awk -v t="$THRESHOLD" '$1 >= t {print $1, $2}'
    )

    # 2. IPs sending requests matching ATTACK_PATTERN
    while read -r count ip; do
        [[ -z "$ip" ]] && continue
        _record_flagged_ip "$ip" "attack_pattern" "$count"
    done < <(
        { grep -Ei "$ATTACK_PATTERN" "$VALID_LOG" || true; } \
            | awk '{print $1}' | sort | uniq -c | sort -rn \
            | awk '{print $1, $2}'
    )

    # 3. IPs using known scanner User-Agents
    while read -r count ip; do
        [[ -z "$ip" ]] && continue
        _record_flagged_ip "$ip" "scanner_ua" "$count"
    done < <(
        awk -F'"' -v p="$SCANNER_PATTERN" 'tolower($6) ~ p {split($1, a, " "); print a[1]}' "$VALID_LOG" \
            | sort | uniq -c | sort -rn \
            | awk '{print $1, $2}'
    )

    # Partition unique flagged IPs in deterministic sorted order
    if [[ "${#FLAGGED_REASONS[@]}" -eq 0 ]]; then
        return 0
    fi

    while IFS= read -r ip; do
        [[ -z "$ip" ]] && continue
        if allowlist_contains "$ip"; then
            ALLOWLIST_SKIPPED_IPS+=("$ip")
            ALLOWLIST_SKIPPED_COUNT=$((ALLOWLIST_SKIPPED_COUNT + 1))
        else
            ACTIONABLE_IPS+=("$ip")
        fi
    done < <(printf '%s\n' "${!FLAGGED_REASONS[@]}" | sort)
}

# Display allowlist filtering summary and the resulting action queue
report_allowlist_summary() {
    section "ALLOWLIST & ACTION QUEUE"
    printf "  %-28s %s (%d trusted IP(s))\n" "Allowlist file:" "$ALLOWLIST_FILE" "$ALLOWLIST_ENTRY_COUNT"
    printf "  %-28s %d\n" "Flagged IPs skipped:" "$ALLOWLIST_SKIPPED_COUNT"

    local ip
    if [[ "$ALLOWLIST_SKIPPED_COUNT" -gt 0 ]]; then
        for ip in "${ALLOWLIST_SKIPPED_IPS[@]}"; do
            printf "    [SKIP]  %-16s (%s)\n" "$ip" "${FLAGGED_REASONS[$ip]}"
        done
    fi

    printf "  %-28s %d\n" "Actionable IPs queued:" "${#ACTIONABLE_IPS[@]}"
    if [[ "${#ACTIONABLE_IPS[@]}" -eq 0 ]]; then
        echo "    None."
    else
        for ip in "${ACTIONABLE_IPS[@]}"; do
            printf "    [QUEUE] %-16s (%s)\n" "$ip" "${FLAGGED_REASONS[$ip]}"
        done
    fi
}

# ---------- Step 4: Deduplicated Webhook Alerting ----------

# Escape a string for safe inclusion inside a JSON double-quoted value
# (pure Bash — avoids requiring jq)
json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\t'/\\t}"
    printf '%s' "$s"
}

# Build a concise Discord ("content") + Slack ("text") compatible JSON payload
alert_build_payload() {
    local ip="$1"
    local reason="$2"
    local hits="$3"
    local log_file="$4"
    local ts
    ts="$(date '+%Y-%m-%dT%H:%M:%S%z')"

    local summary="[Nginx Alert] IP ${ip} flagged (${hits} hits): ${reason}"
    local esc_summary esc_ip esc_reason esc_log esc_ts
    esc_summary="$(json_escape "$summary")"
    esc_ip="$(json_escape "$ip")"
    esc_reason="$(json_escape "$reason")"
    esc_log="$(json_escape "$log_file")"
    esc_ts="$(json_escape "$ts")"

    printf '{"content":"%s","text":"%s","ip":"%s","reason":"%s","hits":%s,"log_file":"%s","timestamp":"%s"}' \
        "$esc_summary" "$esc_summary" "$esc_ip" "$esc_reason" "$hits" "$esc_log" "$esc_ts"
}

# Load "IP TIMESTAMP" lines from the alert history file into ALERT_LAST_SENT
alert_history_load() {
    local history_file="$1"
    ALERT_LAST_SENT=()

    if [[ ! -f "$history_file" ]]; then
        return 0
    fi
    if [[ ! -r "$history_file" ]]; then
        echo "  [WARN] Cannot read alert history file: $history_file" >&2
        return 0
    fi

    local ip ts
    while read -r ip ts _rest; do
        if [[ -n "$ip" && "$ts" =~ ^[0-9]+$ ]]; then
            ALERT_LAST_SENT["$ip"]="$ts"
        fi
    done < "$history_file"
}

# Atomically persist "IP TIMESTAMP" alert history (one deduplicated line per IP)
alert_history_save() {
    local history_file="$1"
    local history_dir tmp_file ip

    history_dir="$(dirname "$history_file")"
    if [[ ! -d "$history_dir" || ! -w "$history_dir" ]]; then
        echo "  [WARN] Cannot write alert history in directory: $history_dir" >&2
        return 1
    fi

    tmp_file=$(mktemp "$history_dir/.nginx_alerts.XXXXXX") || return 1
    if [[ "${#ALERT_LAST_SENT[@]}" -gt 0 ]]; then
        while IFS= read -r ip; do
            [[ -z "$ip" ]] && continue
            printf '%s %s\n' "$ip" "${ALERT_LAST_SENT[$ip]}"
        done < <(printf '%s\n' "${!ALERT_LAST_SENT[@]}" | sort) > "$tmp_file"
    fi

    if ! mv -f "$tmp_file" "$history_file"; then
        rm -f "$tmp_file"
        echo "  [WARN] Could not update alert history file: $history_file" >&2
        return 1
    fi
}

# Send a single JSON payload via curl without crashing the report on failure.
# Returns 0 on HTTP 2xx success, non-zero otherwise.
alert_send_webhook() {
    local url="$1"
    local payload="$2"

    if ! command -v curl >/dev/null 2>&1; then
        echo "  [WARN] curl not found; cannot send webhook alert."
        return 1
    fi

    local http_code="" curl_rc=0
    http_code=$(curl -sS -o /dev/null -w '%{http_code}' \
        --connect-timeout 5 --max-time 10 \
        -H 'Content-Type: application/json' \
        -X POST --data "$payload" \
        "$url" 2>/dev/null) || curl_rc=$?

    if [[ "$curl_rc" -ne 0 ]]; then
        echo "  [WARN] Webhook request failed (curl exit code $curl_rc)."
        return 1
    fi
    if [[ ! "$http_code" =~ ^2[0-9][0-9]$ ]]; then
        echo "  [WARN] Webhook returned unexpected HTTP status: $http_code."
        return 1
    fi

    return 0
}

# Process deduplicated webhook alerts for all non-allowlisted ACTIONABLE_IPS
report_webhook_alerts() {
    section "WEBHOOK ALERTS"

    local mode_label="live"
    if [[ "$ALERT_DRY_RUN" -eq 1 ]]; then
        mode_label="dry-run (no network call)"
    fi
    printf "  %-24s %s\n" "Alert mode:" "$mode_label"
    printf "  %-24s %ss\n" "Cooldown window:" "$ALERT_COOLDOWN"
    printf "  %-24s %s\n" "History file:" "$ALERT_HISTORY_FILE"

    if [[ "${#ACTIONABLE_IPS[@]}" -eq 0 ]]; then
        echo "  No actionable IPs to alert."
        return 0
    fi

    alert_history_load "$ALERT_HISTORY_FILE"

    local now ip reason hits payload last_ts elapsed remaining
    local sent_count=0 suppressed_count=0 failed_count=0 history_dirty=0
    now="$(date +%s)"

    for ip in "${ACTIONABLE_IPS[@]}"; do
        reason="${FLAGGED_REASONS[$ip]}"
        hits="${FLAGGED_HITS[$ip]}"

        if [[ -n "${ALERT_LAST_SENT[$ip]+x}" ]]; then
            last_ts="${ALERT_LAST_SENT[$ip]}"
            elapsed=$(( now - last_ts ))
            if (( elapsed < ALERT_COOLDOWN )); then
                remaining=$(( ALERT_COOLDOWN - elapsed ))
                printf "  [SUPPRESSED] %-16s already alerted within cooldown (%ds remaining)\n" \
                    "$ip" "$remaining"
                suppressed_count=$((suppressed_count + 1))
                continue
            fi
        fi

        payload="$(alert_build_payload "$ip" "$reason" "$hits" "$LOG_FILE")"

        if [[ "$ALERT_DRY_RUN" -eq 1 ]]; then
            printf "  [DRY-RUN]    %-16s %s\n" "$ip" "$payload"
            ALERT_LAST_SENT["$ip"]="$now"
            sent_count=$((sent_count + 1))
            history_dirty=1
        else
            if alert_send_webhook "$WEBHOOK_URL" "$payload"; then
                printf "  [SENT]       %-16s (%s, %s hits)\n" "$ip" "$reason" "$hits"
                ALERT_LAST_SENT["$ip"]="$now"
                sent_count=$((sent_count + 1))
                history_dirty=1
            else
                printf "  [FAILED]     %-16s webhook delivery failed (will retry next run)\n" "$ip"
                failed_count=$((failed_count + 1))
            fi
        fi
    done

    if [[ "$history_dirty" -eq 1 ]]; then
        alert_history_save "$ALERT_HISTORY_FILE" || true
    fi

    printf "  Summary: %d alerted, %d suppressed (cooldown), %d failed\n" \
        "$sent_count" "$suppressed_count" "$failed_count"
}
