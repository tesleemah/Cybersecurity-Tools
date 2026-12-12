# shellcheck shell=bash
# =============================================================================
# lib/alert.sh - Deduplicated Discord/Slack webhook alerting with cooldown
#
# Uses pure-Bash/awk json_escape from lib/json.sh (no jq or Python required).
# Tracks per-IP timestamps in --alert-state to prevent alert fatigue across
# scheduled cron runs. Handles curl/HTTP failures gracefully without crashing.
# =============================================================================

declare -A ALERT_LAST_SENT=()
declare -a ALERT_SENT_LINES=()
declare -a ALERT_SUPPRESSED_LINES=()
declare -a ALERT_FAILED_LINES=()
declare -a ALERT_JSON_SENT=()
declare -a ALERT_JSON_SUPPRESSED=()
declare -a ALERT_JSON_FAILED=()

# Build a Discord ("content") + Slack ("text") compatible JSON payload.
alert_build_payload() {
    local ip="$1"
    local reason="$2"
    local hits="$3"
    local log_file="$4"
    local ts summary

    ts="$(date '+%Y-%m-%dT%H:%M:%S%z')"
    summary="[Nginx Sentinel] IP ${ip} flagged (${hits} hits): ${reason}"

    printf '{"content":%s,"text":%s,"ip":%s,"reason":%s,"hits":%d,"log_file":%s,"timestamp":%s}' \
        "$(json_quote "$summary")" \
        "$(json_quote "$summary")" \
        "$(json_quote "$ip")" \
        "$(json_quote "$reason")" \
        "$hits" \
        "$(json_quote "$log_file")" \
        "$(json_quote "$ts")"
}

# Load "IP TIMESTAMP" records from alert state file into ALERT_LAST_SENT.
alert_state_load() {
    local state_file="$1"
    ALERT_LAST_SENT=()

    if [[ ! -f "$state_file" ]]; then
        return 0
    fi
    if [[ ! -r "$state_file" ]]; then
        echo "[WARN] Cannot read alert state file: $state_file" >&2
        return 0
    fi

    local ip ts _rest
    while read -r ip ts _rest; do
        if [[ -n "$ip" && "$ts" =~ ^[0-9]+$ ]]; then
            ALERT_LAST_SENT["$ip"]="$ts"
        fi
    done < "$state_file"
}

# Atomically persist "IP TIMESTAMP" records to alert state file.
alert_state_save() {
    local state_file="$1"
    local state_dir tmp_file ip

    state_dir="$(dirname "$state_file")"
    if [[ ! -d "$state_dir" || ! -w "$state_dir" ]]; then
        echo "[WARN] Cannot write alert state in directory: $state_dir" >&2
        return 1
    fi

    tmp_file=$(mktemp "$state_dir/.nginx_sentinel_alerts.XXXXXX") || return 1
    if [[ "${#ALERT_LAST_SENT[@]}" -gt 0 ]]; then
        while IFS= read -r ip; do
            [[ -z "$ip" ]] && continue
            printf '%s %s\n' "$ip" "${ALERT_LAST_SENT[$ip]}"
        done < <(printf '%s\n' "${!ALERT_LAST_SENT[@]}" | sort) > "$tmp_file"
    fi

    if ! mv -f "$tmp_file" "$state_file"; then
        rm -f "$tmp_file"
        echo "[WARN] Could not update alert state file: $state_file" >&2
        return 1
    fi
}

# POST a JSON payload via curl. Sets ALERT_LAST_ERROR on failure; never exits script.
alert_send_webhook() {
    local url="$1"
    local payload="$2"
    ALERT_LAST_ERROR=""

    if ! command -v curl >/dev/null 2>&1; then
        ALERT_LAST_ERROR="curl not found"
        return 1
    fi

    local http_code="" curl_rc=0
    http_code=$(curl -sS -o /dev/null -w '%{http_code}' \
        --connect-timeout 5 --max-time 10 \
        -H 'Content-Type: application/json' \
        -X POST --data "$payload" \
        "$url" 2>/dev/null) || curl_rc=$?

    if [[ "$curl_rc" -ne 0 ]]; then
        ALERT_LAST_ERROR="curl exited with code $curl_rc"
        return 1
    fi
    if [[ ! "$http_code" =~ ^2[0-9][0-9]$ ]]; then
        ALERT_LAST_ERROR="unexpected HTTP status $http_code"
        return 1
    fi

    return 0
}

# Join an array of raw JSON element strings into a JSON array string.
_alert_join_json_array() {
    local first=1 elem
    printf '['
    for elem in "$@"; do
        if [[ "$first" -eq 0 ]]; then
            printf ','
        fi
        printf '%s' "$elem"
        first=0
    done
    printf ']'
}

# Execute deduplicated alerting (silent on stdout; populates text lines & JSON_ALERTS_BLOCK).
alert_process() {
    ALERT_SENT_LINES=()
    ALERT_SUPPRESSED_LINES=()
    ALERT_FAILED_LINES=()
    ALERT_JSON_SENT=()
    ALERT_JSON_SUPPRESSED=()
    ALERT_JSON_FAILED=()

    local enabled=0
    if [[ "${ALERT_DRY_RUN:-0}" -eq 1 || -n "${WEBHOOK_URL:-}" ]]; then
        enabled=1
    fi

    if [[ "$enabled" -eq 0 ]]; then
        JSON_ALERTS_BLOCK=$(printf '{"enabled":false,"dry_run":false,"cooldown":%d,"alert_state":%s,"sent":[],"suppressed":[],"failed":[]}' \
            "$ALERT_COOLDOWN" "$(json_quote "$ALERT_STATE_FILE")")
        return 0
    fi

    alert_state_load "$ALERT_STATE_FILE"

    local now ip reason hits payload last_ts elapsed remaining history_dirty=0
    now="$(date +%s)"

    for ip in "${ACTIONABLE_IPS[@]}"; do
        # Defense in depth: never alert on an allowlisted IP
        if allowlist_contains "$ip"; then
            continue
        fi

        reason="${FLAGGED_REASONS[$ip]}"
        hits="${FLAGGED_HITS[$ip]}"

        if [[ -n "${ALERT_LAST_SENT[$ip]+x}" ]]; then
            last_ts="${ALERT_LAST_SENT[$ip]}"
            elapsed=$(( now - last_ts ))
            if (( elapsed < ALERT_COOLDOWN )); then
                remaining=$(( ALERT_COOLDOWN - elapsed ))
                ALERT_SUPPRESSED_LINES+=("  [SUPPRESSED] $(printf '%-16s' "$ip") already alerted within cooldown (${remaining}s remaining)")
                ALERT_JSON_SUPPRESSED+=("$(printf '{"ip":%s,"remaining_seconds":%d}' "$(json_quote "$ip")" "$remaining")")
                continue
            fi
        fi

        payload="$(alert_build_payload "$ip" "$reason" "$hits" "$LOG_FILE")"

        if [[ "$ALERT_DRY_RUN" -eq 1 ]]; then
            ALERT_SENT_LINES+=("  [DRY-RUN]    $(printf '%-16s' "$ip") $payload")
            ALERT_JSON_SENT+=("$(printf '{"ip":%s,"hits":%d,"reason":%s,"dry_run":true,"payload":%s}' \
                "$(json_quote "$ip")" "$hits" "$(json_quote "$reason")" "$payload")")
            ALERT_LAST_SENT["$ip"]="$now"
            history_dirty=1
        else
            if alert_send_webhook "$WEBHOOK_URL" "$payload"; then
                ALERT_SENT_LINES+=("  [SENT]       $(printf '%-16s' "$ip") (${reason}, ${hits} hits)")
                ALERT_JSON_SENT+=("$(printf '{"ip":%s,"hits":%d,"reason":%s,"dry_run":false,"payload":%s}' \
                    "$(json_quote "$ip")" "$hits" "$(json_quote "$reason")" "$payload")")
                ALERT_LAST_SENT["$ip"]="$now"
                history_dirty=1
            else
                ALERT_FAILED_LINES+=("  [FAILED]     $(printf '%-16s' "$ip") webhook delivery failed (${ALERT_LAST_ERROR}; will retry next run)")
                ALERT_JSON_FAILED+=("$(printf '{"ip":%s,"error":%s}' "$(json_quote "$ip")" "$(json_quote "$ALERT_LAST_ERROR")")")
            fi
        fi
    done

    if [[ "$history_dirty" -eq 1 ]]; then
        alert_state_save "$ALERT_STATE_FILE" || true
    fi

    local sent_json="[]" supp_json="[]" fail_json="[]"
    [[ "${#ALERT_JSON_SENT[@]}" -gt 0 ]]       && sent_json="$(_alert_join_json_array "${ALERT_JSON_SENT[@]}")"
    [[ "${#ALERT_JSON_SUPPRESSED[@]}" -gt 0 ]] && supp_json="$(_alert_join_json_array "${ALERT_JSON_SUPPRESSED[@]}")"
    [[ "${#ALERT_JSON_FAILED[@]}" -gt 0 ]]     && fail_json="$(_alert_join_json_array "${ALERT_JSON_FAILED[@]}")"

    JSON_ALERTS_BLOCK=$(printf '{"enabled":true,"dry_run":%s,"cooldown":%d,"alert_state":%s,"sent":%s,"suppressed":%s,"failed":%s}' \
        "$(json_bool "$ALERT_DRY_RUN")" \
        "$ALERT_COOLDOWN" \
        "$(json_quote "$ALERT_STATE_FILE")" \
        "$sent_json" \
        "$supp_json" \
        "$fail_json")
}

# Render human-readable webhook alert summary section.
report_webhook_alerts() {
    section "WEBHOOK ALERTS"
    local mode_label="live"
    if [[ "$ALERT_DRY_RUN" -eq 1 ]]; then
        mode_label="dry-run (no network call)"
    fi
    printf "  %-24s %s\n" "Alert mode:" "$mode_label"
    printf "  %-24s %ss\n" "Cooldown window:" "$ALERT_COOLDOWN"
    printf "  %-24s %s\n" "Alert state file:" "$ALERT_STATE_FILE"

    if [[ "${#ACTIONABLE_IPS[@]}" -eq 0 ]]; then
        echo "  No actionable IPs to alert."
        return 0
    fi

    local line
    for line in "${ALERT_SENT_LINES[@]}"; do
        printf '%s\n' "$line"
    done
    for line in "${ALERT_SUPPRESSED_LINES[@]}"; do
        printf '%s\n' "$line"
    done
    for line in "${ALERT_FAILED_LINES[@]}"; do
        printf '%s\n' "$line"
    done

    printf "  Summary: %d alerted, %d suppressed (cooldown), %d failed\n" \
        "${#ALERT_JSON_SENT[@]}" "${#ALERT_JSON_SUPPRESSED[@]}" "${#ALERT_JSON_FAILED[@]}"
}
