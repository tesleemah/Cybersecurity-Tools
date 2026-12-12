# shellcheck shell=bash
# =============================================================================
# lib/allowlist.sh - Trusted IP allowlist guardrail
#
# Loads trusted IPs from --allowlist FILE into an exact-match Bash associative
# array so trusted admin/monitor IPs are excluded before alerting or blocking.
# =============================================================================

ALLOWLIST_ENTRY_COUNT=0

# Load trusted IPs from an allowlist file (ignores blank lines and '#' comments).
allowlist_load() {
    local file="${1:-}"
    ALLOWLIST_IPS=()
    ALLOWLIST_ENTRY_COUNT=0

    if [[ -z "$file" ]]; then
        return 0
    fi

    local line
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        line="${line%%#*}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"

        [[ -z "$line" ]] && continue

        if [[ "$line" =~ [[:space:]] ]]; then
            die "Invalid allowlist entry (expected one IP per line): '$line'"
        fi

        if [[ -z "${ALLOWLIST_IPS[$line]+x}" ]]; then
            ALLOWLIST_IPS["$line"]=1
            ALLOWLIST_ENTRY_COUNT=$(( ALLOWLIST_ENTRY_COUNT + 1 ))
        fi
    done < "$file"
}

# Return 0 if IP is in the loaded allowlist, 1 otherwise (exact key lookup).
allowlist_contains() {
    local ip="$1"
    [[ -n "${ALLOWLIST_IPS[$ip]+x}" ]]
}

# Render human-readable allowlist filtering summary section.
report_allowlist_summary() {
    section "ALLOWLIST & ACTION QUEUE"
    printf "  %-28s %s (%d trusted IP(s))\n" "Allowlist file:" "$ALLOWLIST_FILE" "$ALLOWLIST_ENTRY_COUNT"
    printf "  %-28s %d\n" "Flagged IPs skipped:" "${#ALLOWLIST_SKIPPED_IPS[@]}"

    local ip
    if [[ "${#ALLOWLIST_SKIPPED_IPS[@]}" -gt 0 ]]; then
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
