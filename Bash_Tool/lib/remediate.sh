# shellcheck shell=bash
# =============================================================================
# lib/remediate.sh - Safe, idempotent Nginx and UFW remediation generator
#
# Dry-run by default: outputs ready-to-use block rules and optionally writes
# them idempotently to --remediate-out without editing live system configs.
# Live changes only occur when --apply is explicitly passed with root rights,
# with backup + `nginx -t` validation + automatic rollback for Nginx.
# =============================================================================

# Strict IPv4 / IPv6 validation so malformed log tokens can never inject
# arbitrary Nginx directives or shell arguments into remediation rules.
remediate_is_valid_ip() {
    local ip="$1"

    # Strict IPv4: four 0-255 octets
    if [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}"
        local o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}"
        # Strip leading zeros safely via base-10 arithmetic (10#...)
        if (( 10#$o1 <= 255 && 10#$o2 <= 255 && 10#$o3 <= 255 && 10#$o4 <= 255 )); then
            return 0
        fi
        return 1
    fi

    # Basic strict IPv6: hex digits and colons only, must contain at least one colon
    if [[ "$ip" == *:* && "$ip" =~ ^[0-9a-fA-F:]+$ ]]; then
        return 0
    fi

    return 1
}

# Format a single block rule for the requested remediation engine
remediate_format_rule() {
    local mode="$1"
    local ip="$2"

    case "$mode" in
        nginx) printf 'deny %s;\n' "$ip" ;;
        ufw)   printf 'ufw insert 1 deny from %s\n' "$ip" ;;
        *)     die "Unsupported remediation mode: $mode" ;;
    esac
}

# Check whether an IP already has a matching block rule in an existing file
_remediate_file_has_ip() {
    local file="$1"
    local mode="$2"
    local ip="$3"

    [[ -f "$file" ]] || return 1

    local line clean
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        clean="${line%%#*}"
        clean="${clean#"${clean%%[![:space:]]*}"}"
        clean="${clean%"${clean##*[![:space:]]}"}"
        case "$mode" in
            nginx)
                [[ "$clean" == "deny ${ip};" ]] && return 0
                ;;
            ufw)
                [[ "$clean" == "ufw insert 1 deny from ${ip}" || "$clean" == "ufw deny from ${ip}" ]] && return 0
                ;;
        esac
    done < "$file"

    return 1
}

# Write idempotent block rules to target_file atomically (preserving existing
# lines and adding only IPs not already present).
# Sets globals: REMEDIATE_ADDED_COUNT, REMEDIATE_DUP_COUNT, REMEDIATE_INVALID_COUNT
remediate_write_file() {
    local mode="$1"
    local target_file="$2"
    local target_dir tmp_file ip rule

    REMEDIATE_ADDED_COUNT=0
    REMEDIATE_DUP_COUNT=0
    REMEDIATE_INVALID_COUNT=0

    target_dir="$(dirname "$target_file")"
    if [[ ! -d "$target_dir" || ! -w "$target_dir" ]]; then
        die "Cannot write remediation file in directory: $target_dir"
    fi

    tmp_file=$(mktemp "$target_dir/.nginx_remediate.XXXXXX") || die "Could not create temp remediation file."

    if [[ -f "$target_file" ]]; then
        cp -p "$target_file" "$tmp_file"
    else
        printf '# Managed by Nginx Log Analyzer (%s blocklist)\n' "$mode" > "$tmp_file"
    fi

    for ip in "${ACTIONABLE_IPS[@]}"; do
        # Defense in depth: never emit a rule for an allowlisted IP
        if allowlist_contains "$ip"; then
            continue
        fi
        if ! remediate_is_valid_ip "$ip"; then
            echo "  [WARN] Skipping invalid IP token: $ip"
            REMEDIATE_INVALID_COUNT=$((REMEDIATE_INVALID_COUNT + 1))
            continue
        fi
        if _remediate_file_has_ip "$tmp_file" "$mode" "$ip"; then
            printf "  [EXISTS]   %-16s already present in %s\n" "$ip" "$target_file"
            REMEDIATE_DUP_COUNT=$((REMEDIATE_DUP_COUNT + 1))
            continue
        fi
        rule="$(remediate_format_rule "$mode" "$ip")"
        printf '%s\n' "$rule" >> "$tmp_file"
        printf "  [ADDED]    %-16s %s\n" "$ip" "$rule"
        REMEDIATE_ADDED_COUNT=$((REMEDIATE_ADDED_COUNT + 1))
    done

    if ! mv -f "$tmp_file" "$target_file"; then
        rm -f "$tmp_file"
        die "Could not write remediation file: $target_file"
    fi
}

# Safely apply Nginx blocklist changes:
#   1. Require root privileges
#   2. Back up existing blocklist (if present)
#   3. Write idempotent rules
#   4. Validate syntax with `nginx -t`; automatically roll back on failure
#   5. Reload Nginx only after syntax validation passes
remediate_apply_nginx() {
    local target_file="${REMEDIATE_OUT:-/etc/nginx/conf.d/blocklist.conf}"
    local had_existing=0 backup_file=""

    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "--apply requires root privileges (run with sudo)."
    fi
    if ! command -v nginx >/dev/null 2>&1; then
        die "nginx command not found; cannot validate or reload Nginx configuration."
    fi

    if [[ -f "$target_file" ]]; then
        had_existing=1
        backup_file="${target_file}.bak.$(date '+%Y%m%d%H%M%S')"
        cp -p "$target_file" "$backup_file" || die "Could not back up $target_file to $backup_file"
        echo "  Backup created: $backup_file"
    fi

    remediate_write_file "nginx" "$target_file"

    if [[ "$REMEDIATE_ADDED_COUNT" -eq 0 ]]; then
        echo "  No new Nginx rules added; skipping nginx reload."
        return 0
    fi

    echo "  Validating Nginx configuration with 'nginx -t'..."
    if ! nginx -t >/dev/null 2>&1; then
        echo "  [ROLLBACK] 'nginx -t' failed! Restoring previous configuration..." >&2
        if [[ "$had_existing" -eq 1 && -f "$backup_file" ]]; then
            mv -f "$backup_file" "$target_file"
            echo "  [ROLLBACK] Restored backup: $target_file" >&2
        else
            rm -f "$target_file"
            echo "  [ROLLBACK] Removed newly created blocklist: $target_file" >&2
        fi
        die "Nginx syntax validation failed; changes were rolled back."
    fi

    if ! nginx -s reload >/dev/null 2>&1; then
        die "nginx -t passed, but 'nginx -s reload' failed."
    fi

    echo "  [APPLIED] Nginx configuration validated and reloaded ($REMEDIATE_ADDED_COUNT new rule(s))."
}

# Safely apply UFW deny rules idempotently (checks `ufw status` first)
remediate_apply_ufw() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "--apply requires root privileges (run with sudo)."
    fi
    if ! command -v ufw >/dev/null 2>&1; then
        die "ufw command not found; cannot apply UFW firewall rules."
    fi

    local existing_status ip added=0 skipped=0
    existing_status="$(ufw status 2>/dev/null || true)"

    for ip in "${ACTIONABLE_IPS[@]}"; do
        if allowlist_contains "$ip"; then
            continue
        fi
        if ! remediate_is_valid_ip "$ip"; then
            echo "  [WARN] Skipping invalid IP token: $ip"
            continue
        fi
        if printf '%s\n' "$existing_status" | grep -Eq "DENY[[:space:]]+.*${ip}([[:space:]]|$)"; then
            printf "  [EXISTS]   %-16s already denied in UFW\n" "$ip"
            skipped=$((skipped + 1))
            continue
        fi
        if ufw insert 1 deny from "$ip" >/dev/null 2>&1; then
            printf "  [APPLIED]  %-16s ufw insert 1 deny from %s\n" "$ip" "$ip"
            added=$((added + 1))
        else
            printf "  [FAILED]   %-16s ufw command failed\n" "$ip"
        fi
    done

    if [[ -n "$REMEDIATE_OUT" ]]; then
        remediate_write_file "ufw" "$REMEDIATE_OUT"
    fi

    printf "  Summary: %d rule(s) applied, %d already present\n" "$added" "$skipped"
}

# Report and run remediation according to --remediate, --remediate-out, --apply
report_remediation() {
    local mode_desc="dry-run (no live config changes)"
    if [[ "$REMEDIATE_APPLY" -eq 1 ]]; then
        mode_desc="APPLY (live changes enabled)"
    fi

    section "REMEDIATION ($REMEDIATE_MODE)"
    printf "  %-24s %s\n" "Engine:" "$REMEDIATE_MODE"
    printf "  %-24s %s\n" "Execution mode:" "$mode_desc"
    if [[ -n "$REMEDIATE_OUT" ]]; then
        printf "  %-24s %s\n" "Output file:" "$REMEDIATE_OUT"
    fi

    if [[ "${#ACTIONABLE_IPS[@]}" -eq 0 ]]; then
        echo "  No actionable IPs to remediate."
        return 0
    fi

    if [[ "$REMEDIATE_APPLY" -eq 1 ]]; then
        case "$REMEDIATE_MODE" in
            nginx) remediate_apply_nginx ;;
            ufw)   remediate_apply_ufw ;;
        esac
        return 0
    fi

    # Dry-run mode (default): either write idempotent file or print rules to stdout
    if [[ -n "$REMEDIATE_OUT" ]]; then
        remediate_write_file "$REMEDIATE_MODE" "$REMEDIATE_OUT"
        printf "  Summary: %d added, %d already present, %d invalid skipped\n" \
            "$REMEDIATE_ADDED_COUNT" "$REMEDIATE_DUP_COUNT" "$REMEDIATE_INVALID_COUNT"
    else
        echo "  Suggested rules (pass --remediate-out <file> to write idempotently):"
        local ip rule
        for ip in "${ACTIONABLE_IPS[@]}"; do
            if allowlist_contains "$ip"; then
                continue
            fi
            if ! remediate_is_valid_ip "$ip"; then
                echo "  [WARN] Skipping invalid IP token: $ip"
                continue
            fi
            rule="$(remediate_format_rule "$REMEDIATE_MODE" "$ip")"
            printf "    %s\n" "$rule"
        done
    fi
}
