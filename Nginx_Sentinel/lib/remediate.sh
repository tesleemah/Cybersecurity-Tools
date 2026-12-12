# shellcheck shell=bash
# =============================================================================
# lib/remediate.sh - Safe, idempotent Nginx and UFW remediation generator
#
# Dry-run by default: previews or writes idempotent block rules without editing
# live system configs. Live changes require explicit --apply + root privileges,
# with backup + `nginx -t` validation + automatic rollback for Nginx.
# =============================================================================

declare -a REMEDIATE_LOG_LINES=()
declare -a REMEDIATE_NGINX_RULES=()
declare -a REMEDIATE_UFW_RULES=()
declare -a REMEDIATE_ACTIVE_RULES=()
declare -a REMEDIATE_ADDED_IPS=()
declare -a REMEDIATE_EXISTING_IPS=()
declare -a REMEDIATE_INVALID_IPS=()

# Strict IPv4 / IPv6 validation so malformed log tokens can never inject
# Nginx directives or shell arguments into remediation rules.
remediate_is_valid_ip() {
    local ip="$1"

    # Strict IPv4: four octets in 0..255
    if [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}"
        local o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}"
        if (( 10#$o1 <= 255 && 10#$o2 <= 255 && 10#$o3 <= 255 && 10#$o4 <= 255 )); then
            return 0
        fi
        return 1
    fi

    # Strict IPv6: hex digits and colons only, must contain at least one colon
    if [[ "$ip" == *:* && "$ip" =~ ^[0-9a-fA-F:]+$ ]]; then
        return 0
    fi

    return 1
}

# Format a single remediation rule for nginx or ufw.
remediate_format_rule() {
    local mode="$1"
    local ip="$2"

    case "$mode" in
        nginx) printf 'deny %s;\n' "$ip" ;;
        ufw)   printf 'ufw insert 1 deny from %s comment "nginx-sentinel"\n' "$ip" ;;
        *)     die "Unsupported remediation mode: $mode" ;;
    esac
}

# Check whether an IP already has a matching rule in an existing blocklist file.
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
                if [[ "$clean" == "ufw insert 1 deny from ${ip}" \
                   || "$clean" == "ufw insert 1 deny from ${ip} "* \
                   || "$clean" == "ufw deny from ${ip}" \
                   || "$clean" == "ufw deny from ${ip} "* ]]; then
                    return 0
                fi
                ;;
        esac
    done < "$file"

    return 1
}

# Idempotently write block rules to target_file atomically (no duplicates).
remediate_write_file() {
    local mode="$1"
    local target_file="$2"
    local target_dir tmp_file ip rule

    target_dir="$(dirname "$target_file")"
    if [[ ! -d "$target_dir" || ! -w "$target_dir" ]]; then
        die "Cannot write remediation file in directory: $target_dir"
    fi

    tmp_file=$(mktemp "$target_dir/.nginx_sentinel_remediate.XXXXXX") \
        || die "Could not create temporary remediation file."

    if [[ -f "$target_file" ]]; then
        cp -p "$target_file" "$tmp_file"
    else
        printf '# Managed by Nginx Sentinel (%s blocklist)\n' "$mode" > "$tmp_file"
    fi

    for ip in "${ACTIONABLE_IPS[@]}"; do
        if allowlist_contains "$ip"; then
            continue
        fi
        if ! remediate_is_valid_ip "$ip"; then
            REMEDIATE_LOG_LINES+=("  [WARN] Skipping invalid IP token: $ip")
            REMEDIATE_INVALID_IPS+=("$ip")
            continue
        fi
        if _remediate_file_has_ip "$tmp_file" "$mode" "$ip"; then
            REMEDIATE_LOG_LINES+=("  [EXISTS]   $(printf '%-16s' "$ip") already present in $target_file")
            REMEDIATE_EXISTING_IPS+=("$ip")
            continue
        fi
        rule="$(remediate_format_rule "$mode" "$ip")"
        printf '%s\n' "$rule" >> "$tmp_file"
        REMEDIATE_LOG_LINES+=("  [ADDED]    $(printf '%-16s' "$ip") $rule")
        REMEDIATE_ADDED_IPS+=("$ip")
    done

    if ! mv -f "$tmp_file" "$target_file"; then
        rm -f "$tmp_file"
        die "Could not write remediation file: $target_file"
    fi
}

# Apply Nginx blocklist live: require root, backup, write, validate `nginx -t`,
# automatically roll back if `nginx -t` fails, else reload Nginx.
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
        REMEDIATE_LOG_LINES+=("  Backup created: $backup_file")
    fi

    remediate_write_file "nginx" "$target_file"

    if [[ "${#REMEDIATE_ADDED_IPS[@]}" -eq 0 ]]; then
        REMEDIATE_LOG_LINES+=("  No new Nginx rules added; skipping nginx reload.")
        return 0
    fi

    REMEDIATE_LOG_LINES+=("  Validating Nginx configuration with 'nginx -t'...")
    if ! nginx -t >/dev/null 2>&1; then
        echo "[ROLLBACK] 'nginx -t' failed! Restoring previous configuration..." >&2
        if [[ "$had_existing" -eq 1 && -f "$backup_file" ]]; then
            mv -f "$backup_file" "$target_file"
            echo "[ROLLBACK] Restored backup: $target_file" >&2
        else
            rm -f "$target_file"
            echo "[ROLLBACK] Removed newly created blocklist: $target_file" >&2
        fi
        die "Nginx syntax validation failed; changes were rolled back."
    fi

    if ! nginx -s reload >/dev/null 2>&1; then
        die "nginx -t passed, but 'nginx -s reload' failed."
    fi

    REMEDIATE_LOG_LINES+=("  [APPLIED]  Nginx validated and reloaded (${#REMEDIATE_ADDED_IPS[@]} new rule(s)).")
}

# Apply UFW deny rules live idempotently (checks `ufw status` first).
remediate_apply_ufw() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "--apply requires root privileges (run with sudo)."
    fi
    if ! command -v ufw >/dev/null 2>&1; then
        die "ufw command not found; cannot apply UFW firewall rules."
    fi

    local existing_status ip
    existing_status="$(ufw status 2>/dev/null || true)"

    for ip in "${ACTIONABLE_IPS[@]}"; do
        if allowlist_contains "$ip"; then
            continue
        fi
        if ! remediate_is_valid_ip "$ip"; then
            REMEDIATE_LOG_LINES+=("  [WARN] Skipping invalid IP token: $ip")
            REMEDIATE_INVALID_IPS+=("$ip")
            continue
        fi
        if printf '%s\n' "$existing_status" | grep -Eq "DENY[[:space:]]+.*${ip}([[:space:]]|$)"; then
            REMEDIATE_LOG_LINES+=("  [EXISTS]   $(printf '%-16s' "$ip") already denied in UFW")
            REMEDIATE_EXISTING_IPS+=("$ip")
            continue
        fi
        if ufw insert 1 deny from "$ip" comment "nginx-sentinel" >/dev/null 2>&1; then
            REMEDIATE_LOG_LINES+=("  [APPLIED]  $(printf '%-16s' "$ip") ufw insert 1 deny from $ip comment \"nginx-sentinel\"")
            REMEDIATE_ADDED_IPS+=("$ip")
        else
            REMEDIATE_LOG_LINES+=("  [FAILED]   $(printf '%-16s' "$ip") ufw command failed")
        fi
    done

    if [[ -n "$REMEDIATE_OUT" ]]; then
        remediate_write_file "ufw" "$REMEDIATE_OUT"
    fi
}

# Execute remediation & preview generation (silent on stdout; populates JSON_REMEDIATION_BLOCK).
remediate_process() {
    REMEDIATE_LOG_LINES=()
    REMEDIATE_NGINX_RULES=()
    REMEDIATE_UFW_RULES=()
    REMEDIATE_ACTIVE_RULES=()
    REMEDIATE_ADDED_IPS=()
    REMEDIATE_EXISTING_IPS=()
    REMEDIATE_INVALID_IPS=()

    local ip
    # Always precompute dry-run Nginx & UFW preview rules for valid actionable IPs
    # so the GUI consumes authoritative rules from Bash with zero Python duplication.
    for ip in "${ACTIONABLE_IPS[@]}"; do
        if allowlist_contains "$ip"; then
            continue
        fi
        if ! remediate_is_valid_ip "$ip"; then
            continue
        fi
        REMEDIATE_NGINX_RULES+=("$(remediate_format_rule "nginx" "$ip")")
        REMEDIATE_UFW_RULES+=("$(remediate_format_rule "ufw" "$ip")")
    done

    if [[ -n "${REMEDIATE_MODE:-}" ]]; then
        if [[ "$REMEDIATE_MODE" == "nginx" ]]; then
            if [[ "${#REMEDIATE_NGINX_RULES[@]}" -gt 0 ]]; then
                REMEDIATE_ACTIVE_RULES=("${REMEDIATE_NGINX_RULES[@]}")
            fi
        else
            if [[ "${#REMEDIATE_UFW_RULES[@]}" -gt 0 ]]; then
                REMEDIATE_ACTIVE_RULES=("${REMEDIATE_UFW_RULES[@]}")
            fi
        fi

        if [[ "${#ACTIONABLE_IPS[@]}" -gt 0 ]]; then
            if [[ "$REMEDIATE_APPLY" -eq 1 ]]; then
                case "$REMEDIATE_MODE" in
                    nginx) remediate_apply_nginx ;;
                    ufw)   remediate_apply_ufw ;;
                esac
            elif [[ -n "$REMEDIATE_OUT" ]]; then
                remediate_write_file "$REMEDIATE_MODE" "$REMEDIATE_OUT"
            else
                for ip in "${ACTIONABLE_IPS[@]}"; do
                    if allowlist_contains "$ip"; then
                        continue
                    fi
                    if ! remediate_is_valid_ip "$ip"; then
                        REMEDIATE_LOG_LINES+=("  [WARN] Skipping invalid IP token: $ip")
                        REMEDIATE_INVALID_IPS+=("$ip")
                        continue
                    fi
                    REMEDIATE_LOG_LINES+=("    $(remediate_format_rule "$REMEDIATE_MODE" "$ip")")
                done
            fi
        fi
    fi

    local mode_json="null" out_json="null"
    [[ -n "${REMEDIATE_MODE:-}" ]] && mode_json="$(json_quote "$REMEDIATE_MODE")"
    [[ -n "${REMEDIATE_OUT:-}" ]]  && out_json="$(json_quote "$REMEDIATE_OUT")"

    local rules_json="[]" nginx_json="[]" ufw_json="[]"
    local added_json="[]" existing_json="[]" invalid_json="[]"

    [[ "${#REMEDIATE_ACTIVE_RULES[@]}" -gt 0 ]] && rules_json="$(json_string_array "${REMEDIATE_ACTIVE_RULES[@]}")"
    [[ "${#REMEDIATE_NGINX_RULES[@]}" -gt 0 ]]  && nginx_json="$(json_string_array "${REMEDIATE_NGINX_RULES[@]}")"
    [[ "${#REMEDIATE_UFW_RULES[@]}" -gt 0 ]]    && ufw_json="$(json_string_array "${REMEDIATE_UFW_RULES[@]}")"
    [[ "${#REMEDIATE_ADDED_IPS[@]}" -gt 0 ]]    && added_json="$(json_string_array "${REMEDIATE_ADDED_IPS[@]}")"
    [[ "${#REMEDIATE_EXISTING_IPS[@]}" -gt 0 ]] && existing_json="$(json_string_array "${REMEDIATE_EXISTING_IPS[@]}")"
    [[ "${#REMEDIATE_INVALID_IPS[@]}" -gt 0 ]]  && invalid_json="$(json_string_array "${REMEDIATE_INVALID_IPS[@]}")"

    JSON_REMEDIATION_BLOCK=$(printf '{"mode":%s,"apply":%s,"output_file":%s,"rules":%s,"nginx_rules":%s,"ufw_rules":%s,"added":%s,"existing":%s,"invalid":%s}' \
        "$mode_json" \
        "$(json_bool "$REMEDIATE_APPLY")" \
        "$out_json" \
        "$rules_json" \
        "$nginx_json" \
        "$ufw_json" \
        "$added_json" \
        "$existing_json" \
        "$invalid_json")
}

# Render human-readable remediation section.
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

    if [[ "$REMEDIATE_APPLY" -eq 0 && -z "$REMEDIATE_OUT" ]]; then
        echo "  Suggested rules (pass --remediate-out <file> to write idempotently):"
    fi

    local line
    for line in "${REMEDIATE_LOG_LINES[@]}"; do
        printf '%s\n' "$line"
    done

    if [[ "$REMEDIATE_APPLY" -eq 1 || -n "$REMEDIATE_OUT" ]]; then
        printf "  Summary: %d added, %d already present, %d invalid skipped\n" \
            "${#REMEDIATE_ADDED_IPS[@]}" "${#REMEDIATE_EXISTING_IPS[@]}" "${#REMEDIATE_INVALID_IPS[@]}"
    fi
}
