# shellcheck shell=bash
# =============================================================================
# lib/state.sh - Incremental log state tracking (inode + line offset)
#
# Tracks the log file's OS inode and last processed line number in a local
# key=value state file so scheduled cron runs only process newly appended lines
# and automatically detect log rotation (inode change or file truncation).
# =============================================================================

# Return numeric inode of a file (GNU/Linux stat with BSD/macOS fallback)
state_get_inode() {
    local file="$1"
    local inode=""

    if inode=$(stat -c '%i' "$file" 2>/dev/null); then
        printf '%s\n' "$inode"
    elif inode=$(stat -f '%i' "$file" 2>/dev/null); then
        printf '%s\n' "$inode"
    else
        die "Could not determine inode for: $file"
    fi
}

# Safely parse INODE and LAST_LINE from state file without sourcing it.
# Sets globals: SAVED_INODE, SAVED_LAST_LINE (empty if missing/corrupt).
state_load() {
    local state_file="$1"
    SAVED_INODE=""
    SAVED_LAST_LINE=""

    if [[ ! -f "$state_file" ]]; then
        return 0
    fi
    if [[ ! -r "$state_file" ]]; then
        die "Cannot read state file: $state_file"
    fi

    local key val inode="" last_line=""
    while IFS='=' read -r key val || [[ -n "$key" ]]; do
        val="${val%$'\r'}"
        case "$key" in
            INODE)     inode="$val" ;;
            LAST_LINE) last_line="$val" ;;
        esac
    done < "$state_file"

    if [[ "$inode" =~ ^[0-9]+$ && "$last_line" =~ ^[0-9]+$ ]]; then
        SAVED_INODE="$inode"
        SAVED_LAST_LINE="$last_line"
    fi
}

# Atomically save inode and last processed line count to state_file.
state_save() {
    local state_file="$1"
    local inode="$2"
    local last_line="$3"
    local log_file="$4"
    local state_dir tmp_state

    state_dir="$(dirname "$state_file")"
    if [[ ! -d "$state_dir" || ! -w "$state_dir" ]]; then
        die "Cannot write state file in directory: $state_dir"
    fi

    tmp_state=$(mktemp "$state_dir/.nginx_sentinel_state.XXXXXX") \
        || die "Could not create temporary state file."
    {
        printf 'INODE=%s\n' "$inode"
        printf 'LAST_LINE=%s\n' "$last_line"
        printf 'LOG_FILE=%s\n' "$log_file"
        printf 'UPDATED_AT=%s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    } > "$tmp_state"

    if ! mv -f "$tmp_state" "$state_file"; then
        rm -f "$tmp_state"
        die "Could not update state file: $state_file"
    fi
}

# Plan which lines to read in --since-last-run mode.
# Args: <original_log_path_for_inode> <readable_plain_source_file> <state_file>
# Sets globals:
#   CURRENT_INODE, CURRENT_LINES, START_LINE, NEW_LINE_COUNT,
#   LOG_ROTATED (0|1), STATE_NOTE
state_plan_incremental() {
    local inode_file="$1"
    local plain_source="$2"
    local state_file="$3"

    CURRENT_INODE=$(state_get_inode "$inode_file")
    CURRENT_LINES=$(count_lines "$plain_source")
    LOG_ROTATED=0
    state_load "$state_file"

    if [[ -z "$SAVED_INODE" ]]; then
        if [[ -f "$state_file" ]]; then
            STATE_NOTE="State file corrupt or empty; resetting to line 1 ($CURRENT_LINES new line(s))."
        else
            STATE_NOTE="First incremental run; analyzing from line 1 ($CURRENT_LINES new line(s))."
        fi
        if [[ "$CURRENT_LINES" -eq 0 ]]; then
            START_LINE=0
            NEW_LINE_COUNT=0
        else
            START_LINE=1
            NEW_LINE_COUNT="$CURRENT_LINES"
        fi
        return 0
    fi

    # Detect rename/create log rotation (inode changed)
    if [[ "$CURRENT_INODE" != "$SAVED_INODE" ]]; then
        LOG_ROTATED=1
        STATE_NOTE="Log rotation detected (inode changed: $SAVED_INODE -> $CURRENT_INODE); reset to line 1 ($CURRENT_LINES new line(s))."
        if [[ "$CURRENT_LINES" -eq 0 ]]; then
            START_LINE=0
            NEW_LINE_COUNT=0
        else
            START_LINE=1
            NEW_LINE_COUNT="$CURRENT_LINES"
        fi
        return 0
    fi

    # Detect copytruncate rotation (same inode, file shrank)
    if (( CURRENT_LINES < SAVED_LAST_LINE )); then
        LOG_ROTATED=1
        STATE_NOTE="Log rotation/truncation detected (lines shrank: $SAVED_LAST_LINE -> $CURRENT_LINES); reset to line 1 ($CURRENT_LINES new line(s))."
        if [[ "$CURRENT_LINES" -eq 0 ]]; then
            START_LINE=0
            NEW_LINE_COUNT=0
        else
            START_LINE=1
            NEW_LINE_COUNT="$CURRENT_LINES"
        fi
        return 0
    fi

    # Same inode, no new lines appended
    if (( CURRENT_LINES == SAVED_LAST_LINE )); then
        START_LINE=0
        NEW_LINE_COUNT=0
        STATE_NOTE="No new log entries since last run (inode $CURRENT_INODE, line $SAVED_LAST_LINE)."
        return 0
    fi

    # Normal incremental growth
    START_LINE=$(( SAVED_LAST_LINE + 1 ))
    NEW_LINE_COUNT=$(( CURRENT_LINES - SAVED_LAST_LINE ))
    STATE_NOTE="Incremental run: analyzing $NEW_LINE_COUNT new line(s) (lines $START_LINE-$CURRENT_LINES)."
}
