# shellcheck shell=bash
# =============================================================================
# lib/state.sh - Incremental log state tracking (inode + line offset)
#
# Tracks the log file's OS inode and last processed line number in a local
# key=value state file so scheduled runs only process newly appended lines
# and automatically detect log rotation (new inode or truncated file).
# =============================================================================

# Return the numeric inode of a file (supports both GNU/Linux and BSD/macOS stat)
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

# Count lines accurately even when the last line has no trailing newline
state_count_lines() {
    local file="$1"
    awk 'END {print NR}' "$file"
}

# Safely parse saved INODE and LAST_LINE without sourcing the state file
# Populates global SAVED_INODE and SAVED_LAST_LINE (empty if missing/corrupt)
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
    while IFS='=' read -r key val; do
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

# Atomically persist inode and last processed line number to the state file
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

    tmp_state=$(mktemp "$state_dir/.nginx_state.XXXXXX") || die "Could not create temp state file."
    {
        printf 'INODE=%s\n' "$inode"
        printf 'LAST_LINE=%s\n' "$last_line"
        printf 'LOG_FILE=%s\n' "$log_file"
        printf 'UPDATED_AT=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
    } > "$tmp_state"

    mv -f "$tmp_state" "$state_file" || {
        rm -f "$tmp_state"
        die "Could not update state file: $state_file"
    }
}

# Determine which line slice to analyze in --since-last-run mode.
# Sets globals:
#   CURRENT_INODE  - inode of LOG_FILE
#   CURRENT_LINES  - total line count of LOG_FILE
#   START_LINE     - 1-based line offset to pass to `tail -n +OFFSET` (0 if nothing new)
#   NEW_LINE_COUNT - number of new lines to process
#   STATE_NOTE     - human-readable summary shown in the report
state_plan_incremental() {
    local log_file="$1"
    local state_file="$2"

    CURRENT_INODE=$(state_get_inode "$log_file")
    CURRENT_LINES=$(state_count_lines "$log_file")
    state_load "$state_file"

    if [[ -z "$SAVED_INODE" ]]; then
        if [[ -f "$state_file" ]]; then
            STATE_NOTE="State file unreadable or corrupt; resetting to line 1 ($CURRENT_LINES new line(s))."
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

    # Detect log rotation via inode change (standard move-and-create rotation)
    if [[ "$CURRENT_INODE" != "$SAVED_INODE" ]]; then
        STATE_NOTE="Log rotation detected (inode changed: $SAVED_INODE -> $CURRENT_INODE); resetting to line 1 ($CURRENT_LINES new line(s))."
        if [[ "$CURRENT_LINES" -eq 0 ]]; then
            START_LINE=0
            NEW_LINE_COUNT=0
        else
            START_LINE=1
            NEW_LINE_COUNT="$CURRENT_LINES"
        fi
        return 0
    fi

    # Detect copytruncate rotation (same inode, but file shrank)
    if (( CURRENT_LINES < SAVED_LAST_LINE )); then
        STATE_NOTE="Log rotation/truncation detected (lines shrank: $SAVED_LAST_LINE -> $CURRENT_LINES); resetting to line 1 ($CURRENT_LINES new line(s))."
        if [[ "$CURRENT_LINES" -eq 0 ]]; then
            START_LINE=0
            NEW_LINE_COUNT=0
        else
            START_LINE=1
            NEW_LINE_COUNT="$CURRENT_LINES"
        fi
        return 0
    fi

    # Same inode and no growth since last run
    if (( CURRENT_LINES == SAVED_LAST_LINE )); then
        START_LINE=0
        NEW_LINE_COUNT=0
        STATE_NOTE="0 new lines since last run (inode $CURRENT_INODE, last line $SAVED_LAST_LINE)."
        return 0
    fi

    # Normal incremental growth: analyze only lines after SAVED_LAST_LINE
    START_LINE=$((SAVED_LAST_LINE + 1))
    NEW_LINE_COUNT=$((CURRENT_LINES - SAVED_LAST_LINE))
    STATE_NOTE="Incremental run: analyzing $NEW_LINE_COUNT new line(s) (lines $START_LINE-$CURRENT_LINES)."
}
