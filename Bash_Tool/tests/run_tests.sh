#!/usr/bin/env bash
# =============================================================================
# tests/run_tests.sh - Automated test suite for Nginx Log Analyzer v2.0
#
# Pure Bash test suite (no third-party test runner required). Uses isolated
# fixtures inside a temporary directory that is always cleaned up via `trap`.
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOL_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TOOL="$TOOL_DIR/tool.sh"
SAMPLE_LOG="$TOOL_DIR/sample_access.log"

TEST_TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TEST_TMPDIR"' EXIT

PASS_COUNT=0
FAIL_COUNT=0

# ---------- Minimal assertion helpers ----------
pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '[PASS] %s\n' "$1"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '[FAIL] %s\n' "$1" >&2
    if [[ -n "${2:-}" ]]; then
        printf '       Detail: %s\n' "$2" >&2
    fi
}

assert_contains() {
    local haystack="$1" needle="$2" label="$3"
    if grep -Fq -- "$needle" <<< "$haystack"; then
        pass "$label"
    else
        fail "$label" "Expected output to contain: '$needle'"
    fi
}

assert_not_contains() {
    local haystack="$1" needle="$2" label="$3"
    if ! grep -Fq -- "$needle" <<< "$haystack"; then
        pass "$label"
    else
        fail "$label" "Expected output NOT to contain: '$needle'"
    fi
}

assert_eq() {
    local actual="$1" expected="$2" label="$3"
    if [[ "$actual" == "$expected" ]]; then
        pass "$label"
    else
        fail "$label" "Expected '$expected', got '$actual'"
    fi
}

assert_fails() {
    local label="$1"
    shift
    local out="" rc=0
    out=$("$@" 2>&1) || rc=$?
    if [[ "$rc" -ne 0 && "$out" == *"[ERROR]"* ]]; then
        pass "$label"
    else
        fail "$label" "Expected non-zero exit with [ERROR], got rc=$rc"
    fi
}

# ---------- 1. Phase 1 Backwards Compatibility ----------
test_phase1_compat() {
    local out report_out="$TEST_TMPDIR/phase1_report.txt"

    out=$("$TOOL" -f "$SAMPLE_LOG")
    assert_contains "$out" "Valid requests:        134" "Phase 1: reports 134 valid requests on sample_access.log"
    assert_contains "$out" "Skipped lines:         1" "Phase 1: reports 1 skipped corrupted line"
    assert_contains "$out" "203.0.113.50" "Phase 1: flags 203.0.113.50 in security findings"
    assert_contains "$out" "198.51.100.23" "Phase 1: flags 198.51.100.23 scanner"
    assert_not_contains "$out" "=== ALLOWLIST" "Phase 1: omits Phase 2 allowlist section when flag unused"
    assert_not_contains "$out" "=== WEBHOOK ALERTS" "Phase 1: omits Phase 2 webhook section when flag unused"
    assert_not_contains "$out" "=== REMEDIATION" "Phase 1: omits Phase 2 remediation section when flag unused"

    out=$("$TOOL" -f "$SAMPLE_LOG" -n 3 -t 20 -o "$report_out")
    assert_contains "$out" "TOP 3 IP ADDRESSES" "Phase 1: -n 3 adjusts top-N headings"
    assert_contains "$out" "IPs with >= 20 client errors" "Phase 1: -t 20 updates 4xx threshold"
    assert_contains "$out" "Report saved to: $report_out" "Phase 1: -o writes report file"
    if [[ -s "$report_out" ]]; then
        pass "Phase 1: -o output file exists and is non-empty"
    else
        fail "Phase 1: -o output file exists and is non-empty"
    fi

    out=$("$TOOL" -h)
    assert_contains "$out" "USAGE:" "Phase 1: -h prints usage help and exits 0"
}

# ---------- 2. Corrupted Lines & Clean Log Safety ----------
test_corrupted_and_clean_logs() {
    local mixed_log="$TEST_TMPDIR/mixed.log"
    local clean_log="$TEST_TMPDIR/clean.log"
    local bad_log="$TEST_TMPDIR/bad.log"
    local out

    cat << 'EOF' > "$mixed_log"
10.0.0.1 - - [11/Dec/2026:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"
this line is totally corrupted
another broken line without quotes
10.0.0.2 - - [11/Dec/2026:10:00:02 +0000] "GET /about HTTP/1.1" 200 256 "-" "Mozilla/5.0"
10.0.0.3 - - [11/Dec/2026:10:00:03 +0000] "GET /badstatus HTTP/1.1" ABC 100 "-" "Mozilla/5.0"
EOF

    out=$("$TOOL" -f "$mixed_log")
    assert_contains "$out" "Valid requests:        2" "Corrupted handling: counts 2 valid entries"
    assert_contains "$out" "Skipped lines:         3" "Corrupted handling: skips and counts 3 malformed lines"

    printf '10.0.0.1 - - [11/Dec/2026:10:00:01 +0000] "GET /ok HTTP/1.1" 200 128 "-" "Mozilla/5.0"\n' > "$clean_log"
    out=$("$TOOL" -f "$clean_log")
    assert_contains "$out" "Valid requests:        1" "Clean log: succeeds under set -euo pipefail with 0 alerts"

    printf 'not an nginx log line at all\n' > "$bad_log"
    assert_fails "Corrupted handling: rejects file with 0 valid entries" "$TOOL" -f "$bad_log"
}

# ---------- 3. Incremental State Tracking (--since-last-run) ----------
test_incremental_state() {
    local inc_log="$TEST_TMPDIR/inc.log"
    local state_file="$TEST_TMPDIR/inc.state"
    local out

    cat << 'EOF' > "$inc_log"
10.1.0.1 - - [11/Dec/2026:09:00:01 +0000] "GET /home HTTP/1.1" 200 100 "-" "Mozilla/5.0"
10.1.0.2 - - [11/Dec/2026:09:00:02 +0000] "GET /docs HTTP/1.1" 200 200 "-" "Mozilla/5.0"
10.1.0.3 - - [11/Dec/2026:09:00:03 +0000] "GET /api HTTP/1.1" 200 300 "-" "Mozilla/5.0"
EOF

    out=$("$TOOL" -f "$inc_log" --since-last-run --state-file "$state_file")
    assert_contains "$out" "Valid requests:        3" "Incremental Run 1: processes all 3 initial lines"
    assert_contains "$(cat "$state_file")" "LAST_LINE=3" "Incremental Run 1: saves LAST_LINE=3 in state file"

    out=$("$TOOL" -f "$inc_log" --since-last-run --state-file "$state_file")
    assert_contains "$out" "0 new lines" "Incremental Run 2: reports 0 new lines when file unchanged"

    cat << 'EOF' >> "$inc_log"
198.51.100.99 - - [11/Dec/2026:09:05:01 +0000] "GET /.env HTTP/1.1" 404 120 "-" "curl/8.4.0"
198.51.100.99 - - [11/Dec/2026:09:05:02 +0000] "GET /wp-login.php HTTP/1.1" 404 120 "-" "curl/8.4.0"
EOF

    out=$("$TOOL" -f "$inc_log" --since-last-run --state-file "$state_file")
    assert_contains "$out" "Valid requests:        2" "Incremental Run 3: processes only the 2 newly appended lines"
    assert_contains "$out" "lines 4-5" "Incremental Run 3: reports exact line offset slice (4-5)"
    assert_contains "$(cat "$state_file")" "LAST_LINE=5" "Incremental Run 3: updates LAST_LINE=5"
}

# ---------- 4. Simulated Log Rotation (Inode Change & Copytruncate) ----------
test_log_rotation() {
    local rot_log="$TEST_TMPDIR/rot.log"
    local rot_old="$TEST_TMPDIR/rot.log.1"
    local state_file="$TEST_TMPDIR/rot.state"
    local out

    cat << 'EOF' > "$rot_log"
10.2.0.1 - - [11/Dec/2026:10:00:01 +0000] "GET /a HTTP/1.1" 200 100 "-" "Mozilla/5.0"
10.2.0.1 - - [11/Dec/2026:10:00:02 +0000] "GET /b HTTP/1.1" 200 100 "-" "Mozilla/5.0"
10.2.0.1 - - [11/Dec/2026:10:00:03 +0000] "GET /c HTTP/1.1" 200 100 "-" "Mozilla/5.0"
EOF
    "$TOOL" -f "$rot_log" --since-last-run --state-file "$state_file" >/dev/null

    # Simulate standard logrotate: rename old file and create brand-new inode
    mv "$rot_log" "$rot_old"
    printf '10.2.0.9 - - [11/Dec/2026:11:00:01 +0000] "GET /rotated HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n' > "$rot_log"
    out=$("$TOOL" -f "$rot_log" --since-last-run --state-file "$state_file")
    assert_contains "$out" "inode changed" "Log rotation (inode): detects new inode and resets to line 1"
    assert_contains "$out" "Valid requests:        1" "Log rotation (inode): analyzes new file from line 1"

    # Grow to 3 lines, bookmark, then simulate copytruncate (same inode, shrank to 1 line)
    printf '10.2.0.9 - - [11/Dec/2026:11:00:02 +0000] "GET /2 HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n' >> "$rot_log"
    printf '10.2.0.9 - - [11/Dec/2026:11:00:03 +0000] "GET /3 HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n' >> "$rot_log"
    "$TOOL" -f "$rot_log" --since-last-run --state-file "$state_file" >/dev/null

    printf '10.2.0.9 - - [11/Dec/2026:12:00:01 +0000] "GET /truncated HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n' > "$rot_log"
    out=$("$TOOL" -f "$rot_log" --since-last-run --state-file "$state_file")
    assert_contains "$out" "lines shrank" "Log rotation (copytruncate): detects file truncation on same inode"
    assert_contains "$out" "Valid requests:        1" "Log rotation (copytruncate): resets to line 1"

    # Corrupted state file recovery
    printf 'CORRUPT_DATA_WITHOUT_INODE\n' > "$state_file"
    out=$("$TOOL" -f "$rot_log" --since-last-run --state-file "$state_file")
    assert_contains "$out" "resetting to line 1" "State recovery: resets cleanly when state file is corrupted"
}

# ---------- 5. Allowlist Exclusion & Prefix Safety ----------
test_allowlist() {
    local allow_file="$TEST_TMPDIR/allowlist.txt"
    local prefix_file="$TEST_TMPDIR/prefix_allowlist.txt"
    local out

    # Include comments, blank lines, inline comments, and Windows CRLF ending
    printf '# Trusted IPs\r\n\r\n127.0.0.1 # localhost\r\n203.0.113.50 # test skip\r\n' > "$allow_file"
    out=$("$TOOL" -f "$SAMPLE_LOG" --allowlist "$allow_file")
    assert_contains "$out" "Flagged IPs skipped:         1" "Allowlist: reports 1 flagged IP skipped"
    assert_contains "$out" "[SKIP]  203.0.113.50" "Allowlist: skips 203.0.113.50"
    assert_contains "$out" "[QUEUE] 198.51.100.23" "Allowlist: keeps non-allowlisted 198.51.100.23 queued"
    assert_not_contains "$out" "[QUEUE] 203.0.113.50" "Allowlist: does not queue allowlisted 203.0.113.50"

    # Prefix decoy must NOT match 203.0.113.50
    printf '203.0.113.5\n' > "$prefix_file"
    out=$("$TOOL" -f "$SAMPLE_LOG" --allowlist "$prefix_file")
    assert_contains "$out" "Flagged IPs skipped:         0" "Allowlist: exact match prevents prefix false positives"
    assert_contains "$out" "[QUEUE] 203.0.113.50" "Allowlist: 203.0.113.50 stays queued when only 203.0.113.5 is listed"
}

# ---------- 6. Webhook Alerting & Cooldown Suppression ----------
test_webhook_cooldown() {
    local allow_file="$TEST_TMPDIR/alert_allow.txt"
    local history_file="$TEST_TMPDIR/test.alerts"
    local fail_history="$TEST_TMPDIR/fail.alerts"
    local out

    printf '203.0.113.50\n' > "$allow_file"

    # Run 1: dry-run prints JSON for 198.51.100.23 only (203.0.113.50 is allowlisted)
    out=$("$TOOL" -f "$SAMPLE_LOG" --allowlist "$allow_file" --alert-dry-run --alert-history "$history_file")
    assert_contains "$out" "[DRY-RUN]    198.51.100.23" "Webhook Run 1: prints dry-run JSON payload for actionable IP"
    assert_contains "$out" '"content":"[Nginx Alert]' "Webhook Run 1: payload contains Discord content field"
    assert_contains "$out" '"text":"[Nginx Alert]' "Webhook Run 1: payload contains Slack text field"
    assert_not_contains "$out" "[DRY-RUN]    203.0.113.50" "Webhook Run 1: excludes allowlisted IP from alerts"

    # Run 2: cooldown suppresses duplicate alert
    out=$("$TOOL" -f "$SAMPLE_LOG" --allowlist "$allow_file" --alert-dry-run --alert-history "$history_file")
    assert_contains "$out" "[SUPPRESSED] 198.51.100.23" "Webhook Run 2: suppresses repeat IP within cooldown"
    assert_contains "$out" "already alerted within cooldown" "Webhook Run 2: notes cooldown suppression"

    # Run 3: --cooldown 0 allows immediate re-alert
    out=$("$TOOL" -f "$SAMPLE_LOG" --allowlist "$allow_file" --alert-dry-run --cooldown 0 --alert-history "$history_file")
    assert_contains "$out" "[DRY-RUN]    198.51.100.23" "Webhook Run 3: --cooldown 0 re-alerts immediately"

    # Graceful network/HTTP failure without crashing the report
    out=$("$TOOL" -f "$SAMPLE_LOG" --allowlist "$allow_file" --webhook "http://127.0.0.1:1/hook" --alert-history "$fail_history")
    assert_contains "$out" "[FAILED]     198.51.100.23" "Webhook failure: handles failed curl gracefully without crashing"
    if [[ ! -f "$fail_history" ]]; then
        pass "Webhook failure: does not record failed alert in cooldown history"
    else
        fail "Webhook failure: does not record failed alert in cooldown history"
    fi
}

# ---------- 7. Idempotent Remediation Output ----------
test_remediation() {
    local allow_file="$TEST_TMPDIR/rem_allow.txt"
    local nginx_out="$TEST_TMPDIR/blocklist.conf"
    local ufw_out="$TEST_TMPDIR/ufw_rules.sh"
    local injected_log="$TEST_TMPDIR/injected.log"
    local injected_out="$TEST_TMPDIR/injected_blocklist.conf"
    local out count

    printf '203.0.113.50\n' > "$allow_file"

    # Nginx run 1
    out=$("$TOOL" -f "$SAMPLE_LOG" --allowlist "$allow_file" --remediate nginx --remediate-out "$nginx_out")
    assert_contains "$out" "[ADDED]    198.51.100.23" "Remediation (nginx) Run 1: adds deny rule for actionable IP"
    assert_contains "$(cat "$nginx_out")" "deny 198.51.100.23;" "Remediation (nginx) Run 1: writes valid Nginx deny directive"
    assert_not_contains "$(cat "$nginx_out")" "203.0.113.50" "Remediation (nginx) Run 1: excludes allowlisted IP"

    # Nginx run 2 (idempotency: zero duplicates)
    out=$("$TOOL" -f "$SAMPLE_LOG" --allowlist "$allow_file" --remediate nginx --remediate-out "$nginx_out")
    assert_contains "$out" "[EXISTS]   198.51.100.23" "Remediation (nginx) Run 2: recognizes existing rule"
    count=$(grep -Fc "deny 198.51.100.23;" "$nginx_out")
    assert_eq "$count" "1" "Remediation (nginx) Run 2: zero duplicate deny lines"

    # UFW dry-run file idempotency
    "$TOOL" -f "$SAMPLE_LOG" --allowlist "$allow_file" --remediate ufw --remediate-out "$ufw_out" >/dev/null
    "$TOOL" -f "$SAMPLE_LOG" --allowlist "$allow_file" --remediate ufw --remediate-out "$ufw_out" >/dev/null
    count=$(grep -Fc "ufw insert 1 deny from 198.51.100.23" "$ufw_out")
    assert_eq "$count" "1" "Remediation (ufw): idempotent output with zero duplicates"

    # Malformed IP token injection protection
    printf '1.2.3.4;allow_all - - [11/Dec/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 100 "-" "sqlmap/1.7"\n' > "$injected_log"
    out=$("$TOOL" -f "$injected_log" --remediate nginx --remediate-out "$injected_out")
    assert_contains "$out" "Skipping invalid IP token" "Remediation safety: rejects non-IP token before writing config"
    assert_not_contains "$(cat "$injected_out")" "allow_all" "Remediation safety: prevents Nginx directive injection"
}

# ---------- 8. Invalid CLI Flags & Validation ----------
test_cli_errors() {
    assert_fails "CLI validation: unknown flag rejected" "$TOOL" --does-not-exist
    assert_fails "CLI validation: missing log file rejected" "$TOOL" -f "$TEST_TMPDIR/missing.log"
    assert_fails "CLI validation: -n 0 rejected" "$TOOL" -f "$SAMPLE_LOG" -n 0
    assert_fails "CLI validation: non-numeric -t rejected" "$TOOL" -f "$SAMPLE_LOG" -t abc
    assert_fails "CLI validation: missing allowlist rejected" "$TOOL" -f "$SAMPLE_LOG" --allowlist "$TEST_TMPDIR/no_allow.txt"
    assert_fails "CLI validation: non-http webhook rejected" "$TOOL" -f "$SAMPLE_LOG" --webhook "file:///etc/passwd"
    assert_fails "CLI validation: negative cooldown rejected" "$TOOL" -f "$SAMPLE_LOG" --cooldown -10
    assert_fails "CLI validation: invalid remediation mode rejected" "$TOOL" -f "$SAMPLE_LOG" --remediate iptables
    assert_fails "CLI validation: --apply without --remediate rejected" "$TOOL" -f "$SAMPLE_LOG" --apply
    assert_fails "CLI validation: --remediate-out without --remediate rejected" "$TOOL" -f "$SAMPLE_LOG" --remediate-out "$TEST_TMPDIR/x.conf"

    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        assert_fails "CLI validation: --apply requires root privileges" "$TOOL" -f "$SAMPLE_LOG" --remediate nginx --apply
    fi
}

# ---------- Run all tests ----------
main() {
    echo "Running Nginx Log Analyzer v2.0 Test Suite..."
    echo

    test_phase1_compat
    test_corrupted_and_clean_logs
    test_incremental_state
    test_log_rotation
    test_allowlist
    test_webhook_cooldown
    test_remediation
    test_cli_errors

    echo
    printf 'Results: %d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
    if [[ "$FAIL_COUNT" -ne 0 ]]; then
        exit 1
    fi
}

main "$@"
