"""Automated pytest suite for Nginx Sentinel (Bash CLI + Python bridge).

Covers:
  - Plain .log and compressed .gz parsing
  - Corrupted line skipping and RFC 8259 JSON escaping
  - Full --json schema contract validation
  - Incremental --since-last-run offset tracking and log rotation (inode + copytruncate)
  - Exact-match allowlist exclusion (including prefix-collision safety)
  - Deduplicated webhook dry-run payloads and cooldown suppression
  - Idempotent Nginx & UFW rule generation (no duplicates, strict IP validation)
  - CLI validation and error handling (missing files, invalid flags, non-root --apply)
  - Python gui/bridge.py integration, temp-file cleanup, and error propagation
"""

from __future__ import annotations

import gzip
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
SENTINEL_ROOT = TESTS_DIR.parent
CLI_PATH = SENTINEL_ROOT / "bin" / "nginx-sentinel.sh"
FIXTURES_DIR = TESTS_DIR / "fixtures"
SAMPLE_LOG = FIXTURES_DIR / "sample_access.log"
SAMPLE_LOG_GZ = FIXTURES_DIR / "sample_access.log.gz"
GUI_DIR = SENTINEL_ROOT / "gui"

if str(GUI_DIR) not in sys.path:
    sys.path.insert(0, str(GUI_DIR))

import bridge  # noqa: E402


REQUIRED_JSON_KEYS = {
    "version",
    "summary",
    "top_ips",
    "top_paths",
    "methods",
    "top_user_agents",
    "status_classes",
    "top_status_codes",
    "hourly_requests",
    "findings",
    "allowlisted_ips",
    "alerts",
    "remediation",
}


def run_cli(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run bin/nginx-sentinel.sh directly without a shell."""
    proc = subprocess.run(
        [str(CLI_PATH), *args],
        shell=False,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"CLI failed (rc={proc.returncode})\n"
            f"CMD: {[str(CLI_PATH), *args]}\n"
            f"STDERR: {proc.stderr}\nSTDOUT: {proc.stdout}"
        )
    return proc


def run_cli_json(*args: str) -> dict:
    proc = run_cli(*args, "--json")
    return json.loads(proc.stdout)


# ---------------------------------------------------------------------------
# 1. Core Parsing, .gz Support, Skipped Lines & JSON Schema
# ---------------------------------------------------------------------------


def test_plain_log_text_report_and_output_file(tmp_path: Path) -> None:
    report_out = tmp_path / "report.txt"
    proc = run_cli("-f", str(SAMPLE_LOG), "-o", str(report_out))

    assert "NGINX SENTINEL ANALYSIS REPORT" in proc.stdout
    assert "Valid requests:" in proc.stdout
    assert "134" in proc.stdout
    assert "Skipped lines:" in proc.stdout
    assert "=== SECURITY FINDINGS ===" in proc.stdout
    assert report_out.is_file()
    saved = report_out.read_text(encoding="utf-8")
    assert "NGINX SENTINEL ANALYSIS REPORT" in saved
    assert "203.0.113.50" in saved


def test_plain_log_json_schema_and_metrics() -> None:
    data = run_cli_json("-f", str(SAMPLE_LOG), "-n", "5", "-t", "5")

    assert REQUIRED_JSON_KEYS.issubset(data.keys())

    summary = data["summary"]
    assert summary["valid_requests"] == 134
    assert summary["skipped_lines"] == 1
    assert summary["unique_ips"] == 8
    assert summary["top_n"] == 5
    assert summary["threshold"] == 5
    assert summary["total_flagged_ips"] == 2
    assert summary["actionable_threats"] == 2
    assert summary["incremental"] is False
    assert summary["log_rotated"] is False
    assert summary["first_request"].startswith("01/Dec/2026:03:04:16")
    assert summary["last_request"].startswith("01/Dec/2026:22:54:49")

    assert len(data["top_ips"]) == 5
    assert len(data["top_paths"]) == 5
    assert len(data["top_status_codes"]) == 5
    assert any(item["class"] == "2xx" and item["count"] == 86 for item in data["status_classes"])
    assert len(data["hourly_requests"]) > 0

    flagged = {item["ip"]: item for item in data["findings"]["flagged_ips"]}
    assert set(flagged.keys()) == {"203.0.113.50", "198.51.100.23"}
    assert flagged["203.0.113.50"]["fourxx_errors"] == 10
    assert flagged["203.0.113.50"]["attack_hits"] == 7
    assert flagged["203.0.113.50"]["allowlisted"] is False
    assert flagged["198.51.100.23"]["scanner_hits"] == 4
    assert flagged["198.51.100.23"]["attack_hits"] >= 2


def test_gzip_log_matches_plain_log_metrics() -> None:
    plain = run_cli_json("-f", str(SAMPLE_LOG))
    gz = run_cli_json("-f", str(SAMPLE_LOG_GZ))

    for field in (
        "valid_requests",
        "skipped_lines",
        "unique_ips",
        "data_sent_bytes",
        "data_sent_mb",
        "first_request",
        "last_request",
        "total_flagged_ips",
        "actionable_threats",
    ):
        assert gz["summary"][field] == plain["summary"][field]

    assert gz["top_ips"] == plain["top_ips"]
    assert gz["status_classes"] == plain["status_classes"]
    assert gz["findings"] == plain["findings"]


def test_corrupted_lines_and_special_chars_json_escaping(tmp_path: Path) -> None:
    custom_log = tmp_path / "weird.log"
    custom_log.write_text(
        "\n".join(
            [
                "corrupted line #1 without quotes",
                "another broken line 999",
                '198.51.100.77 - - [01/Dec/2026:10:00:01 +0000] "GET /path\\with\\backslash?q=<script>alert(1)</script> HTTP/1.1" 404 123 "-" "Nikto/2.1.6\\test\ttab"',
                '198.51.100.77 - - [01/Dec/2026:10:00:02 +0000] "GET /../etc/passwd HTTP/1.1" 403 123 "-" "Mozilla/5.0"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    data = run_cli_json("-f", str(custom_log), "-t", "2")
    assert data["summary"]["valid_requests"] == 2
    assert data["summary"]["skipped_lines"] == 2
    assert data["findings"]["attack_requests_total"] == 2
    assert data["findings"]["scanner_agents"][0]["ip"] == "198.51.100.77"
    assert "\\test\ttab" in data["findings"]["scanner_agents"][0]["user_agent"]


# ---------------------------------------------------------------------------
# 2. Incremental State Tracking & Log Rotation
# ---------------------------------------------------------------------------


def test_since_last_run_incremental_and_inode_rotation(tmp_path: Path) -> None:
    log_file = tmp_path / "access.log"
    state_file = tmp_path / "sentinel.state"
    shutil.copyfile(SAMPLE_LOG, log_file)

    # Run 1: reads all 135 lines (134 valid + 1 skipped)
    r1 = run_cli_json("-f", str(log_file), "--since-last-run", "--state-file", str(state_file))
    assert r1["summary"]["incremental"] is True
    assert r1["summary"]["log_rotated"] is False
    assert r1["summary"]["valid_requests"] == 134
    assert state_file.is_file()

    # Run 2: no new lines appended
    r2 = run_cli_json("-f", str(log_file), "--since-last-run", "--state-file", str(state_file))
    assert r2["summary"]["valid_requests"] == 0
    assert r2["summary"]["skipped_lines"] == 0
    assert r2["summary"]["log_rotated"] is False

    # Run 3: append 2 new lines and confirm only those 2 are processed
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(
            '203.0.113.99 - - [02/Dec/2026:01:00:01 +0000] "GET /.env HTTP/1.1" 404 100 "-" "curl/8.4.0"\n'
        )
        fh.write(
            '203.0.113.99 - - [02/Dec/2026:01:00:02 +0000] "GET /index.html HTTP/1.1" 200 500 "-" "curl/8.4.0"\n'
        )
    r3 = run_cli_json("-f", str(log_file), "--since-last-run", "--state-file", str(state_file))
    assert r3["summary"]["valid_requests"] == 2
    assert r3["summary"]["log_rotated"] is False
    assert [f["ip"] for f in r3["findings"]["flagged_ips"]] == ["203.0.113.99"]

    # Run 4: simulate rename/create log rotation (new inode)
    rotated_tmp = tmp_path / "access.log.rotated"
    rotated_tmp.write_text(
        '192.0.2.15 - - [03/Dec/2026:00:01:00 +0000] "GET /wp-login.php HTTP/1.1" 404 99 "-" "gobuster/3.6"\n',
        encoding="utf-8",
    )
    os.replace(rotated_tmp, log_file)

    r4 = run_cli_json("-f", str(log_file), "--since-last-run", "--state-file", str(state_file))
    assert r4["summary"]["log_rotated"] is True
    assert r4["summary"]["valid_requests"] == 1
    assert [f["ip"] for f in r4["findings"]["flagged_ips"]] == ["192.0.2.15"]


def test_since_last_run_copytruncate_rotation(tmp_path: Path) -> None:
    log_file = tmp_path / "access.log"
    state_file = tmp_path / "sentinel.state"
    shutil.copyfile(SAMPLE_LOG, log_file)

    r1 = run_cli_json("-f", str(log_file), "--since-last-run", "--state-file", str(state_file))
    assert r1["summary"]["valid_requests"] == 134

    # Truncate in place (keeps exact same inode, shrinks line count)
    with log_file.open("w", encoding="utf-8") as fh:
        fh.write(
            '192.0.2.44 - - [03/Dec/2026:00:05:00 +0000] "GET /../../etc/passwd HTTP/1.1" 400 88 "-" "curl/8.4.0"\n'
        )

    r2 = run_cli_json("-f", str(log_file), "--since-last-run", "--state-file", str(state_file))
    assert r2["summary"]["log_rotated"] is True
    assert r2["summary"]["valid_requests"] == 1
    assert [f["ip"] for f in r2["findings"]["flagged_ips"]] == ["192.0.2.44"]


# ---------------------------------------------------------------------------
# 3. Allowlist Exclusion & Prefix Safety
# ---------------------------------------------------------------------------


def test_allowlist_excludes_trusted_ip_without_prefix_collision(tmp_path: Path) -> None:
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text(
        "\n".join(
            [
                "# Trusted IPs",
                "",
                "127.0.0.1          # loopback",
                "203.0.113.5        # prefix of 203.0.113.50 (must NOT match .50)",
                "198.51.100.23      # trusted scanner host",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    alert_state = tmp_path / "alerts.state"

    data = run_cli_json(
        "-f",
        str(SAMPLE_LOG),
        "--allowlist",
        str(allowlist),
        "--alert-dry-run",
        "--alert-state",
        str(alert_state),
        "--remediate",
        "nginx",
    )

    assert data["allowlisted_ips"] == ["198.51.100.23"]
    assert data["summary"]["actionable_threats"] == 1
    assert [a["ip"] for a in data["alerts"]["sent"]] == ["203.0.113.50"]
    assert data["remediation"]["nginx_rules"] == ["deny 203.0.113.50;"]
    assert data["remediation"]["ufw_rules"] == [
        'ufw insert 1 deny from 203.0.113.50 comment "nginx-sentinel"'
    ]


# ---------------------------------------------------------------------------
# 4. Webhook Dry-Run & Cooldown Suppression
# ---------------------------------------------------------------------------


def test_webhook_dry_run_payload_and_cooldown_suppression(tmp_path: Path) -> None:
    alert_state = tmp_path / "alerts.state"

    # Run 1: sends dry-run payloads for both flagged IPs
    r1 = run_cli_json(
        "-f",
        str(SAMPLE_LOG),
        "--alert-dry-run",
        "--alert-state",
        str(alert_state),
        "--cooldown",
        "3600",
    )
    assert r1["alerts"]["enabled"] is True
    assert r1["alerts"]["dry_run"] is True
    assert len(r1["alerts"]["sent"]) == 2
    assert r1["alerts"]["suppressed"] == []
    for entry in r1["alerts"]["sent"]:
        payload = entry["payload"]
        assert "content" in payload and "text" in payload
        assert payload["ip"] == entry["ip"]
        assert payload["hits"] == entry["hits"]
        assert entry["ip"] in payload["content"]

    # Run 2: immediately within cooldown -> both suppressed
    r2 = run_cli_json(
        "-f",
        str(SAMPLE_LOG),
        "--alert-dry-run",
        "--alert-state",
        str(alert_state),
        "--cooldown",
        "3600",
    )
    assert r2["alerts"]["sent"] == []
    assert sorted(s["ip"] for s in r2["alerts"]["suppressed"]) == [
        "198.51.100.23",
        "203.0.113.50",
    ]

    # Run 3: cooldown 0 -> alerts again
    r3 = run_cli_json(
        "-f",
        str(SAMPLE_LOG),
        "--alert-dry-run",
        "--alert-state",
        str(alert_state),
        "--cooldown",
        "0",
    )
    assert len(r3["alerts"]["sent"]) == 2


# ---------------------------------------------------------------------------
# 5. Idempotent Nginx & UFW Remediation
# ---------------------------------------------------------------------------


def test_idempotent_nginx_and_ufw_remediation(tmp_path: Path) -> None:
    nginx_out = tmp_path / "blocklist.conf"
    ufw_out = tmp_path / "ufw.rules"

    # Nginx run 1 + run 2
    n1 = run_cli_json("-f", str(SAMPLE_LOG), "--remediate", "nginx", "--remediate-out", str(nginx_out))
    n2 = run_cli_json("-f", str(SAMPLE_LOG), "--remediate", "nginx", "--remediate-out", str(nginx_out))

    assert sorted(n1["remediation"]["added"]) == ["198.51.100.23", "203.0.113.50"]
    assert n2["remediation"]["added"] == []
    assert sorted(n2["remediation"]["existing"]) == ["198.51.100.23", "203.0.113.50"]

    nginx_lines = [
        line.strip()
        for line in nginx_out.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith("deny ")
    ]
    assert nginx_lines == ["deny 198.51.100.23;", "deny 203.0.113.50;"]

    # UFW run 1 + run 2
    u1 = run_cli_json("-f", str(SAMPLE_LOG), "--remediate", "ufw", "--remediate-out", str(ufw_out))
    u2 = run_cli_json("-f", str(SAMPLE_LOG), "--remediate", "ufw", "--remediate-out", str(ufw_out))

    assert sorted(u1["remediation"]["added"]) == ["198.51.100.23", "203.0.113.50"]
    assert u2["remediation"]["added"] == []
    assert sorted(u2["remediation"]["existing"]) == ["198.51.100.23", "203.0.113.50"]

    ufw_lines = [
        line.strip()
        for line in ufw_out.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith("ufw ")
    ]
    assert ufw_lines == [
        'ufw insert 1 deny from 198.51.100.23 comment "nginx-sentinel"',
        'ufw insert 1 deny from 203.0.113.50 comment "nginx-sentinel"',
    ]


def test_remediation_rejects_malformed_ip_token(tmp_path: Path) -> None:
    poisoned_log = tmp_path / "poisoned.log"
    nginx_out = tmp_path / "blocklist.conf"
    poisoned_log.write_text(
        '999.999.999.999;evil - - [01/Dec/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 100 "-" "sqlmap/1.7"\n',
        encoding="utf-8",
    )

    res = run_cli_json(
        "-f", str(poisoned_log), "--remediate", "nginx", "--remediate-out", str(nginx_out)
    )
    assert res["remediation"]["added"] == []
    assert res["remediation"]["invalid"] == ["999.999.999.999;evil"]
    assert "evil" not in nginx_out.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 6. CLI Validation & Error Handling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_args",
    [
        ["--unknown-flag"],
        ["-f", "/nonexistent/path/access.log"],
        ["-f", str(SAMPLE_LOG), "-n", "0"],
        ["-f", str(SAMPLE_LOG), "-t", "abc"],
        ["-f", str(SAMPLE_LOG), "--allowlist", "/nonexistent/allowlist.txt"],
        ["-f", str(SAMPLE_LOG), "--webhook", "ftp://invalid.example.com"],
        ["-f", str(SAMPLE_LOG), "--cooldown", "-5"],
        ["-f", str(SAMPLE_LOG), "--remediate", "iptables"],
        ["-f", str(SAMPLE_LOG), "--remediate-out", "/tmp/out.conf"],
        ["-f", str(SAMPLE_LOG), "--apply"],
    ],
)
def test_cli_invalid_inputs_exit_with_error(bad_args: list[str]) -> None:
    proc = run_cli(*bad_args, check=False)
    assert proc.returncode == 1
    assert "[ERROR]" in proc.stderr


def test_cli_empty_log_file_exits_with_error(tmp_path: Path) -> None:
    empty = tmp_path / "empty.log"
    empty.write_text("", encoding="utf-8")
    proc = run_cli("-f", str(empty), check=False)
    assert proc.returncode == 1
    assert "[ERROR]" in proc.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="Test validates non-root guardrail")
def test_cli_apply_requires_root() -> None:
    proc = run_cli("-f", str(SAMPLE_LOG), "--remediate", "nginx", "--apply", check=False)
    assert proc.returncode == 1
    assert "root" in proc.stderr.lower()


# ---------------------------------------------------------------------------
# 7. Python Bridge Integration & Safety Tests
# ---------------------------------------------------------------------------


def test_bridge_plain_and_gzip_bytes_with_allowlist() -> None:
    raw, name = bridge.load_sample_log()
    res = bridge.run_sentinel(
        log_bytes=raw,
        log_filename=name,
        top_n=5,
        threshold=5,
        allowlist_text="203.0.113.50 # allowlisted in GUI\n",
        alert_dry_run=True,
    )
    assert res["summary"]["valid_requests"] == 134
    assert res["summary"]["actionable_threats"] == 1
    assert res["allowlisted_ips"] == ["203.0.113.50"]
    assert [a["ip"] for a in res["alerts"]["sent"]] == ["198.51.100.23"]
    assert res["remediation"]["nginx_rules"] == ["deny 198.51.100.23;"]

    # Gzipped bytes uploaded with tricky filename characters (must never execute shell)
    gz_bytes = gzip.compress(raw)
    res_gz = bridge.run_sentinel(
        log_bytes=gz_bytes,
        log_filename="$(touch /tmp/should_not_exist).log.gz",
    )
    assert res_gz["summary"]["valid_requests"] == 134
    assert not Path("/tmp/should_not_exist").exists()


def test_bridge_errors_raise_sentinel_error() -> None:
    with pytest.raises(bridge.SentinelError) as exc_info:
        bridge.run_sentinel(log_path="/nonexistent/bridge_test.log")
    assert exc_info.value.returncode == 1

    with pytest.raises(ValueError):
        bridge.run_sentinel()


def test_bridge_never_uses_shell_true() -> None:
    source = (GUI_DIR / "bridge.py").read_text(encoding="utf-8")
    assert "shell=False" in source
    assert "shell=True" not in source
