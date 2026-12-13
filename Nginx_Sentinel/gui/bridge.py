"""Safe subprocess bridge between the Python Streamlit GUI and the Bash engine.

Zero parsing, threat detection, allowlist matching, or remediation formatting
is re-implemented in Python. Every analysis request executes
`Nginx_Sentinel/bin/nginx-sentinel.sh --json` via `subprocess.run(..., shell=False)`
using an explicit argument list to prevent command injection.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

GUI_DIR = Path(__file__).resolve().parent
SENTINEL_ROOT = GUI_DIR.parent
CLI_PATH = SENTINEL_ROOT / "bin" / "nginx-sentinel.sh"
SAMPLE_LOG_PATH = SENTINEL_ROOT / "tests" / "fixtures" / "sample_access.log"
ALLOWLIST_EXAMPLE_PATH = SENTINEL_ROOT / "allowlist.example.txt"


class SentinelError(RuntimeError):
    """Raised when the Bash engine fails, times out, or returns invalid JSON."""

    def __init__(
        self,
        message: str,
        *,
        returncode: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def load_default_allowlist() -> str:
    """Return the contents of allowlist.example.txt if available."""
    if ALLOWLIST_EXAMPLE_PATH.is_file():
        return ALLOWLIST_EXAMPLE_PATH.read_text(encoding="utf-8")
    return "127.0.0.1\n::1\n"


def load_sample_log() -> tuple[bytes, str]:
    """Return raw bytes and filename for the bundled sample access log."""
    if not SAMPLE_LOG_PATH.is_file():
        raise SentinelError(f"Sample log fixture not found: {SAMPLE_LOG_PATH}")
    return SAMPLE_LOG_PATH.read_bytes(), SAMPLE_LOG_PATH.name


def _safe_temp_filename(filename: str | None) -> str:
    """Sanitize an uploaded filename while preserving .gz detection."""
    if not filename:
        return "uploaded_access.log"
    name = Path(filename).name
    if name.lower().endswith(".gz"):
        return "uploaded_access.log.gz"
    return "uploaded_access.log"


def run_sentinel(
    *,
    log_path: str | Path | None = None,
    log_bytes: bytes | None = None,
    log_filename: str | None = None,
    top_n: int = 5,
    threshold: int = 5,
    allowlist_path: str | Path | None = None,
    allowlist_text: str | None = None,
    since_last_run: bool = False,
    state_file: str | Path | None = None,
    webhook_url: str | None = None,
    cooldown: int = 3600,
    alert_state: str | Path | None = None,
    alert_dry_run: bool = False,
    remediate_mode: str | None = None,
    remediate_out: str | Path | None = None,
    timeout: int = 30,
) -> dict[str, Any]:
    """Execute `bin/nginx-sentinel.sh --json` safely and return the parsed dict.

    Either `log_path` or `log_bytes` must be provided. Uploaded payloads and
    inline allowlist text are staged inside a private temporary directory that
    is automatically removed as soon as the subprocess finishes.
    """
    if (log_path is None) == (log_bytes is None):
        raise ValueError("Provide exactly one of 'log_path' or 'log_bytes'.")
    if not CLI_PATH.is_file():
        raise SentinelError(f"Nginx Sentinel CLI not found at: {CLI_PATH}")

    with tempfile.TemporaryDirectory(prefix="nginx_sentinel_gui_") as tmp_dir:
        tmp_root = Path(tmp_dir)

        if log_bytes is not None:
            staged_log = tmp_root / _safe_temp_filename(log_filename)
            staged_log.write_bytes(log_bytes)
            effective_log = str(staged_log)
        else:
            effective_log = str(log_path)

        cmd: list[str] = [
            str(CLI_PATH),
            "-f",
            effective_log,
            "-n",
            str(int(top_n)),
            "-t",
            str(int(threshold)),
            "--json",
        ]

        if allowlist_path is not None:
            cmd.extend(["--allowlist", str(allowlist_path)])
        elif allowlist_text is not None and allowlist_text.strip():
            staged_allowlist = tmp_root / "allowlist.txt"
            staged_allowlist.write_text(allowlist_text, encoding="utf-8")
            cmd.extend(["--allowlist", str(staged_allowlist)])

        if since_last_run:
            cmd.append("--since-last-run")
        if state_file is not None:
            cmd.extend(["--state-file", str(state_file)])

        if webhook_url:
            cmd.extend(["--webhook", webhook_url])
        if alert_dry_run:
            cmd.append("--alert-dry-run")
        if webhook_url or alert_dry_run:
            cmd.extend(["--cooldown", str(int(cooldown))])
            effective_alert_state = (
                str(alert_state)
                if alert_state is not None
                else str(tmp_root / "alerts.state")
            )
            cmd.extend(["--alert-state", effective_alert_state])

        if remediate_mode:
            cmd.extend(["--remediate", remediate_mode])
        if remediate_out is not None:
            cmd.extend(["--remediate-out", str(remediate_out)])

        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SentinelError(
                f"Nginx Sentinel CLI timed out after {timeout}s.",
                returncode=None,
                stdout=exc.stdout or "",
                stderr=exc.stderr or "",
            ) from exc
        except OSError as exc:
            raise SentinelError(f"Failed to launch Nginx Sentinel CLI: {exc}") from exc

        if proc.returncode != 0:
            err_msg = proc.stderr.strip() or f"CLI exited with status {proc.returncode}"
            raise SentinelError(
                err_msg,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )

        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise SentinelError(
                f"CLI produced invalid JSON: {exc}",
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            ) from exc

        if not isinstance(data, dict):
            raise SentinelError("CLI JSON output was not an object.")

        return data
