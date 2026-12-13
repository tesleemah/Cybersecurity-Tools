"""Interactive Streamlit dashboard for Nginx Sentinel.

All log parsing, threat detection, allowlist evaluation, webhook alerting, and
firewall rule generation are executed by `bin/nginx-sentinel.sh --json` via
`gui/bridge.py` (`shell=False`) with zero duplicated detection logic in Python.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

_GUI_DIR = Path(__file__).resolve().parent
if str(_GUI_DIR) not in sys.path:
    sys.path.insert(0, str(_GUI_DIR))

import bridge  # noqa: E402


st.set_page_config(
    page_title="Nginx Sentinel",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .block-container { padding-top: 1.5rem; padding-bottom: 2rem; }
    div[data-testid="stMetric"] {
        background-color: #161B22;
        border: 1px solid #30363D;
        border-radius: 10px;
        padding: 0.9rem 1.1rem;
    }
    .sentinel-subtitle {
        color: #8B949E;
        font-size: 0.95rem;
        margin-top: -0.6rem;
        margin-bottom: 1.2rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def _init_session_state() -> None:
    if "allowlist_text" not in st.session_state:
        st.session_state["allowlist_text"] = bridge.load_default_allowlist()
    if "sample_loaded" not in st.session_state:
        st.session_state["sample_loaded"] = False
    if "alert_result" not in st.session_state:
        st.session_state["alert_result"] = None


def _render_sidebar() -> tuple[bytes | None, str | None, int, int, str]:
    with st.sidebar:
        st.title("🛡️ Nginx Sentinel")
        st.caption("Hybrid Bash + Python Log Defense")

        uploaded = st.file_uploader(
            "Upload Nginx access log (.log or .gz)",
            type=["log", "gz", "txt"],
            help="Analyzed by the standalone Bash engine via temporary staged files.",
        )

        if st.button("Load Sample Log", use_container_width=True, type="primary"):
            st.session_state["sample_loaded"] = True
            st.session_state["alert_result"] = None

        st.divider()
        st.subheader("Detection Settings")

        threshold = st.slider(
            "4xx Error Threshold (-t)",
            min_value=1,
            max_value=50,
            value=5,
            help="Minimum 4xx responses from a single IP before flagging.",
        )
        top_n = st.slider(
            "Top-N Entries (-n)",
            min_value=3,
            max_value=25,
            value=5,
            help="Number of rows shown in Top IP, Path, Status, and User-Agent lists.",
        )

        st.divider()
        st.subheader("Trusted IP Allowlist")
        allowlist_text = st.text_area(
            "One IP per line ('#' comments allowed)",
            key="allowlist_text",
            height=180,
            help="Allowlisted IPs are excluded from webhook alerts and remediation rules.",
        )

        if uploaded is not None:
            st.session_state["sample_loaded"] = False
            return uploaded.getvalue(), uploaded.name, threshold, top_n, allowlist_text

        if st.session_state.get("sample_loaded"):
            sample_bytes, sample_name = bridge.load_sample_log()
            st.info(f"Active sample: `{sample_name}`")
            return sample_bytes, sample_name, threshold, top_n, allowlist_text

        return None, None, threshold, top_n, allowlist_text


def _render_overview_tab(report: dict[str, Any]) -> None:
    summary = report.get("summary", {})

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Valid Requests", f"{summary.get('valid_requests', 0):,}")
    k2.metric("Skipped Lines", f"{summary.get('skipped_lines', 0):,}")
    k3.metric("Unique IPs", f"{summary.get('unique_ips', 0):,}")
    k4.metric("Actionable Threats", f"{summary.get('actionable_threats', 0):,}")

    st.caption(
        f"**Window:** {summary.get('first_request') or 'N/A'} → "
        f"{summary.get('last_request') or 'N/A'}  |  "
        f"**Data Sent:** {summary.get('data_sent_mb', 0)} MB  |  "
        f"**Flagged IPs:** {summary.get('total_flagged_ips', 0)} "
        f"({len(report.get('allowlisted_ips', []))} allowlisted)"
    )

    c_left, c_right = st.columns(2)

    with c_left:
        st.subheader("Status Code Breakdown")
        status_classes = report.get("status_classes", [])
        if status_classes:
            df_status = pd.DataFrame(status_classes).set_index("class")
            st.bar_chart(df_status["count"], color="#1F6FEB")
        else:
            st.info("No status code data available.")

        top_codes = report.get("top_status_codes", [])
        if top_codes:
            st.dataframe(
                pd.DataFrame(top_codes).rename(
                    columns={"code": "Code", "description": "Description", "count": "Requests"}
                ),
                use_container_width=True,
                hide_index=True,
            )

    with c_right:
        st.subheader("Hourly Requests")
        hourly = report.get("hourly_requests", [])
        if hourly:
            df_hourly = pd.DataFrame(hourly).set_index("hour")
            st.bar_chart(df_hourly["count"], color="#58A6FF")
        else:
            st.info("No hourly traffic data available.")

        methods = report.get("methods", [])
        if methods:
            st.dataframe(
                pd.DataFrame(methods).rename(columns={"method": "HTTP Method", "count": "Requests"}),
                use_container_width=True,
                hide_index=True,
            )

    st.divider()
    t1, t2 = st.columns(2)
    with t1:
        st.subheader(f"Top {summary.get('top_n', 5)} IP Addresses")
        top_ips = report.get("top_ips", [])
        if top_ips:
            st.dataframe(
                pd.DataFrame(top_ips).rename(columns={"ip": "IP Address", "count": "Requests"}),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No IP traffic recorded.")

    with t2:
        st.subheader(f"Top {summary.get('top_n', 5)} Requested Paths")
        top_paths = report.get("top_paths", [])
        if top_paths:
            st.dataframe(
                pd.DataFrame(top_paths).rename(columns={"path": "Path", "count": "Requests"}),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No path traffic recorded.")

    with st.expander("Top User Agents"):
        agents = report.get("top_user_agents", [])
        if agents:
            st.dataframe(
                pd.DataFrame(agents).rename(
                    columns={"user_agent": "User-Agent", "count": "Requests"}
                ),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No User-Agent strings found (log may not be in combined format).")


def _render_triage_tab(report: dict[str, Any]) -> None:
    findings = report.get("findings", {})
    flagged = findings.get("flagged_ips", [])

    st.subheader("Flagged IP Triage")
    if not flagged:
        st.success("No suspicious IPs were flagged with the current threshold.")
        return

    f1, f2, f3 = st.columns([2, 2, 2])
    reason_filter = f1.selectbox(
        "Filter by Detection Type",
        options=["All", "4xx Burst", "Attack Probe", "Scanner UA"],
    )
    status_filter = f2.selectbox(
        "Filter by Allowlist Status",
        options=["All", "Actionable Only", "Allowlisted Only"],
    )
    ip_search = f3.text_input("Search IP", placeholder="e.g. 203.0.113")

    rows: list[dict[str, Any]] = []
    for item in flagged:
        if reason_filter == "4xx Burst" and item.get("fourxx_errors", 0) == 0:
            continue
        if reason_filter == "Attack Probe" and item.get("attack_hits", 0) == 0:
            continue
        if reason_filter == "Scanner UA" and item.get("scanner_hits", 0) == 0:
            continue
        if status_filter == "Actionable Only" and item.get("allowlisted"):
            continue
        if status_filter == "Allowlisted Only" and not item.get("allowlisted"):
            continue
        if ip_search.strip() and ip_search.strip() not in item.get("ip", ""):
            continue

        rows.append(
            {
                "IP Address": item.get("ip", ""),
                "Status": "✅ Allowlisted" if item.get("allowlisted") else "🚨 Actionable",
                "Total Hits": item.get("hits", 0),
                "4xx Errors": item.get("fourxx_errors", 0),
                "Attack Probes": item.get("attack_hits", 0),
                "Scanner UA Hits": item.get("scanner_hits", 0),
                "Matched Reasons": item.get("reason_text", ""),
            }
        )

    if rows:
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    else:
        st.info("No flagged IPs match the selected filters.")

    st.divider()
    d1, d2, d3 = st.columns(3)
    with d1:
        st.markdown("**High 4xx Error Sources**")
        high_4xx = findings.get("high_4xx_ips", [])
        if high_4xx:
            st.dataframe(
                pd.DataFrame(high_4xx).rename(columns={"ip": "IP", "count": "4xx Errors"}),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption("None.")

    with d2:
        st.markdown(f"**Attack Probes ({findings.get('attack_requests_total', 0)} requests)**")
        attack_sources = findings.get("attack_sources", [])
        if attack_sources:
            st.dataframe(
                pd.DataFrame(attack_sources).rename(columns={"ip": "IP", "count": "Matches"}),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption("None.")

    with d3:
        st.markdown("**Scanner User-Agents**")
        scanners = findings.get("scanner_agents", [])
        if scanners:
            st.dataframe(
                pd.DataFrame(scanners).rename(
                    columns={"ip": "IP", "user_agent": "User-Agent", "count": "Hits"}
                ),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption("None.")


def _render_alert_remediate_tab(
    report: dict[str, Any],
    *,
    log_bytes: bytes,
    log_filename: str,
    threshold: int,
    top_n: int,
    allowlist_text: str,
) -> None:
    st.subheader("Webhook Alerting (Discord / Slack)")
    st.caption(
        "Allowlisted IPs are automatically excluded by `lib/allowlist.sh` before any alert is built or sent."
    )

    w1, w2 = st.columns([3, 1])
    webhook_url = w1.text_input(
        "Webhook URL",
        placeholder="https://discord.com/api/webhooks/... or https://hooks.slack.com/services/...",
    )
    cooldown = w2.number_input("Cooldown (sec)", min_value=0, max_value=86400, value=3600)

    b1, b2, _ = st.columns([1.4, 1.2, 3])
    preview_clicked = b1.button("Preview Alert (Dry Run)", use_container_width=True)
    send_clicked = b2.button("Send Alert", type="primary", use_container_width=True)

    if preview_clicked:
        try:
            res = bridge.run_sentinel(
                log_bytes=log_bytes,
                log_filename=log_filename,
                top_n=top_n,
                threshold=threshold,
                allowlist_text=allowlist_text,
                cooldown=int(cooldown),
                alert_dry_run=True,
            )
            st.session_state["alert_result"] = res.get("alerts", {})
        except bridge.SentinelError as exc:
            st.error(f"Dry-run alert preview failed: {exc}")

    if send_clicked:
        if not webhook_url.strip():
            st.warning("Enter a valid `http://` or `https://` Webhook URL before sending live alerts.")
        else:
            try:
                res = bridge.run_sentinel(
                    log_bytes=log_bytes,
                    log_filename=log_filename,
                    top_n=top_n,
                    threshold=threshold,
                    allowlist_text=allowlist_text,
                    webhook_url=webhook_url.strip(),
                    cooldown=int(cooldown),
                    alert_dry_run=False,
                )
                st.session_state["alert_result"] = res.get("alerts", {})
            except bridge.SentinelError as exc:
                st.error(f"Live webhook dispatch failed: {exc}")

    alert_result = st.session_state.get("alert_result")
    if alert_result is not None:
        sent = alert_result.get("sent", [])
        suppressed = alert_result.get("suppressed", [])
        failed = alert_result.get("failed", [])
        mode_tag = "DRY-RUN PREVIEW" if alert_result.get("dry_run") else "LIVE DISPATCH"

        st.markdown(
            f"**Last Alert Result ({mode_tag}):** "
            f"`{len(sent)}` alert(s), `{len(suppressed)}` suppressed, `{len(failed)}` failed"
        )
        if sent:
            payloads = [item.get("payload", item) for item in sent]
            st.code(json.dumps(payloads, indent=2), language="json")
        if failed:
            for item in failed:
                st.warning(f"Failed for `{item.get('ip')}`: {item.get('error')}")
        if not sent and not failed and not suppressed:
            st.info("No actionable (non-allowlisted) IPs to alert.")

    st.divider()
    st.subheader("Safe Idempotent Remediation Preview (Dry-Run Only)")
    st.info(
        "Rules below are generated directly by `lib/remediate.sh` with strict IP validation "
        "and allowlist exclusion. Live firewall/Nginx edits require running the CLI with `--apply` as root."
    )

    rem = report.get("remediation", {})
    nginx_rules: list[str] = rem.get("nginx_rules", [])
    ufw_rules: list[str] = rem.get("ufw_rules", [])

    nginx_content = (
        "# Generated by Nginx Sentinel (Nginx blocklist)\n" + "\n".join(nginx_rules) + "\n"
        if nginx_rules
        else "# No actionable IPs to block.\n"
    )
    ufw_content = (
        "#!/usr/bin/env bash\n# Generated by Nginx Sentinel (UFW rules)\n"
        + "\n".join(ufw_rules)
        + "\n"
        if ufw_rules
        else "#!/usr/bin/env bash\n# No actionable IPs to block.\n"
    )

    r_left, r_right = st.columns(2)
    with r_left:
        st.markdown("**Nginx `deny` Blocklist**")
        st.code(nginx_content, language="nginx")
        st.download_button(
            label="Download blocklist.conf",
            data=nginx_content,
            file_name="nginx_sentinel_blocklist.conf",
            mime="text/plain",
            use_container_width=True,
            disabled=not bool(nginx_rules),
        )

    with r_right:
        st.markdown("**UFW Firewall Commands**")
        st.code(ufw_content, language="bash")
        st.download_button(
            label="Download ufw_blocklist.sh",
            data=ufw_content,
            file_name="nginx_sentinel_ufw.sh",
            mime="text/x-shellscript",
            use_container_width=True,
            disabled=not bool(ufw_rules),
        )


def main() -> None:
    _init_session_state()
    log_bytes, log_filename, threshold, top_n, allowlist_text = _render_sidebar()

    st.title("Nginx Sentinel Dashboard")
    st.markdown(
        '<div class="sentinel-subtitle">'
        "Interactive frontend powered by <code>bin/nginx-sentinel.sh --json</code> — "
        "zero duplicated detection logic."
        "</div>",
        unsafe_allow_html=True,
    )

    if log_bytes is None or log_filename is None:
        st.info(
            "Upload an Nginx `.log` or `.gz` access log in the sidebar, "
            "or click **Load Sample Log** to inspect the bundled dataset."
        )
        return

    try:
        report = bridge.run_sentinel(
            log_bytes=log_bytes,
            log_filename=log_filename,
            top_n=top_n,
            threshold=threshold,
            allowlist_text=allowlist_text,
        )
    except bridge.SentinelError as exc:
        st.error(f"Analysis failed: {exc}")
        return

    tab_overview, tab_triage, tab_remediate = st.tabs(
        ["📊 Overview", "🚨 Threat Triage", "🔔 Alert & Remediate"]
    )

    with tab_overview:
        _render_overview_tab(report)

    with tab_triage:
        _render_triage_tab(report)

    with tab_remediate:
        _render_alert_remediate_tab(
            report,
            log_bytes=log_bytes,
            log_filename=log_filename,
            threshold=threshold,
            top_n=top_n,
            allowlist_text=allowlist_text,
        )


if __name__ == "__main__":
    main()
