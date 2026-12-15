"""frontend/app.py – Streamlit interface for GP-Android APK Scanner.

Run from the GP-Android root folder:
    streamlit run frontend/app.py
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import streamlit as st
import backend.database as db
import backend.scan_service as svc

# ---------------------------------------------------------------------------
# Page config
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="GP-Android APK Scanner",
    page_icon="🛡️",
    layout="centered",
)

# ---------------------------------------------------------------------------
# Database (Pentester history lives here)
# ---------------------------------------------------------------------------
@st.cache_resource
def get_conn():
    return db.init_db("gp_android.db")

conn = get_conn()

# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------
if "result" not in st.session_state:
    st.session_state.result = None

# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------
st.title("🛡️ GP-Android APK Scanner")
st.caption("Yarmouk University · Cybersecurity Graduation Project · CSE499")
st.divider()

# ---------------------------------------------------------------------------
# Mode picker
# ---------------------------------------------------------------------------
mode_label = st.radio(
    "Choose mode",
    ["👤 Casual User — Is this app safe to install?",
     "🔬 Security Tester — Full vulnerability report"],
    horizontal=True,
)
mode = "casual" if mode_label.startswith("👤") else "pentester"

# ---------------------------------------------------------------------------
# History sidebar (Pentester only)
# Placed BEFORE the st.stop() calls below, so it also shows before the
# first scan and when the last result was an error.
# ---------------------------------------------------------------------------
if mode == "pentester":
    with st.sidebar:
        st.header("📂 Scan History")
        scans = db.list_scans(conn)
        if not scans:
            st.caption("No saved scans yet.")
        else:
            for s in scans:
                label = (
                    f"#{s['scan_id']} · {s['package_name']} · "
                    f"{s['finding_count']} findings · {s['status']}"
                )
                if st.button(label, key=f"hist_{s['scan_id']}"):
                    loaded = db.load_scan(conn, s["scan_id"])
                    st.session_state.result = svc.ScanResult(
                        status="ok", mode="pentester",
                        findings=loaded.findings,
                        notes=loaded.notes,
                        sha256=loaded.apk_sha256,
                        scan_id=loaded.scan_id,
                        duration_s=loaded.duration_s,
                    )
                    st.rerun()

st.divider()

# ---------------------------------------------------------------------------
# Upload
# ---------------------------------------------------------------------------
uploaded = st.file_uploader("Upload an APK file", type=["apk"])

run = st.button("▶ Run Scan", type="primary", disabled=uploaded is None)

# ---------------------------------------------------------------------------
# Run scan
# ---------------------------------------------------------------------------
if run and uploaded:
    with st.spinner("Analyzing – please wait…"):
        result = svc.run_scan(
            uploaded_file=uploaded,
            mode=mode,
            conn=conn if mode == "pentester" else None,
        )
    st.session_state.result = result
    if mode == "pentester":
        st.rerun()   # refresh so the new scan appears in the history sidebar

# ---------------------------------------------------------------------------
# Display result
# ---------------------------------------------------------------------------
result = st.session_state.result

if result is None:
    st.stop()

st.divider()

if result.status in ("invalid", "error"):
    st.error("❌ " + result.error)
    st.stop()

# ---- SHA-256
if result.sha256:
    st.code(result.sha256, language=None)
    st.caption("SHA-256 fingerprint of the uploaded file")

st.divider()

# ===========================================================================
# CASUAL USER result
# (uses result.mode, not the radio button, so switching the radio after a
#  scan never shows the result in the wrong layout)
# ===========================================================================
if result.mode == "casual":
    verdict = result.verdict

    if verdict == "Safe":
        st.success("✅ **Safe** — No significant risk indicators were detected.")
    elif verdict == "Be Careful":
        st.warning("⚠️ **Be Careful** — This app shows some risk indicators.")
    else:
        st.error("🚫 **Do Not Install** — This app shows serious risk indicators.")

    st.caption(
        "⚠️ This result is an estimate, not a guarantee of safety. "
        "No scanner can prove an app is completely harmless."
    )

    if result.reasons:
        st.subheader("Why this verdict?")
        for reason in result.reasons:
            st.markdown(f"- {reason}")

    if result.permissions_summary:
        with st.expander("📋 Permissions this app requests"):
            for p in sorted(result.permissions_summary, key=lambda x: -x["risk"]):
                risk = p["risk"]
                icon = "🔴" if risk >= 3 else "🟡" if risk >= 2 else "🟢"
                st.markdown(f"{icon} **{p['label']}**  \n`{p['permission']}`")

# ===========================================================================
# PENTESTER result
# ===========================================================================
else:
    findings = result.findings
    notes = result.notes

    if notes:
        for note in notes:
            st.info("ℹ️ " + note)

    if not findings:
        st.success("No findings were produced by the static analyser.")
        st.caption(
            "⚠️ No findings does not mean the app is safe — "
            "the analyser only checks what its current rules cover."
        )
        if result.scan_id:
            st.success(f"Scan saved. ID: `{result.scan_id}`")
        st.stop()

    # --- Summary counts
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("🔴 Critical", counts["Critical"])
    col2.metric("🟠 High",     counts["High"])
    col3.metric("🟡 Medium",   counts["Medium"])
    col4.metric("🟢 Low",      counts["Low"])

    st.caption(
        "⚠️ This report is an estimate. Every finding includes the evidence "
        "it was based on — verify before acting on it."
    )

    # --- Finding to fix first
    top = findings[0]
    st.subheader("🎯 Fix this first")
    st.error(f"**{top.title}** · {top.owasp_category} · Score {top.score:.0f}")

    st.divider()
    st.subheader("All findings (highest risk first)")

    # --- Full list
    sev_colors = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
    for i, f in enumerate(findings, 1):
        icon = sev_colors.get(f.severity, "⚪")
        with st.expander(
            f"{icon} #{i} [{f.severity}] {f.title}  —  {f.owasp_category}  |  Score {f.score:.0f}"
        ):
            st.markdown(f"**Rule:** `{f.rule_id}`")
            st.markdown(f"**Location:** `{f.location}`")
            if f.evidence:
                st.markdown("**Evidence:**")
                st.code(f.evidence, language=None)
            if f.explanation:
                st.markdown(f"**Why it matters:** {f.explanation}")
            if f.remediation:
                st.markdown(f"**How to fix:** {f.remediation}")
            st.markdown(
                f"Confidence: {f.confidence}/3  |  "
                f"Verified: {'✅ Yes' if f.verified else '❌ Not yet'}"
            )

    # --- Saved confirmation
    if result.scan_id:
        st.divider()
        st.success(f"Scan saved. ID: `{result.scan_id}`")
