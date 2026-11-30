"""scan_service.py – Safe upload-to-result orchestrator for GP-Android.

Public entry point
------------------
run_scan(uploaded_file, mode, conn=None) -> ScanResult

    uploaded_file : a file-like object (Streamlit UploadedFile, or any
                    object with .name and .read()).
    mode          : "casual" or "pentester"
    conn          : open sqlite3.Connection (required for pentester mode;
                    ignored and may be None for casual mode).

The APK is copied to a temporary file, analyzed, then deleted – always,
whatever the outcome (design rule BR-02).  Casual scans are never
persisted (BR-03).
"""

import os
import re
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

# Allow running this file directly (python backend/scan_service.py). Without
# this, only the script's own folder is on sys.path and "import backend..."
# fails with ModuleNotFoundError. Running via "streamlit run frontend/app.py"
# or "python -m backend.scan_service" does not need it, but it is harmless.
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

# Our own modules
from backend.casual_user.malware_analysis import ApkAnalyzer, ApkError
import backend.database as db

ALLOWED_MODES = ("casual", "pentester")
MAX_APK_BYTES = 150 * 1024 * 1024   # must match ApkAnalyzer's limit


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------

@dataclass
class ScanResult:
    status: str                        # "ok" | "invalid" | "error"
    mode: str
    error: str = ""                    # human-readable if status != "ok"
    # casual fields
    verdict: str = ""                  # Safe / Be Careful / Do Not Install
    reasons: list = field(default_factory=list)
    permissions_summary: list = field(default_factory=list)
    sha256: str = ""
    # pentester fields
    findings: list = field(default_factory=list)   # list[db.Finding]
    notes: list = field(default_factory=list)
    scan_id: Optional[int] = None
    duration_s: Optional[float] = None


# ---------------------------------------------------------------------------
# Scoring helpers (casual mode)
# ---------------------------------------------------------------------------

# Permissions that add risk points in casual mode
_RISKY_PERMS = {
    "android.permission.READ_SMS":               (3, "Can read your text messages"),
    "android.permission.RECEIVE_SMS":            (3, "Can receive your text messages"),
    "android.permission.SEND_SMS":               (3, "Can send text messages from your number"),
    "android.permission.READ_CONTACTS":          (2, "Can read your contacts"),
    "android.permission.READ_CALL_LOG":          (2, "Can read your call history"),
    "android.permission.RECORD_AUDIO":           (2, "Can use the microphone"),
    "android.permission.CAMERA":                 (1, "Can use the camera"),
    "android.permission.ACCESS_FINE_LOCATION":   (2, "Can track your precise location"),
    "android.permission.ACCESS_COARSE_LOCATION": (1, "Can track your approximate location"),
    "android.permission.READ_EXTERNAL_STORAGE":  (1, "Can read files on your device"),
    "android.permission.WRITE_EXTERNAL_STORAGE": (1, "Can write files on your device"),
    "android.permission.PROCESS_OUTGOING_CALLS": (3, "Can intercept outgoing phone calls"),
    "android.permission.GET_ACCOUNTS":           (1, "Can see your Google/email accounts"),
    "android.permission.USE_CREDENTIALS":        (2, "Can use your account credentials"),
    "android.permission.INSTALL_PACKAGES":       (3, "Can install other apps silently"),
    "android.permission.REQUEST_INSTALL_PACKAGES":(2, "Can ask to install other apps"),
    "android.permission.DELETE_PACKAGES":        (2, "Can delete apps"),
    "android.permission.RECEIVE_BOOT_COMPLETED": (1, "Starts automatically when you turn on the phone"),
    "android.permission.BIND_DEVICE_ADMIN":      (3, "Requests device administrator rights"),
    "android.permission.CHANGE_NETWORK_STATE":   (1, "Can change network settings"),
    "android.permission.DISABLE_KEYGUARD":       (2, "Can disable the screen lock"),
    "android.permission.READ_PHONE_STATE":       (1, "Can read your phone number and IMEI"),
    "android.permission.CALL_PHONE":             (2, "Can make phone calls without asking"),
}

# DEX string patterns that add risk.
# The DEX string table stores class names (Ljava/lang/ProcessBuilder;) and
# method names (sendTextMessage) as SEPARATE strings, so the patterns match
# those separate pieces, not full "Class.method(" source-code text.
_INDICATOR_PATTERNS = [
    (r"Ljava/lang/ProcessBuilder;", 2, "Can run hidden system commands"),
    (r"Ldalvik/system/DexClassLoader;|Ldalvik/system/InMemoryDexClassLoader;", 2,
     "Loads code dynamically (can hide behavior)"),
    (r"getRunningTasks|getRunningProcesses", 1, "Monitors running apps"),
    (r"sendTextMessage|sendMultipartTextMessage", 3, "Sends SMS in code"),
    (r"getSubscriberId|getDeviceId|getImei", 1, "Reads device identifiers"),
    (r"setComponentEnabledSetting", 1, "Can hide its own icon"),
    (r"Landroid/accessibilityservice/AccessibilityService;|"
     r"Landroid/inputmethodservice/InputMethodService;",
     2, "Uses accessibility/input services (keylogger risk)"),
]

# Dangerous combinations (each pair adds extra points)
_COMBINATIONS = [
    ({"android.permission.READ_SMS", "android.permission.SEND_SMS"},
     3, "Can read AND send SMS – typical spyware behaviour"),
    ({"android.permission.RECORD_AUDIO", "android.permission.INTERNET"},
     2, "Microphone + internet – audio could be uploaded"),
    ({"android.permission.ACCESS_FINE_LOCATION", "android.permission.INTERNET"},
     2, "Location + internet – your location could be tracked remotely"),
    ({"android.permission.READ_CONTACTS", "android.permission.INTERNET"},
     2, "Contacts + internet – your contacts could be uploaded"),
    ({"android.permission.CAMERA", "android.permission.INTERNET"},
     2, "Camera + internet – photos could be uploaded"),
]


def _assess_casual(facts: dict) -> dict:
    """Turn the raw facts into a Casual User verdict."""
    points = 0
    reasons = []
    perm_summary = []

    perm_set = set(facts.get("permissions", []))

    # --- permissions
    for perm in perm_set:
        if perm in _RISKY_PERMS:
            pts, label = _RISKY_PERMS[perm]
            points += pts
            perm_summary.append({"permission": perm, "label": label, "risk": pts})

    # --- dangerous combinations
    for combo, pts, label in _COMBINATIONS:
        if combo.issubset(perm_set):
            points += pts
            reasons.append(label)

    # --- DEX string indicators
    all_strings = " ".join(facts.get("strings", []))
    for pattern, pts, label in _INDICATOR_PATTERNS:
        if re.search(pattern, all_strings):
            points += pts
            reasons.append(label)

    # --- structural indicators
    if facts.get("payloads"):
        points += 3
        reasons.append("Contains hidden code files inside the app package")
    if facts.get("high_entropy"):
        points += 2
        reasons.append("Contains encrypted or packed data (possible hidden payload)")
    if facts.get("debug_cert"):
        points += 1
        reasons.append("Signed with a debug certificate (not a normal release app)")
    if facts.get("unsigned"):
        points += 3
        reasons.append("No digital signature – the app could have been modified")
    target = facts.get("target_sdk")
    if target is not None and target < 26:
        points += 1
        reasons.append("Targets a very old Android version (may avoid modern security controls)")
    if facts.get("cleartext"):
        points += 1
        reasons.append("Allowed to send data over unencrypted HTTP connections")

    # --- verdict
    if points >= 10:
        verdict = "Do Not Install"
    elif points >= 4:
        verdict = "Be Careful"
    else:
        verdict = "Safe"

    if verdict == "Safe" and not reasons:
        reasons = ["No significant risk indicators were detected"]

    return {
        "verdict": verdict,
        "reasons": reasons,
        "permissions_summary": perm_summary,
        "points": points,
    }


# ---------------------------------------------------------------------------
# Static analysis scoring (Pentester mode)
# ---------------------------------------------------------------------------

_OWASP_WEIGHTS = {
    "M1": 1.0, "M2": 1.0, "M3": 1.0, "M4": 1.0, "M5": 1.0,
    "M6": 1.0, "M7": 1.0, "M8": 1.0, "M9": 1.0, "M10": 1.0,
}

_SEVERITY_THRESHOLDS = {"Critical": 45, "High": 24, "Medium": 10}


def score_to_severity(score: float) -> str:
    for label, threshold in _SEVERITY_THRESHOLDS.items():
        if score >= threshold:
            return label
    return "Low"


def compute_score(exploitability: int, sensitivity: int,
                  confidence: int, category: str) -> float:
    """Score = E × S × C × W  (design rule from Phase 1 report §4.3.3)."""
    weight = _OWASP_WEIGHTS.get(category, 1.0)
    return exploitability * sensitivity * confidence * weight


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run_scan(uploaded_file, mode: str, conn=None) -> ScanResult:
    """
    Safe, all-in-one scan pipeline.

    1. Validate inputs.
    2. Copy APK to a temp file.
    3. Dispatch to the right analyser.
    4. If pentester, persist to SQLite.
    5. Delete the temp file (always).
    """
    if mode not in ALLOWED_MODES:
        return ScanResult(status="invalid", mode=mode,
                          error="Unknown mode '%s'. Choose 'casual' or 'pentester'." % mode)

    if mode == "pentester" and conn is None:
        return ScanResult(status="error", mode=mode,
                          error="A database connection is required for pentester mode.")

    # ---- copy to temp file
    tmp_path = None
    started_at = datetime.now(timezone.utc).isoformat()
    t0 = time.monotonic()

    try:
        suffix = os.path.splitext(getattr(uploaded_file, "name", "upload.apk"))[1] or ".apk"
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=suffix, prefix="gp_scan_")
        os.close(tmp_fd)

        # Size check before writing
        data = uploaded_file.read()
        if len(data) == 0:
            return ScanResult(status="invalid", mode=mode,
                              error="The uploaded file is empty.")
        if len(data) > MAX_APK_BYTES:
            return ScanResult(status="invalid", mode=mode,
                              error="The file exceeds the 150 MB limit.")

        with open(tmp_path, "wb") as f:
            f.write(data)

        # ---- parse
        try:
            analyzer = ApkAnalyzer()
            facts = analyzer.analyze(tmp_path)
        except ApkError as e:
            return ScanResult(status="invalid", mode=mode, error=str(e))
        except Exception as e:
            return ScanResult(status="error", mode=mode,
                              error="Unexpected error while reading the APK: %s" % e)

        duration = round(time.monotonic() - t0, 2)

        # ---- casual mode: assess and return (no DB)
        if mode == "casual":
            assessment = _assess_casual(facts)
            return ScanResult(
                status="ok", mode=mode,
                verdict=assessment["verdict"],
                reasons=assessment["reasons"],
                permissions_summary=assessment["permissions_summary"],
                sha256=facts["sha256"],
                duration_s=duration,
            )

        # ---- pentester mode: hand off to static analyser
        # Ahmad's module must expose: analyze_static(apk_path) -> StaticResult
        # StaticResult must have: .findings (list of dicts) and .notes (list of str)
        version_name = facts.get("version_name") or ""
        try:
            from backend.pentester.static_analysis import analyze_static
            static_result = analyze_static(tmp_path)
        except (ImportError, NotImplementedError):
            # Static analyser not yet implemented
            static_result = _empty_static_result()
        except Exception as e:
            # Analyser crashed – record as failed
            record = db.ScanRecord(
                apk_sha256=facts["sha256"],
                package_name=facts["package"],
                version_name=version_name,
                size_bytes=len(data),
                started_at=started_at,
                duration_s=round(time.monotonic() - t0, 2),
                mode="static_only",
                status="failed",
                notes=["Static analyser error: %s" % e],
            )
            scan_id = db.save_scan(conn, record)
            return ScanResult(status="error", mode=mode,
                              error="Static analyser failed: %s" % e,
                              scan_id=scan_id)

        # Build Finding objects with computed scores
        findings = _build_findings(static_result)

        record = db.ScanRecord(
            apk_sha256=facts["sha256"],
            package_name=facts["package"],
            version_name=version_name,
            size_bytes=len(data),
            started_at=started_at,
            duration_s=round(time.monotonic() - t0, 2),
            mode="static_only",
            status="completed",
            findings=findings,
            notes=list(getattr(static_result, "notes", [])),
        )
        scan_id = db.save_scan(conn, record)

        return ScanResult(
            status="ok", mode=mode,
            findings=findings,
            notes=record.notes,
            sha256=facts["sha256"],
            scan_id=scan_id,
            duration_s=record.duration_s,
        )

    finally:
        # Always delete the temp file (BR-02)
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class _EmptyStaticResult:
    findings = []
    notes = ["Static analyser module not yet implemented."]


def _empty_static_result():
    return _EmptyStaticResult()


def _build_findings(static_result) -> list:
    """
    Convert Ahmad's raw finding dicts into db.Finding objects with scores.

    Ahmad's finding dict is expected to have:
        rule_id, title, owasp_category, confidence (1-3),
        exploitability (1-5), sensitivity (1-5),
        location, evidence, explanation, remediation
    """
    findings = []
    raw = getattr(static_result, "findings", [])
    for r in raw:
        cat = r.get("owasp_category", "M1")
        e = max(1, min(5, int(r.get("exploitability", 3))))
        s = max(1, min(5, int(r.get("sensitivity", 3))))
        c = max(1, min(3, int(r.get("confidence", 2))))
        score = compute_score(e, s, c, cat)
        severity = score_to_severity(score)
        findings.append(db.Finding(
            rule_id=r.get("rule_id", "UNKNOWN"),
            title=r.get("title", "Finding"),
            owasp_category=cat,
            severity=severity,
            score=score,
            confidence=c,
            location=r.get("location", ""),
            evidence=r.get("evidence", ""),
            explanation=r.get("explanation", ""),
            remediation=r.get("remediation", ""),
        ))
    # Rank highest score first (FR-25)
    findings.sort(key=lambda f: f.score, reverse=True)
    return findings


# ---------------------------------------------------------------------------
# Command-line entry point (for quick testing without the Streamlit UI)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Scan an APK and print the result (standalone test runner)."
    )
    parser.add_argument("apk", help="Path to the .apk file to scan")
    parser.add_argument("--mode", choices=ALLOWED_MODES, default="casual",
                        help="Scan mode (default: casual)")
    args = parser.parse_args()

    if not os.path.exists(args.apk):
        print("File not found: %s" % args.apk)
        sys.exit(1)

    conn = db.init_db("gp_android.db") if args.mode == "pentester" else None
    with open(args.apk, "rb") as fh:
        result = run_scan(fh, args.mode, conn=conn)

    print("status :", result.status)
    print("mode   :", result.mode)
    if result.status != "ok":
        print("error  :", result.error)
        sys.exit(1)

    print("sha256 :", result.sha256)
    if result.mode == "casual":
        print("verdict:", result.verdict)
        print("reasons:")
        for reason in result.reasons:
            print("  -", reason)
    else:
        print("scan_id:", result.scan_id)
        print("findings:", len(result.findings))
        for f in result.findings:
            print("  [%s] %s (%s, score %.0f)" % (f.severity, f.title, f.owasp_category, f.score))
        for note in result.notes:
            print("note   :", note)
