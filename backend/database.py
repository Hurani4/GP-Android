"""database.py – SQLite persistence for GP-Android (Pentester mode only).

Casual User scans are NEVER stored here (design rule BR-03).

Public API
----------
init_db(path)          -> None          Create tables if they don't exist.
save_scan(conn, scan)  -> int           Insert one ScanRecord; return scan_id.
load_scan(conn, id)    -> ScanRecord    Re-open a saved scan by its id.
list_scans(conn)       -> list[dict]    Summary rows for the history screen.
"""

import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


# ---------------------------------------------------------------------------
# Data classes (the shared result contract between Omar and Ahmad)
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """One vulnerability finding produced by Ahmad's static analyser."""
    rule_id: str
    title: str
    owasp_category: str        # e.g. "M1", "M5"
    severity: str              # Critical / High / Medium / Low
    score: float
    confidence: int            # 1-3
    location: str              # file or manifest attribute where found
    evidence: str              # short excerpt shown to tester
    explanation: str           # why it matters
    remediation: str           # how to fix it
    verified: bool = False     # set True if runtime verifier confirms it


@dataclass
class ScanRecord:
    """Everything Omar saves for one Pentester scan."""
    apk_sha256: str
    package_name: str
    version_name: str
    size_bytes: int
    started_at: str                        # ISO-8601 UTC
    duration_s: Optional[float]
    mode: str                              # "static_only" or "full"
    status: str                            # "completed" | "failed"
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)   # scan-level notices
    scan_id: Optional[int] = None          # filled after save_scan()


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

_DDL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS app (
    app_id       INTEGER PRIMARY KEY,
    package_name TEXT    NOT NULL,
    version_name TEXT,
    sha256       TEXT    UNIQUE NOT NULL,
    size_bytes   INTEGER NOT NULL,
    first_seen   TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS scan (
    scan_id    INTEGER PRIMARY KEY,
    app_id     INTEGER NOT NULL REFERENCES app(app_id),
    started_at TEXT    NOT NULL,
    duration_s REAL,
    mode       TEXT    CHECK(mode IN ('static_only', 'full')),
    status     TEXT    CHECK(status IN ('running', 'completed', 'failed')) NOT NULL
);

CREATE TABLE IF NOT EXISTS finding (
    finding_id      INTEGER PRIMARY KEY,
    scan_id         INTEGER NOT NULL REFERENCES scan(scan_id) ON DELETE CASCADE,
    rule_id         TEXT    NOT NULL,
    title           TEXT    NOT NULL,
    owasp_category  TEXT    NOT NULL,
    severity        TEXT    CHECK(severity IN ('Critical','High','Medium','Low')) NOT NULL,
    score           REAL    NOT NULL,
    confidence      INTEGER CHECK(confidence BETWEEN 1 AND 3) NOT NULL,
    location        TEXT,
    evidence        TEXT,
    explanation     TEXT,
    remediation     TEXT,
    verified        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS scan_note (
    note_id  INTEGER PRIMARY KEY,
    scan_id  INTEGER NOT NULL REFERENCES scan(scan_id) ON DELETE CASCADE,
    message  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS setting (
    setting_key   TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL
);

INSERT OR IGNORE INTO setting VALUES ('threshold_critical', '45');
INSERT OR IGNORE INTO setting VALUES ('threshold_high',     '24');
INSERT OR IGNORE INTO setting VALUES ('threshold_medium',   '10');
"""


def init_db(path: str = "gp_android.db") -> sqlite3.Connection:
    """Create (or open) the database and return a connection.

    Call once at startup.  The returned connection is kept open for the
    lifetime of the scan session.
    """
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(_DDL)
    conn.commit()
    return conn


# ---------------------------------------------------------------------------
# Write
# ---------------------------------------------------------------------------

def save_scan(conn: sqlite3.Connection, record: ScanRecord) -> int:
    """Persist a completed or failed Pentester scan.  Returns scan_id."""

    with conn:
        # Upsert the app row (same SHA-256 → same app row)
        conn.execute(
            """INSERT INTO app (package_name, version_name, sha256, size_bytes, first_seen)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(sha256) DO NOTHING""",
            (record.package_name, record.version_name,
             record.apk_sha256, record.size_bytes,
             datetime.now(timezone.utc).isoformat()),
        )
        app_id = conn.execute(
            "SELECT app_id FROM app WHERE sha256 = ?", (record.apk_sha256,)
        ).fetchone()["app_id"]

        # Insert the scan row
        cur = conn.execute(
            """INSERT INTO scan (app_id, started_at, duration_s, mode, status)
               VALUES (?, ?, ?, ?, ?)""",
            (app_id, record.started_at, record.duration_s,
             record.mode, record.status),
        )
        scan_id = cur.lastrowid

        # Insert findings
        for f in record.findings:
            conn.execute(
                """INSERT INTO finding
                   (scan_id, rule_id, title, owasp_category, severity,
                    score, confidence, location, evidence, explanation,
                    remediation, verified)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (scan_id, f.rule_id, f.title, f.owasp_category, f.severity,
                 f.score, f.confidence, f.location, f.evidence,
                 f.explanation, f.remediation, int(f.verified)),
            )

        # Insert scan-level notices
        for msg in record.notes:
            conn.execute(
                "INSERT INTO scan_note (scan_id, message) VALUES (?, ?)",
                (scan_id, msg),
            )

    record.scan_id = scan_id
    return scan_id


# ---------------------------------------------------------------------------
# Read
# ---------------------------------------------------------------------------

def load_scan(conn: sqlite3.Connection, scan_id: int) -> ScanRecord:
    """Re-open a saved scan exactly as it was stored."""
    row = conn.execute(
        """SELECT s.scan_id, s.started_at, s.duration_s, s.mode, s.status,
                  a.package_name, a.version_name, a.sha256, a.size_bytes
           FROM scan s JOIN app a USING (app_id)
           WHERE s.scan_id = ?""",
        (scan_id,),
    ).fetchone()
    if row is None:
        raise KeyError("No scan with id %d" % scan_id)

    findings = []
    for fr in conn.execute(
        "SELECT * FROM finding WHERE scan_id = ? ORDER BY score DESC", (scan_id,)
    ):
        findings.append(Finding(
            rule_id=fr["rule_id"], title=fr["title"],
            owasp_category=fr["owasp_category"], severity=fr["severity"],
            score=fr["score"], confidence=fr["confidence"],
            location=fr["location"] or "", evidence=fr["evidence"] or "",
            explanation=fr["explanation"] or "", remediation=fr["remediation"] or "",
            verified=bool(fr["verified"]),
        ))

    notes = [nr["message"] for nr in conn.execute(
        "SELECT message FROM scan_note WHERE scan_id = ?", (scan_id,)
    )]

    return ScanRecord(
        apk_sha256=row["sha256"], package_name=row["package_name"],
        version_name=row["version_name"], size_bytes=row["size_bytes"],
        started_at=row["started_at"], duration_s=row["duration_s"],
        mode=row["mode"], status=row["status"],
        findings=findings, notes=notes, scan_id=scan_id,
    )


def list_scans(conn: sqlite3.Connection) -> list:
    """Summary rows for the history screen, newest first."""
    rows = conn.execute(
        """SELECT s.scan_id, a.package_name, a.version_name, s.started_at,
                  s.mode, s.status,
                  COUNT(f.finding_id) AS finding_count
           FROM scan s
           JOIN app a USING (app_id)
           LEFT JOIN finding f USING (scan_id)
           GROUP BY s.scan_id
           ORDER BY s.started_at DESC"""
    ).fetchall()
    return [dict(r) for r in rows]
