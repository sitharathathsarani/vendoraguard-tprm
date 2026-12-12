"""
audit_store.py
==============
VendoraGuard TPRM - append-only, tamper-evident audit trail on SQLite.

* Safe initialisation for ephemeral containers (Streamlit Community Cloud):
  tries $VENDORAGUARD_DB_PATH, then ./data/, then the OS temp directory.
* Every record is hash-chained (SHA-256 of previous hash + record payload),
  so any edit or deletion of a historic row is detectable with verify_chain().
* No UPDATE/DELETE functions are exposed - the log is append-only by design.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import pandas as pd

EVT_ASSESSMENT_RUN = "ASSESSMENT_RUN"
EVT_FINDING_REVIEW = "FINDING_REVIEW"
EVT_BULK_APPROVE = "BULK_APPROVE"
EVT_REPORT_EXPORT = "REPORT_EXPORT"

GENESIS_HASH = "0" * 64
FIELDS = ("ts_utc", "assessment_id", "vendor", "reviewer", "event_type", "finding_id", "control_id",
          "from_status", "to_status", "from_risk", "to_risk", "rationale")

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc        TEXT NOT NULL,
    assessment_id TEXT NOT NULL,
    vendor        TEXT NOT NULL,
    reviewer      TEXT NOT NULL,
    event_type    TEXT NOT NULL,
    finding_id    TEXT,
    control_id    TEXT,
    from_status   TEXT,
    to_status     TEXT,
    from_risk     TEXT,
    to_risk       TEXT,
    rationale     TEXT,
    prev_hash     TEXT NOT NULL,
    row_hash      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_assessment ON audit_log(assessment_id);
"""

_DB_PATH: Optional[str] = None


def _candidate_paths():
    env_path = os.environ.get("VENDORAGUARD_DB_PATH")
    if env_path:
        yield env_path
    yield str(Path(__file__).resolve().parent / "data" / "vendoraguard_audit.db")
    yield str(Path(tempfile.gettempdir()) / "vendoraguard_audit.db")


def _open(path: str) -> sqlite3.Connection:
    # isolation_level=None -> autocommit; transactions are managed explicitly.
    conn = sqlite3.connect(path, timeout=15, isolation_level=None, check_same_thread=False)
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


def init_db() -> str:
    """Create the schema in the first writable location and return its path."""
    global _DB_PATH
    if _DB_PATH:
        return _DB_PATH
    last_error: Optional[Exception] = None
    for path in _candidate_paths():
        try:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            with closing(_open(path)) as conn:
                conn.executescript(SCHEMA)
                conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()
            _DB_PATH = path
            return path
        except (sqlite3.Error, OSError) as exc:
            last_error = exc
    raise RuntimeError(f"Could not initialise the audit database: {last_error}")


def _connect() -> sqlite3.Connection:
    return _open(init_db())


def _row_hash(prev_hash: str, record: dict) -> str:
    payload = json.dumps({k: record.get(k, "") or "" for k in FIELDS}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256((prev_hash + payload).encode("utf-8")).hexdigest()


def log_event(*, assessment_id: str, vendor: str, reviewer: str, event_type: str,
              finding_id: str = "", control_id: str = "", from_status: str = "", to_status: str = "",
              from_risk: str = "", to_risk: str = "", rationale: str = "") -> dict:
    """Append one audit record (atomic, hash-chained). Returns the stored record."""
    for name, value in (("assessment_id", assessment_id), ("vendor", vendor),
                        ("reviewer", reviewer), ("event_type", event_type)):
        if not str(value or "").strip():
            raise ValueError(f"Audit field '{name}' is required.")
    record = {
        "ts_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "assessment_id": assessment_id, "vendor": vendor, "reviewer": reviewer,
        "event_type": event_type, "finding_id": finding_id, "control_id": control_id,
        "from_status": from_status, "to_status": to_status, "from_risk": from_risk,
        "to_risk": to_risk, "rationale": rationale,
    }
    record = {k: str(v or "").strip() for k, v in record.items()}
    with closing(_connect()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            last = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = last[0] if last else GENESIS_HASH
            row_hash = _row_hash(prev_hash, record)
            conn.execute(
                f"INSERT INTO audit_log ({', '.join(FIELDS)}, prev_hash, row_hash) "
                f"VALUES ({', '.join('?' for _ in FIELDS)}, ?, ?)",
                [record[k] for k in FIELDS] + [prev_hash, row_hash],
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    return {**record, "prev_hash": prev_hash, "row_hash": row_hash}


def fetch_events(assessment_id: Optional[str] = None, finding_id: Optional[str] = None) -> pd.DataFrame:
    query = "SELECT * FROM audit_log"
    clauses, params = [], []
    if assessment_id:
        clauses.append("assessment_id = ?")
        params.append(assessment_id)
    if finding_id:
        clauses.append("finding_id = ?")
        params.append(finding_id)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY id ASC"
    with closing(_connect()) as conn:
        return pd.read_sql_query(query, conn, params=params)


def verify_chain() -> tuple[bool, int, Optional[int]]:
    """Recompute the full hash chain. Returns (ok, records_checked, first_broken_id)."""
    with closing(_connect()) as conn:
        rows = conn.execute(
            f"SELECT id, {', '.join(FIELDS)}, prev_hash, row_hash FROM audit_log ORDER BY id ASC"
        ).fetchall()
    expected_prev = GENESIS_HASH
    for row in rows:
        row_id = row[0]
        record = dict(zip(FIELDS, row[1:1 + len(FIELDS)]))
        prev_hash, row_hash = row[-2], row[-1]
        if prev_hash != expected_prev or _row_hash(prev_hash, record) != row_hash:
            return False, len(rows), row_id
        expected_prev = row_hash
    return True, len(rows), None
