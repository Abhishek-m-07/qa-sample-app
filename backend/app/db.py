"""SQLite persistence, scan summaries, findings queries, and CSV export."""

import csv
import io
import json
import sqlite3
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from app.checks import SEVERITY_ORDER, STATUS_ORDER, FindingRecord, compute_score

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    account_ids TEXT NOT NULL,
    upload_id TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS scans_org_seq ON scans (org_id, seq);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    provider TEXT NOT NULL,
    account_id TEXT NOT NULL,
    region TEXT,
    resource_id TEXT,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    details TEXT NOT NULL,
    resource_description TEXT,
    status_rank INTEGER NOT NULL,
    severity_rank INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_scan_sort
    ON findings (scan_id, status_rank, severity_rank, check_id, resource_id);

CREATE TABLE IF NOT EXISTS uploads (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    status TEXT NOT NULL,
    file_path TEXT,
    created_at TEXT NOT NULL
);
"""

FILTER_FIELDS = ("status", "severity", "provider", "account_id", "check_id")
FINDING_FIELDS = (
    "id",
    "scan_id",
    "check_id",
    "title",
    "provider",
    "account_id",
    "region",
    "resource_id",
    "status",
    "severity",
    "details",
    "resource_description",
)
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path

    def initialise(self, now: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
            conn.execute(
                "UPDATE scans SET status = 'FAILED', finished_at = ?, error = ? "
                "WHERE status = 'RUNNING'",
                (now, "Scan interrupted by service restart"),
            )

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()


def insert_upload(
    conn: sqlite3.Connection, upload_id: str, org_id: str, filename: str, created_at: str
) -> None:
    conn.execute(
        "INSERT INTO uploads (id, org_id, filename, status, created_at) VALUES (?, ?, ?, 'PENDING', ?)",
        (upload_id, org_id, filename, created_at),
    )


def mark_upload_ready(conn: sqlite3.Connection, upload_id: str, file_path: str) -> None:
    conn.execute(
        "UPDATE uploads SET status = 'READY', file_path = ? WHERE id = ?",
        (file_path, upload_id),
    )


def get_upload(conn: sqlite3.Connection, upload_id: str, org_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM uploads WHERE id = ? AND org_id = ?",
        (upload_id, org_id),
    ).fetchone()


def insert_scan(
    conn: sqlite3.Connection,
    scan_id: str,
    org_id: str,
    started_at: str,
    account_ids: Sequence[str],
    upload_id: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO scans (id, org_id, status, started_at, account_ids, upload_id) "
        "VALUES (?, ?, 'RUNNING', ?, ?, ?)",
        (scan_id, org_id, started_at, json.dumps(list(account_ids)), upload_id),
    )


def complete_scan(
    conn: sqlite3.Connection, scan_id: str, findings: Sequence[FindingRecord], finished_at: str
) -> None:
    conn.executemany(
        "INSERT INTO findings (scan_id, check_id, title, provider, account_id, region, "
        "resource_id, status, severity, details, resource_description, status_rank, severity_rank) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                scan_id,
                f.check_id,
                f.title,
                f.provider,
                f.account_id,
                f.region,
                f.resource_id,
                f.status,
                f.severity,
                f.details,
                f.resource_description,
                STATUS_ORDER.index(f.status),
                SEVERITY_ORDER.index(f.severity),
            )
            for f in findings
        ],
    )
    conn.execute(
        "UPDATE scans SET status = 'COMPLETED', finished_at = ? WHERE id = ?",
        (finished_at, scan_id),
    )


def fail_scan(conn: sqlite3.Connection, scan_id: str, finished_at: str, error: str) -> None:
    conn.execute(
        "UPDATE scans SET status = 'FAILED', finished_at = ?, error = ? WHERE id = ?",
        (finished_at, error, scan_id),
    )


def get_scan(conn: sqlite3.Connection, scan_id: str, org_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM scans WHERE id = ? AND org_id = ?",
        (scan_id, org_id),
    ).fetchone()


def get_scan_by_id(conn: sqlite3.Connection, scan_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()


def list_scans(
    conn: sqlite3.Connection, org_id: str, page: int, page_size: int
) -> tuple[list[sqlite3.Row], int]:
    total = conn.execute("SELECT COUNT(*) FROM scans WHERE org_id = ?", (org_id,)).fetchone()[0]
    offset = (page - 1) * page_size
    if offset >= total:
        return [], total
    rows = conn.execute(
        "SELECT * FROM scans WHERE org_id = ? ORDER BY seq DESC LIMIT ? OFFSET ?",
        (org_id, page_size, offset),
    ).fetchall()
    return rows, total


def delete_scan(conn: sqlite3.Connection, scan_id: str) -> None:
    conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))


def tally_findings(
    conn: sqlite3.Connection, scan_ids: Sequence[str]
) -> dict[str, list[sqlite3.Row]]:
    tallies: dict[str, list[sqlite3.Row]] = {sid: [] for sid in scan_ids}
    if not scan_ids:
        return tallies
    placeholders = ", ".join("?" for _ in scan_ids)
    rows = conn.execute(
        f"SELECT scan_id, account_id, status, severity, COUNT(*) AS count "
        f"FROM findings WHERE scan_id IN ({placeholders}) "
        f"GROUP BY scan_id, account_id, status, severity",
        list(scan_ids),
    ).fetchall()
    for row in rows:
        tallies[row["scan_id"]].append(row)
    return tallies


def summarise_scan(scan: sqlite3.Row, tally: list[sqlite3.Row]) -> dict[str, Any]:
    account_ids = json.loads(scan["account_ids"])
    counts = {"PASS": 0, "FAIL": 0, "CANNOT_SCAN": 0}
    fail_by_severity = dict.fromkeys(SEVERITY_ORDER, 0)
    per_account: dict[str, Counter[str]] = {aid: Counter() for aid in account_ids}
    for row in tally:
        counts[row["status"]] += row["count"]
        per_account.setdefault(row["account_id"], Counter())[row["status"]] += row["count"]
        if row["status"] == "FAIL":
            fail_by_severity[row["severity"]] += row["count"]

    return {
        "id": scan["id"],
        "status": scan["status"],
        "started_at": scan["started_at"],
        "finished_at": scan["finished_at"],
        "account_ids": account_ids,
        "counts": counts,
        "fail_by_severity": fail_by_severity,
        "score": compute_score(counts["PASS"], counts["FAIL"]),
        "account_scores": {
            aid: compute_score(counter["PASS"], counter["FAIL"])
            for aid, counter in per_account.items()
        },
    }


def _where_clause(scan_id: str, filters: Mapping[str, str | None]) -> tuple[str, list[str]]:
    clauses = ["scan_id = ?"]
    params = [scan_id]
    for field in FILTER_FIELDS:
        val = (filters.get(field) or "").strip()
        if not val:
            continue
        if field == "severity":
            clauses.append("severity = ?")
        else:
            clauses.append(f"lower({field}) = lower(?)")
        params.append(val)
    return " AND ".join(clauses), params


def page_findings(
    conn: sqlite3.Connection,
    scan_id: str,
    filters: Mapping[str, str | None],
    page: int,
    page_size: int,
) -> tuple[list[dict[str, Any]], int]:
    where, params = _where_clause(scan_id, filters)
    total = conn.execute("SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan_id,)).fetchone()[0]
    offset = (page - 1) * page_size
    if offset >= total:
        return [], total
    rows = conn.execute(
        f"SELECT * FROM findings WHERE {where} "
        f"ORDER BY status_rank, severity_rank, check_id, COALESCE(resource_id, ''), id "
        f"LIMIT ? OFFSET ?",
        [*params, page_size, offset],
    ).fetchall()
    return [{field: row[field] for field in FINDING_FIELDS} for row in rows], total


def export_findings_csv(
    conn: sqlite3.Connection, scan_id: str, filters: Mapping[str, str | None]
) -> str:
    where, params = _where_clause(scan_id, filters)
    rows = conn.execute(
        f"SELECT * FROM findings WHERE {where} "
        f"ORDER BY status_rank, severity_rank, check_id, COALESCE(resource_id, ''), id",
        params,
    ).fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(FINDING_FIELDS)
    for row in rows:
        writer.writerow(_csv_cell(row[field]) for field in FINDING_FIELDS)
    return buf.getvalue()


def _csv_cell(val: object) -> str:
    if val is None:
        return ""
    text = str(val)
    if text.startswith(FORMULA_PREFIXES):
        return "'" + text
    return text
