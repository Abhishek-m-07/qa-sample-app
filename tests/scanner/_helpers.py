"""Shared helpers for scanner tests."""

import json
from datetime import datetime
from pathlib import Path

import pytest
from app.checks import CHECK_CATALOG, parse_utc, run_collection

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data"
SCHEMA_DIR = ROOT / "tests" / "schemas"

# Same instant as snapshot_taken_at in data/*.json, so boundary maths matches the shipped data.
SNAPSHOT_TAKEN_AT = "2026-11-01T00:00:00Z"
CHECKS = {c.id: c for c in CHECK_CATALOG}


def load_inventory(name: str) -> dict:
    return json.loads((DATA_DIR / f"{name}_inventory.json").read_text(encoding="utf-8"))


def evaluate(check_id: str, resource: dict, taken_at: str = SNAPSHOT_TAKEN_AT) -> tuple[str, str]:
    """Run one resource through the real engine path (run_collection) -> (status, details).

    Using run_collection (not the raw check function) means CANNOT_SCAN mapping is exercised too.
    """
    findings = run_collection(CHECKS[check_id], "acct-1", [resource], parse_utc(taken_at))
    assert len(findings) == 1, f"expected exactly one finding, got {findings}"
    return findings[0].status, findings[0].details


def evaluate_many(check_id: str, resources: list, taken_at: datetime | None = None):
    return run_collection(CHECKS[check_id], "acct-1", resources, taken_at or parse_utc(SNAPSHOT_TAKEN_AT))


# Confirmed defects (see BUG_REPORTS.md). strict=True: the test turns into a CI failure (XPASS)
# the day the bug is fixed, forcing the marker to be removed.
BUG_001 = pytest.mark.xfail(
    strict=True, reason="BUG-001: AWS-EC2-01 ignores IPv6 ::/0 (INTERNET_CIDRS lacks it)"
)
BUG_002 = pytest.mark.xfail(
    strict=True, reason="BUG-002: AWS-IAM-01 fails a key aged exactly 90 days (uses >= instead of >)"
)
BUG_003 = pytest.mark.xfail(
    strict=True,
    reason="BUG-003: one malformed record aborts the rest of the collection (try wraps whole loop)",
)
