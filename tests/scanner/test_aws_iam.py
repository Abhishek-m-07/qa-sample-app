"""AWS-IAM-01: FAIL if any Active key has (snapshot_taken_at - created_at) > 90 days.

Exactly 90 days is PASS. Inactive keys PASS. Age is measured against snapshot_taken_at, never 'now'.
"""

from datetime import UTC, datetime, timedelta

import pytest
from _helpers import BUG_002, SNAPSHOT_TAKEN_AT, evaluate

CHECK = "AWS-IAM-01"
TAKEN = datetime(2026, 11, 1, tzinfo=UTC)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def user(*keys):
    return {"user_name": "u1", "access_keys": list(keys)}


def key(age: timedelta | None, status="Active", **extra):
    k = {"key_id": "AKIA1", "status": status, **extra}
    if age is not None:
        k["created_at"] = iso(TAKEN - age)
    return k


D = timedelta
CASES = [
    # ---- boundary around 90 days (the most bug-prone area)
    pytest.param(user(key(D(days=90))), "PASS", marks=BUG_002, id="exactly-90-days"),
    pytest.param(user(key(D(days=90, seconds=1))), "FAIL", id="90-days-plus-1s"),
    pytest.param(user(key(D(days=89, hours=23, minutes=59, seconds=59))), "PASS", id="90-days-minus-1s"),
    pytest.param(user(key(D(days=91))), "FAIL", id="91-days"),
    pytest.param(user(key(D(days=89))), "PASS", id="89-days"),
    pytest.param(user(key(D(days=0))), "PASS", id="created-at-snapshot-instant"),
    pytest.param(user(key(D(days=365))), "FAIL", id="one-year-old"),
    # ---- key status handling
    pytest.param(user(key(D(days=400), status="Inactive")), "PASS", id="inactive-old-key"),
    pytest.param(
        user(key(D(days=400), status="Inactive"), key(D(days=10))), "PASS", id="inactive-old-plus-new-active"
    ),
    pytest.param(user(key(D(days=10)), key(D(days=120))), "FAIL", id="one-of-two-active-keys-old"),
    pytest.param(
        user(key(D(days=120), status="Inactive"), key(D(days=120))),
        "FAIL",
        id="active-old-beside-inactive-old",
    ),
    pytest.param(user(), "PASS", id="user-without-keys"),
    # ---- timestamp formats are normalised to UTC
    pytest.param(
        user(key(None, created_at="2026-08-03T05:30:00+05:30")),
        "PASS",
        marks=BUG_002,
        id="offset-ts-exactly-90d",
    ),
    pytest.param(user(key(None, created_at="2026-08-03T05:29:59+05:30")), "FAIL", id="offset-ts-90d-plus-1s"),
    pytest.param(
        user(key(None, created_at="2026-08-03T00:00:00+00:00")),
        "PASS",
        marks=BUG_002,
        id="explicit-utc-offset",
    ),
    # ---- malformed
    pytest.param({"user_name": "u1"}, "CANNOT_SCAN", id="access_keys-missing"),
    pytest.param({"user_name": "u1", "access_keys": "none"}, "CANNOT_SCAN", id="access_keys-not-list"),
    pytest.param(user("AKIA"), "CANNOT_SCAN", id="key-not-object"),
    pytest.param(user(key(None)), "CANNOT_SCAN", id="active-key-without-created_at"),
    pytest.param(user(key(None, created_at="yesterday")), "CANNOT_SCAN", id="created_at-unparseable"),
    pytest.param(user(key(None, created_at=None)), "CANNOT_SCAN", id="created_at-null"),
]


@pytest.mark.scanner
@pytest.mark.parametrize(("resource", "expected"), CASES)
def test_iam_key_age(resource, expected):
    status, details = evaluate(CHECK, resource)
    assert status == expected, details


@BUG_002
@pytest.mark.scanner
def test_iam_age_is_relative_to_snapshot_not_wall_clock():
    """Same key flips from PASS to FAIL only when the *snapshot* time moves, proving no use of now()."""
    resource = user(key(None, created_at="2026-08-03T00:00:00Z"))
    assert evaluate(CHECK, resource, taken_at="2026-11-01T00:00:00Z")[0] == "PASS"
    assert evaluate(CHECK, resource, taken_at="2026-11-01T00:00:01Z")[0] == "FAIL"
    # snapshot time given in a non-UTC offset describes the same instant
    assert evaluate(CHECK, resource, taken_at="2026-11-01T05:30:00+05:30")[0] == "PASS"


@pytest.mark.scanner
def test_iam_fail_details_mention_key_and_age():
    status, details = evaluate(CHECK, user(key(D(days=120))))
    assert status == "FAIL"
    assert "AKIA1" in details
    assert "120" in details


@pytest.mark.scanner
def test_iam_missing_user_name_is_cannot_scan():
    status, _ = evaluate(CHECK, {"access_keys": []})
    assert status == "CANNOT_SCAN"


def test_helper_constant_matches_taken():
    assert SNAPSHOT_TAKEN_AT == "2026-11-01T00:00:00Z"
