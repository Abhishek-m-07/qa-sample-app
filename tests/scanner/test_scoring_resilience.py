"""Scoring, error handling, resilience and concurrency rules of the scan engine."""

import time
from datetime import UTC, datetime

import pytest
from _helpers import BUG_002, BUG_003, SNAPSHOT_TAKEN_AT, evaluate_many
from app.checks import compute_score, scan_snapshot

ALL_TRUE = {
    "block_public_acls": True,
    "ignore_public_acls": True,
    "block_public_policy": True,
    "restrict_public_buckets": True,
}


def snapshot(*accounts, taken_at=SNAPSHOT_TAKEN_AT):
    return {"snapshot_taken_at": taken_at, "accounts": list(accounts)}


def aws_account(account_id="111", resources=None, errors=None, latency=0):
    return {
        "provider": "aws",
        "account_id": account_id,
        "name": account_id,
        "simulated_latency_ms": latency,
        "errors": errors or {},
        "resources": resources if resources is not None else {},
    }


def good_bucket(name):
    return {"name": name, "region": "us-east-1", "public_access_block": ALL_TRUE}


def bad_bucket(name):
    return {"name": name, "region": "us-east-1", "public_access_block": None}


# --------------------------------------------------------------------------- score
@pytest.mark.scanner
@pytest.mark.parametrize(
    ("passed", "failed", "expected"),
    [
        (0, 0, None),
        (1, 0, 100.0),
        (0, 1, 0.0),
        (1, 1, 50.0),
        (1, 2, 33.3),
        (2, 3, 40.0),
        (2, 1, 66.7),
        (14, 10, 58.3),
        (1, 15, 6.3),  # 6.25 exactly -> half-up gives 6.3 (banker's rounding would give 6.2)
        (5, 11, 31.3),  # 31.25 exactly -> 31.3
        (1, 7, 12.5),
        (99, 1, 99.0),
    ],
)
def test_score_formula_half_up(passed, failed, expected):
    assert compute_score(passed, failed) == expected


@pytest.mark.scanner
def test_cannot_scan_is_excluded_from_score():
    """CANNOT_SCAN findings must not change PASS/FAIL based scoring."""
    resources = [good_bucket("a"), bad_bucket("b"), {"name": "c", "region": "x"}]  # PASS, FAIL, CANNOT_SCAN
    findings = evaluate_many("AWS-S3-01", resources)
    statuses = sorted(f.status for f in findings)
    assert statuses == ["CANNOT_SCAN", "FAIL", "PASS"]
    passed = statuses.count("PASS")
    failed = statuses.count("FAIL")
    assert compute_score(passed, failed) == 50.0


# ------------------------------------------------------------------ errors / missing
@pytest.mark.scanner
def test_error_entry_emits_single_cannot_scan_with_null_resource_and_code():
    snap = snapshot(
        aws_account(errors={"iam_users": "AccessDenied"}, resources={"iam_users": [{"user_name": "x"}]})
    )
    findings = [f for f in scan_snapshot(snap, ["111"]) if f.check_id == "AWS-IAM-01"]
    assert len(findings) == 1
    f = findings[0]
    assert f.status == "CANNOT_SCAN"
    assert f.resource_id is None
    assert "AccessDenied" in f.details


@pytest.mark.scanner
def test_missing_collection_produces_zero_findings():
    snap = snapshot(aws_account(resources={"s3_buckets": [good_bucket("a")]}))
    check_ids = {f.check_id for f in scan_snapshot(snap, ["111"])}
    assert check_ids == {"AWS-S3-01"}  # no EC2 / IAM findings at all


@pytest.mark.scanner
def test_empty_collection_produces_zero_findings():
    snap = snapshot(aws_account(resources={"s3_buckets": [], "security_groups": [], "iam_users": []}))
    assert scan_snapshot(snap, ["111"]) == []


@pytest.mark.scanner
def test_account_without_resources_or_errors_yields_no_findings():
    assert scan_snapshot(snapshot(aws_account()), ["111"]) == []


@pytest.mark.scanner
def test_checks_only_run_for_their_own_provider():
    azure = {
        "provider": "azure",
        "account_id": "az-1",
        "name": "az",
        "errors": {},
        "resources": {
            "network_security_groups": [{"name": "n", "rules": []}],
            "s3_buckets": [good_bucket("x")],
        },
    }
    findings = scan_snapshot(snapshot(azure), ["az-1"])
    assert {f.check_id for f in findings} == {"AZ-NSG-01"}


# ---------------------------------------------------------- malformed-record isolation
@BUG_003
@pytest.mark.scanner
def test_malformed_record_does_not_abort_following_resources():
    """Spec: one malformed record emits CANNOT_SCAN *without aborting remaining resources*."""
    resources = [
        good_bucket("first"),
        {"name": "broken", "region": "x"},
        bad_bucket("third"),
        good_bucket("fourth"),
    ]
    findings = evaluate_many("AWS-S3-01", resources)
    by_resource = {f.resource_id: f.status for f in findings}
    assert by_resource == {"first": "PASS", "broken": "CANNOT_SCAN", "third": "FAIL", "fourth": "PASS"}


@BUG_003
@pytest.mark.scanner
def test_resource_without_id_field_does_not_abort_following_resources():
    resources = [good_bucket("first"), {"region": "x", "public_access_block": ALL_TRUE}, bad_bucket("last")]
    findings = evaluate_many("AWS-S3-01", resources)
    assert len(findings) == 3
    assert [f.status for f in findings] == ["PASS", "CANNOT_SCAN", "FAIL"]


VALID = {
    "AWS-S3-01": good_bucket("ok"),
    "AWS-EC2-01": {"group_id": "sg-ok", "ingress": []},
    "AWS-IAM-01": {"user_name": "ok", "access_keys": []},
    "AZ-NSG-01": {"name": "ok", "rules": []},
    "GCP-GCS-01": {"name": "ok", "iam_bindings": [], "uniform_bucket_level_access": True},
    "GCP-GCS-02": {"name": "ok", "iam_bindings": [], "uniform_bucket_level_access": True},
    "GCP-VPC-01": {"name": "ok", "direction": "INGRESS", "source_ranges": [], "allowed": []},
}
MALFORMED = {
    "AWS-S3-01": {"name": "bad"},  # public_access_block missing
    "AWS-EC2-01": {"group_id": "bad", "ingress": "oops"},
    "AWS-IAM-01": {"user_name": "bad", "access_keys": "oops"},
    "AZ-NSG-01": {"name": "bad", "rules": "oops"},
    "GCP-GCS-01": {"name": "bad", "iam_bindings": "oops"},
    "GCP-GCS-02": {"name": "bad"},  # uniform_bucket_level_access missing
    "GCP-VPC-01": {"name": "bad", "disabled": "oops"},
}


@BUG_003
@pytest.mark.scanner
@pytest.mark.parametrize("check_id", sorted(VALID))
def test_malformed_record_isolation_for_every_check(check_id):
    """[malformed, valid] must yield CANNOT_SCAN for the first and PASS for the second, for all 7 checks."""
    findings = evaluate_many(check_id, [MALFORMED[check_id], VALID[check_id]])
    assert [f.status for f in findings] == ["CANNOT_SCAN", "PASS"]


# --------------------------------------------------------------------- snapshot time
@BUG_002
@pytest.mark.scanner
def test_age_checks_use_snapshot_taken_at_in_utc_from_scan_snapshot():
    key = {"key_id": "K1", "status": "Active", "created_at": "2026-08-03T00:00:00Z"}
    users = [{"user_name": "u", "access_keys": [key]}]
    # 05:30 local == 00:00 UTC => exactly 90 days => PASS
    snap = snapshot(aws_account(resources={"iam_users": users}), taken_at="2026-11-01T05:30:00+05:30")
    findings = scan_snapshot(snap, ["111"])
    assert [f.status for f in findings] == ["PASS"]


# ---------------------------------------------------------------------- concurrency
@pytest.mark.scanner
def test_accounts_are_scanned_concurrently():
    latency_ms = 300
    accounts = [
        aws_account(str(i), {"s3_buckets": [good_bucket(f"b{i}")]}, latency=latency_ms) for i in range(4)
    ]
    snap = snapshot(*accounts)
    ids = [a["account_id"] for a in accounts]

    started = time.perf_counter()
    findings = scan_snapshot(snap, ids, workers=4)
    parallel = time.perf_counter() - started

    assert len(findings) == 4
    # sequential would need >= 1.2 s; allow generous slack for slow CI runners
    assert parallel < 0.9, f"4 accounts x {latency_ms}ms took {parallel:.2f}s - not concurrent"


@pytest.mark.scanner
def test_single_worker_is_sequential_and_results_match_parallel():
    accounts = [
        aws_account(str(i), {"s3_buckets": [good_bucket(f"b{i}"), bad_bucket(f"x{i}")]}, latency=50)
        for i in range(3)
    ]
    snap = snapshot(*accounts)
    ids = [a["account_id"] for a in accounts]
    serial = scan_snapshot(snap, ids, workers=1)
    parallel = scan_snapshot(snap, ids, workers=4)
    assert serial == parallel  # same findings, same (account) order


@pytest.mark.scanner
def test_result_order_follows_requested_account_order():
    accounts = [
        aws_account(str(i), {"s3_buckets": [good_bucket(f"b{i}")]}, latency=(3 - i) * 100) for i in range(3)
    ]
    snap = snapshot(*accounts)
    findings = scan_snapshot(snap, ["2", "0", "1"], workers=4)
    assert [f.account_id for f in findings] == ["2", "0", "1"]


@pytest.mark.scanner
def test_scan_snapshot_with_no_accounts_returns_empty():
    assert scan_snapshot(snapshot(aws_account()), []) == []


def test_snapshot_time_constant_is_utc():
    assert datetime.fromisoformat(SNAPSHOT_TAKEN_AT.replace("Z", "+00:00")).tzinfo == UTC
