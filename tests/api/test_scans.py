"""Scan lifecycle: create, list, read, concurrency (409), delete, scoring, and the Acme/Globex oracle."""

import re
import threading
from datetime import datetime

import pytest
from bugs import BUG_001, BUG_002, BUG_012
from expectations import (
    ACME_EXPECTED,
    ACME_GCP,
    ACME_PROD,
    ACME_SBX,
    GLOBEX_EXPECTED,
    GLOBEX_PROD,
    account_scores,
    tally,
)
from support import all_findings, aws_account, bucket, half_up, make_upload, snapshot, wait_terminal

pytestmark = pytest.mark.api
ISO_UTC_MS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


def ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# ----------------------------------------------------------------------- reference endpoints
def test_checks_catalog_matches_spec(acme_viewer):
    checks = {c["id"]: c for c in acme_viewer.get("/api/checks").json()}
    assert {k: (v["provider"], v["severity"]) for k, v in checks.items()} == {
        "AWS-S3-01": ("aws", "HIGH"),
        "AWS-EC2-01": ("aws", "CRITICAL"),
        "AWS-IAM-01": ("aws", "MEDIUM"),
        "AZ-NSG-01": ("azure", "CRITICAL"),
        "GCP-GCS-01": ("gcp", "HIGH"),
        "GCP-GCS-02": ("gcp", "LOW"),
        "GCP-VPC-01": ("gcp", "CRITICAL"),
    }
    assert all(c["title"] for c in checks.values())


def test_accounts_lists_providers_and_names(acme_admin, globex_admin):
    acme = {a["account_id"]: a for a in acme_admin.get("/api/accounts").json()}
    assert {a["provider"] for a in acme.values()} == {"aws", "azure", "gcp"}
    assert acme[ACME_PROD]["name"] == "acme-aws-prod"
    assert [a["account_id"] for a in globex_admin.get("/api/accounts").json()] == [GLOBEX_PROD]


# ----------------------------------------------------------------------- start a scan
def test_start_scan_returns_202_running_with_empty_results(acme_admin, scan_factory):
    r = scan_factory.start(acme_admin, {})
    assert r.status_code == 202
    s = r.json()
    assert re.fullmatch(r"scn_[0-9a-f]{12}", s["id"])
    assert s["status"] == "RUNNING"
    assert ISO_UTC_MS.match(s["started_at"]) and s["finished_at"] is None
    assert len(s["account_ids"]) == 4
    assert s["counts"] == {"PASS": 0, "FAIL": 0, "CANNOT_SCAN": 0}
    assert s["score"] is None
    assert s["fail_by_severity"] == {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}


def test_start_scan_without_body_scans_all_accounts(acme_admin, scan_factory):
    r = acme_admin.post("/api/scans")  # no JSON body at all
    assert r.status_code == 202
    scan_factory._created.append((acme_admin, r.json()["id"]))
    assert len(r.json()["account_ids"]) == 4


def test_scan_can_target_a_subset_of_accounts(acme_admin, scan_factory):
    scan = scan_factory.create(acme_admin, [ACME_GCP])
    assert scan["account_ids"] == [ACME_GCP]
    assert {f["account_id"] for f in all_findings(acme_admin, scan["id"])} == {ACME_GCP}
    assert set(scan["account_scores"]) == {ACME_GCP}


@pytest.mark.parametrize(
    "body",
    [
        {"account_ids": []},
        {"account_ids": [ACME_GCP, ACME_GCP]},
        {"account_ids": ["no-such-account"]},
        {"account_ids": [ACME_GCP, "no-such-account"]},
        {"account_ids": [""]},
        {"account_ids": "acme-gcp-platform"},
        {"account_ids": [1, 2]},
        {"account_ids": {"a": 1}},
        {"upload_id": 5},
    ],
    ids=[
        "empty",
        "duplicate",
        "unknown",
        "known-plus-unknown",
        "empty-string",
        "string-not-list",
        "ints",
        "object",
        "bad-upload-type",
    ],
)
def test_invalid_scan_requests_are_422_and_create_nothing(acme_admin, scan_factory, body):
    before = acme_admin.get("/api/scans").json()["total"]
    assert scan_factory.start(acme_admin, body).status_code == 422
    assert acme_admin.get("/api/scans").json()["total"] == before


def test_scan_completes_with_consistent_summary(acme_scan):
    s = acme_scan
    assert s["status"] == "COMPLETED"
    assert ts(s["finished_at"]) >= ts(s["started_at"])
    assert sum(s["counts"].values()) == 26
    assert sum(s["fail_by_severity"].values()) == s["counts"]["FAIL"]
    assert s["score"] == half_up(s["counts"]["PASS"], s["counts"]["FAIL"])


@pytest.mark.slow
def test_accounts_are_scanned_concurrently_not_one_after_another(acme_scan):
    """Acme accounts simulate 0.8+1.2+0.6+1.0 s of latency: 3.6 s sequentially, ~1.2 s with 4 workers."""
    took = (ts(acme_scan["finished_at"]) - ts(acme_scan["started_at"])).total_seconds()
    assert 1.0 <= took < 3.0, f"scan took {took:.2f}s"


# ----------------------------------------------------------------------- oracle (scanner results via the API)
def test_acme_scan_emits_exactly_the_expected_findings(acme_admin, acme_scan):
    got = {
        (f["check_id"], f["account_id"], f["resource_id"]) for f in all_findings(acme_admin, acme_scan["id"])
    }
    assert got == set(ACME_EXPECTED)


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        pytest.param(
            k, v,
            marks=BUG_001 if k[2] == "sg-acme-ssh-v6" else BUG_002 if k[2] == "deploy-bot" else (),
            id="|".join(str(x) for x in k),
        )
        for k, v in ACME_EXPECTED.items()
    ],
)  # fmt: skip
def test_acme_finding_status_via_api(acme_admin, acme_scan, key, expected):
    by_key = {
        (f["check_id"], f["account_id"], f["resource_id"]): f
        for f in all_findings(acme_admin, acme_scan["id"])
    }
    assert by_key[key]["status"] == expected, by_key[key]["details"]


@BUG_001
@BUG_002
def test_acme_fail_by_severity_via_api(acme_scan):
    assert acme_scan["fail_by_severity"] == tally(ACME_EXPECTED)[1]  # CRITICAL 5, HIGH 3, MEDIUM 1, LOW 1


def test_acme_totals_and_scores_via_api(acme_scan):
    counts, _ = tally(ACME_EXPECTED)
    assert acme_scan["counts"] == counts
    assert acme_scan["score"] == 58.3
    assert acme_scan["account_scores"] == account_scores(ACME_EXPECTED)
    assert acme_scan["account_scores"][ACME_SBX] == 100.0  # CANNOT_SCAN excluded


def test_globex_scan_via_api(globex_admin, globex_scan):
    got = {
        (f["check_id"], f["account_id"], f["resource_id"]): f["status"]
        for f in all_findings(globex_admin, globex_scan["id"])
    }
    assert got == GLOBEX_EXPECTED
    assert globex_scan["score"] == 50.0 and globex_scan["fail_by_severity"]["CRITICAL"] == 1


# ----------------------------------------------------------------------- scoring through uploaded snapshots
def run_snapshot(client, scan_factory, snap):
    upload_id = make_upload(client, snap)
    r = scan_factory.start(client, {"upload_id": upload_id})
    assert r.status_code == 202, r.text
    return wait_terminal(client, r.json()["id"])


def test_score_is_null_when_only_cannot_scan_findings_exist(acme_admin, scan_factory):
    snap = snapshot(
        aws_account("only-errors", errors={"s3_buckets": "AccessDenied", "security_groups": "AccessDenied"})
    )
    scan = run_snapshot(acme_admin, scan_factory, snap)
    assert scan["status"] == "COMPLETED"
    assert scan["counts"] == {"PASS": 0, "FAIL": 0, "CANNOT_SCAN": 2}
    assert scan["score"] is None
    assert scan["account_scores"] == {"only-errors": None}


def test_score_is_null_for_a_scan_without_any_findings(acme_admin, scan_factory):
    scan = run_snapshot(acme_admin, scan_factory, snapshot(aws_account("empty-acct")))
    assert scan["counts"] == {"PASS": 0, "FAIL": 0, "CANNOT_SCAN": 0}
    assert scan["score"] is None


@pytest.mark.parametrize(
    ("good", "bad", "expected"),
    [(1, 15, 6.3), (5, 11, 31.3), (1, 2, 33.3), (2, 1, 66.7), (3, 0, 100.0), (0, 3, 0.0)],
    ids=["6.25->6.3", "31.25->31.3", "33.33", "66.67", "all-pass", "all-fail"],
)
def test_score_rounding_is_half_up(acme_admin, scan_factory, good, bad, expected):
    buckets = [bucket(f"g{i}") for i in range(good)] + [bucket(f"b{i}", good=False) for i in range(bad)]
    scan = run_snapshot(acme_admin, scan_factory, snapshot(aws_account("rounding", {"s3_buckets": buckets})))
    assert (scan["counts"]["PASS"], scan["counts"]["FAIL"]) == (good, bad)
    assert scan["score"] == expected
    assert scan["account_scores"]["rounding"] == expected


def test_cannot_scan_resources_do_not_move_the_score(acme_admin, scan_factory):
    buckets = [bucket("ok"), bucket("bad", good=False), {"name": "broken"}]  # PASS, FAIL, CANNOT_SCAN
    scan = run_snapshot(acme_admin, scan_factory, snapshot(aws_account("mixed", {"s3_buckets": buckets})))
    assert scan["counts"] == {"PASS": 1, "FAIL": 1, "CANNOT_SCAN": 1}
    assert scan["score"] == 50.0


def test_scan_with_unscannable_snapshot_reaches_a_terminal_state(acme_admin, scan_factory):
    """An account without `provider` makes the engine raise; the scan must end FAILED, not hang RUNNING."""
    scan = run_snapshot(
        acme_admin,
        scan_factory,
        {"snapshot_taken_at": "2026-11-01T00:00:00Z", "accounts": [{"account_id": "broken"}]},
    )
    assert scan["status"] in ("FAILED", "COMPLETED")
    assert scan["finished_at"] is not None
    assert acme_admin.delete(f"/api/scans/{scan['id']}").status_code == 204


# ----------------------------------------------------------------------- list / read
def test_scans_are_listed_newest_first(acme_admin, scan_factory):
    ids = [scan_factory.create(acme_admin, [ACME_GCP])["id"] for _ in range(3)]
    listed = [s["id"] for s in acme_admin.get("/api/scans", params={"page_size": 100}).json()["items"]]
    assert [i for i in listed if i in ids] == ids[::-1]
    assert listed[:3] == ids[::-1]


def test_scan_list_pagination_is_consistent(acme_admin, scan_factory):
    for _ in range(3):
        scan_factory.create(acme_admin, [ACME_GCP])
    total = acme_admin.get("/api/scans").json()["total"]
    seen = []
    page = 1
    while True:
        body = acme_admin.get("/api/scans", params={"page": page, "page_size": 2}).json()
        assert body["page"] == page and body["page_size"] == 2 and body["total"] == total
        assert len(body["items"]) <= 2
        seen += [s["id"] for s in body["items"]]
        if len(body["items"]) < 2:
            break
        page += 1
    assert len(seen) == len(set(seen)) == total
    full = [s["id"] for s in acme_admin.get("/api/scans", params={"page_size": 100}).json()["items"]]
    assert seen == full[:total]


def test_page_past_the_end_is_empty_but_reports_total(acme_admin, acme_scan):
    body = acme_admin.get("/api/scans", params={"page": 9999, "page_size": 10}).json()
    assert body["items"] == [] and body["total"] >= 1


@pytest.mark.parametrize("size", [1, 100])
def test_page_size_boundaries_accepted(acme_admin, acme_scan, size):
    body = acme_admin.get("/api/scans", params={"page_size": size}).json()
    assert body["page_size"] == size and len(body["items"]) <= size


@pytest.mark.parametrize(
    "params",
    [
        {"page_size": 0},
        {"page_size": 101},
        {"page_size": -1},
        {"page": 0},
        {"page": -3},
        {"page": "x"},
        {"page_size": "x"},
    ],
)
def test_invalid_paging_parameters_are_422(acme_admin, params):
    assert acme_admin.get("/api/scans", params=params).status_code == 422


def test_unknown_scan_is_404(acme_admin):
    for path in ("", "/findings", "/findings.csv"):
        assert acme_admin.get(f"/api/scans/scn_does_not_exist{path}").status_code == 404


# ----------------------------------------------------------------------- 409: one RUNNING scan per account
@BUG_012
def test_second_scan_on_a_running_account_is_409(acme_admin, scan_factory):
    first = scan_factory.start(acme_admin, {"account_ids": [ACME_PROD]})  # ~0.8 s of simulated latency
    assert first.status_code == 202 and first.json()["status"] == "RUNNING"
    second = scan_factory.start(acme_admin, {"account_ids": [ACME_PROD]})
    assert second.status_code == 409


@BUG_012
def test_overlapping_account_in_a_wider_scan_is_409(acme_admin, scan_factory):
    assert scan_factory.start(acme_admin, {"account_ids": [ACME_PROD]}).status_code == 202
    assert scan_factory.start(acme_admin, {}).status_code == 409  # "all accounts" includes the busy one


def test_scans_on_disjoint_accounts_may_run_in_parallel(acme_admin, scan_factory):
    a = scan_factory.start(acme_admin, {"account_ids": [ACME_PROD]})
    b = scan_factory.start(acme_admin, {"account_ids": [ACME_GCP]})
    assert (a.status_code, b.status_code) == (202, 202)


def test_account_is_free_again_after_its_scan_finishes(acme_admin, scan_factory):
    scan_factory.create(acme_admin, [ACME_GCP])  # waits until COMPLETED
    assert scan_factory.start(acme_admin, {"account_ids": [ACME_GCP]}).status_code == 202


def test_same_account_in_different_tenants_never_conflicts(acme_admin, globex_admin, scan_factory):
    a = scan_factory.start(acme_admin, {"account_ids": [ACME_PROD]})
    g = scan_factory.start(globex_admin, {"account_ids": [GLOBEX_PROD]})
    assert (a.status_code, g.status_code) == (202, 202)


@BUG_012
def test_simultaneous_requests_for_one_account_let_exactly_one_through(acme_admin, scan_factory):
    results: list[int] = []
    gate = threading.Barrier(5)

    def fire():
        gate.wait()
        results.append(scan_factory.start(acme_admin, {"account_ids": [ACME_PROD]}).status_code)

    threads = [threading.Thread(target=fire) for _ in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results) == [202, 409, 409, 409, 409], results


# ----------------------------------------------------------------------- delete
def test_delete_removes_scan_and_its_findings_from_the_api(acme_admin, scan_factory):
    scan = scan_factory.create(acme_admin, [ACME_GCP])
    assert acme_admin.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert acme_admin.get(f"/api/scans/{scan['id']}").status_code == 404
    assert acme_admin.get(f"/api/scans/{scan['id']}/findings").status_code == 404
    assert scan["id"] not in {
        s["id"] for s in acme_admin.get("/api/scans", params={"page_size": 100}).json()["items"]
    }


def test_delete_is_not_repeatable(acme_admin, scan_factory):
    scan = scan_factory.create(acme_admin, [ACME_GCP])
    assert acme_admin.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert acme_admin.delete(f"/api/scans/{scan['id']}").status_code == 404


def test_delete_unknown_scan_is_404(acme_admin):
    assert acme_admin.delete("/api/scans/scn_000000000000").status_code == 404


def test_deleting_a_running_scan_is_409_and_it_survives(acme_admin, scan_factory):
    r = scan_factory.start(acme_admin, {"account_ids": [ACME_PROD]})  # RUNNING for ~0.8 s
    sid = r.json()["id"]
    assert acme_admin.delete(f"/api/scans/{sid}").status_code == 409
    assert wait_terminal(acme_admin, sid)["status"] == "COMPLETED"
    assert acme_admin.delete(f"/api/scans/{sid}").status_code == 204


def test_delete_leaves_other_scans_untouched(acme_admin, scan_factory):
    keep = scan_factory.create(acme_admin, [ACME_GCP])
    drop = scan_factory.create(acme_admin, [ACME_GCP])
    before = len(all_findings(acme_admin, keep["id"]))
    assert acme_admin.delete(f"/api/scans/{drop['id']}").status_code == 204
    assert len(all_findings(acme_admin, keep["id"])) == before == 8
