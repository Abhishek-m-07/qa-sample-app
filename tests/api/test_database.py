"""Direct SQLite assertions (DB_PATH, read-only): counts, tenant isolation, ranks, uploads, cascade delete.

The API is the actor; the database is the independent witness. If DB_PATH is unset these tests are skipped.
"""

import re

import pytest
from bugs import BUG_015
from expectations import ACME_GCP, ACME_PROD
from support import (
    SEVERITY_RANK,
    STATUS_RANK,
    aws_account,
    bucket,
    half_up,
    make_upload,
    snapshot,
    wait_terminal,
)

pytestmark = [pytest.mark.api, pytest.mark.db]


def scalar(db, sql, *args):
    return db.execute(sql, args).fetchone()[0]


def findings_count(db, scan_id):
    return scalar(db, "SELECT COUNT(*) FROM findings WHERE scan_id = ?", scan_id)


# ----------------------------------------------------------------------- counts agree with the API
def test_status_counts_in_db_match_api_summary(db, acme_scan):
    rows = db.execute(
        "SELECT status, COUNT(*) c FROM findings WHERE scan_id = ? GROUP BY status", (acme_scan["id"],)
    ).fetchall()
    db_counts = {"PASS": 0, "FAIL": 0, "CANNOT_SCAN": 0} | {r["status"]: r["c"] for r in rows}
    assert db_counts == acme_scan["counts"]
    assert sum(db_counts.values()) == 26


def test_fail_by_severity_in_db_matches_api_summary(db, acme_scan):
    rows = db.execute(
        "SELECT severity, COUNT(*) c FROM findings WHERE scan_id = ? AND status = 'FAIL' GROUP BY severity",
        (acme_scan["id"],),
    ).fetchall()
    db_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0} | {r["severity"]: r["c"] for r in rows}
    assert db_sev == acme_scan["fail_by_severity"]


def test_per_account_counts_in_db_match_api_account_scores(db, acme_scan):
    for account_id, score in acme_scan["account_scores"].items():
        p = scalar(
            db,
            "SELECT COUNT(*) FROM findings WHERE scan_id=? AND account_id=? AND status='PASS'",
            acme_scan["id"],
            account_id,
        )
        f = scalar(
            db,
            "SELECT COUNT(*) FROM findings WHERE scan_id=? AND account_id=? AND status='FAIL'",
            acme_scan["id"],
            account_id,
        )
        assert score == half_up(p, f), account_id


def test_scan_row_reflects_api_state(db, acme_scan):
    row = db.execute("SELECT * FROM scans WHERE id = ?", (acme_scan["id"],)).fetchone()
    assert row["org_id"] == "org_acme"
    assert row["status"] == "COMPLETED"
    assert row["started_at"] == acme_scan["started_at"] and row["finished_at"] == acme_scan["finished_at"]
    assert row["error"] is None
    import json

    assert json.loads(row["account_ids"]) == acme_scan["account_ids"]


def test_every_finding_row_is_fully_populated(db, acme_scan):
    bad = scalar(
        db,
        "SELECT COUNT(*) FROM findings WHERE scan_id=? AND (check_id='' OR title='' OR provider='' OR account_id='' OR details='')",
        acme_scan["id"],
    )
    assert bad == 0


def test_sort_ranks_are_consistent_with_status_and_severity(db, acme_scan):
    for r in db.execute(
        "SELECT status, severity, status_rank, severity_rank FROM findings WHERE scan_id = ?",
        (acme_scan["id"],),
    ):
        assert r["status_rank"] == STATUS_RANK[r["status"]]
        assert r["severity_rank"] == SEVERITY_RANK[r["severity"]]


# ----------------------------------------------------------------------- tenant isolation in storage
def test_scans_are_stored_under_the_right_organisation(db, acme_scan, globex_scan):
    assert scalar(db, "SELECT org_id FROM scans WHERE id = ?", acme_scan["id"]) == "org_acme"
    assert scalar(db, "SELECT org_id FROM scans WHERE id = ?", globex_scan["id"]) == "org_globex"


def test_findings_never_reference_accounts_of_another_tenant(db, acme_scan, globex_scan):
    acme_accounts = {
        r[0]
        for r in db.execute("SELECT DISTINCT account_id FROM findings WHERE scan_id = ?", (acme_scan["id"],))
    }
    globex_accounts = {
        r[0]
        for r in db.execute(
            "SELECT DISTINCT account_id FROM findings WHERE scan_id = ?", (globex_scan["id"],)
        )
    }
    assert acme_accounts <= set(acme_scan["account_ids"])
    assert globex_accounts == {"102030405060"}
    assert acme_accounts.isdisjoint(globex_accounts)


def test_rejected_cross_tenant_scan_request_writes_nothing(db, globex_admin, scan_factory):
    before = scalar(db, "SELECT COUNT(*) FROM scans WHERE org_id = 'org_globex'")
    assert scan_factory.start(globex_admin, {"account_ids": [ACME_GCP]}).status_code == 422
    assert scalar(db, "SELECT COUNT(*) FROM scans WHERE org_id = 'org_globex'") == before


def test_foreign_delete_attempt_leaves_rows_intact(db, acme_admin, globex_admin, scan_factory):
    scan = scan_factory.create(acme_admin, [ACME_GCP])
    n = findings_count(db, scan["id"])
    assert n == 8
    assert globex_admin.delete(f"/api/scans/{scan['id']}").status_code == 404
    assert findings_count(db, scan["id"]) == n
    assert scalar(db, "SELECT COUNT(*) FROM scans WHERE id = ?", scan["id"]) == 1


# ----------------------------------------------------------------------- delete / cascade
def test_schema_declares_cascade_from_findings_to_scans(db):
    fks = db.execute("PRAGMA foreign_key_list(findings)").fetchall()
    assert [(r["table"], r["from"], r["on_delete"]) for r in fks] == [("scans", "scan_id", "CASCADE")]


def test_delete_removes_the_scan_row(db, acme_admin, scan_factory):
    scan = scan_factory.create(acme_admin, [ACME_GCP])
    assert acme_admin.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert scalar(db, "SELECT COUNT(*) FROM scans WHERE id = ?", scan["id"]) == 0


@BUG_015
def test_delete_cascades_to_findings_rows(db, acme_admin, scan_factory):
    """Spec: DELETE /api/scans/{id} cascades findings in SQL. No orphan rows may remain."""
    scan = scan_factory.create(acme_admin, [ACME_GCP])
    assert findings_count(db, scan["id"]) == 8
    assert acme_admin.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert findings_count(db, scan["id"]) == 0, "orphaned findings left behind"


@BUG_015
def test_delete_leaves_no_orphan_findings_for_that_scan(db, acme_admin, scan_factory):
    scan = scan_factory.create(acme_admin, [ACME_GCP, ACME_PROD])
    sid = scan["id"]
    assert acme_admin.delete(f"/api/scans/{sid}").status_code == 204
    orphans = scalar(
        db,
        "SELECT COUNT(*) FROM findings f LEFT JOIN scans s ON s.id = f.scan_id WHERE f.scan_id = ? AND s.id IS NULL",
        sid,
    )
    assert orphans == 0


def test_delete_does_not_touch_other_scans_rows(db, acme_admin, scan_factory):
    keep = scan_factory.create(acme_admin, [ACME_GCP])
    drop = scan_factory.create(acme_admin, [ACME_GCP])
    kept_before = findings_count(db, keep["id"])
    assert acme_admin.delete(f"/api/scans/{drop['id']}").status_code == 204
    assert findings_count(db, keep["id"]) == kept_before == 8


def test_running_scan_delete_is_refused_and_rows_survive(db, acme_admin, scan_factory):
    sid = scan_factory.start(acme_admin, {"account_ids": [ACME_PROD]}).json()["id"]
    assert acme_admin.delete(f"/api/scans/{sid}").status_code == 409
    assert scalar(db, "SELECT COUNT(*) FROM scans WHERE id = ?", sid) == 1
    wait_terminal(acme_admin, sid)
    assert findings_count(db, sid) == 12  # prod account: 3 S3 + 6 SG + 3 IAM


# ----------------------------------------------------------------------- uploads table
def test_presign_and_put_are_tracked_in_uploads_table(db, acme_admin):
    p = acme_admin.post("/api/uploads/presign", json={"filename": "snap.json"}).json()
    row = db.execute("SELECT * FROM uploads WHERE id = ?", (p["upload_id"],)).fetchone()
    assert (row["org_id"], row["status"], row["file_path"]) == ("org_acme", "PENDING", None)
    assert acme_admin.put(p["upload_url"], json=snapshot(aws_account("db-1"))).status_code == 200
    row = db.execute("SELECT * FROM uploads WHERE id = ?", (p["upload_id"],)).fetchone()
    assert row["status"] == "READY" and row["file_path"]


def test_stored_upload_path_never_uses_the_client_supplied_filename(db, acme_admin):
    """Even if the filename is hostile, the file lands under a server-generated name (limits BUG-008's impact)."""
    p = acme_admin.post("/api/uploads/presign", json={"filename": "../../etc/cron.d/evil"}).json()
    acme_admin.put(p["upload_url"], json=snapshot(aws_account("db-2")))
    path = scalar(db, "SELECT file_path FROM uploads WHERE id = ?", p["upload_id"])
    assert re.search(r"[\\/]upl_[0-9a-f]{12}\.json$", path)
    assert ".." not in path and "evil" not in path


def test_upload_scan_is_linked_to_upload_and_org(db, acme_admin, scan_factory):
    upload_id = make_upload(acme_admin, snapshot(aws_account("db-3", {"s3_buckets": [bucket("b1")]})))
    sid = scan_factory.start(acme_admin, {"upload_id": upload_id}).json()["id"]
    wait_terminal(acme_admin, sid)
    row = db.execute("SELECT org_id, upload_id FROM scans WHERE id = ?", (sid,)).fetchone()
    assert (row["org_id"], row["upload_id"]) == ("org_acme", upload_id)
