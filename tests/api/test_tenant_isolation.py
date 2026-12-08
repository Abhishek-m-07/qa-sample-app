"""Multi-tenant isolation (IDOR): org_acme and org_globex must never see or touch each other's data.

Spec: cross-tenant scan / finding / CSV / delete access -> 404; foreign account_id in POST /api/scans -> 422.
"""

import pytest
from bugs import BUG_005
from expectations import ACME_GCP, GLOBEX_PROD
from support import aws_account, bucket, make_upload, snapshot

pytestmark = pytest.mark.api

ACME_ACCOUNTS = {"445566778899", "998877665544", "3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21", ACME_GCP}


# --------------------------------------------------------------------------- own data is visible
def test_each_tenant_sees_only_its_own_accounts(acme_admin, globex_admin):
    acme = {a["account_id"] for a in acme_admin.get("/api/accounts").json()}
    globex = {a["account_id"] for a in globex_admin.get("/api/accounts").json()}
    assert acme == ACME_ACCOUNTS
    assert globex == {GLOBEX_PROD}
    assert acme.isdisjoint(globex)


def test_scan_lists_never_mix_tenants(acme_scan, globex_scan, acme_admin, globex_admin):
    acme_ids = {s["id"] for s in acme_admin.get("/api/scans", params={"page_size": 100}).json()["items"]}
    globex_ids = {s["id"] for s in globex_admin.get("/api/scans", params={"page_size": 100}).json()["items"]}
    assert acme_scan["id"] in acme_ids and acme_scan["id"] not in globex_ids
    assert globex_scan["id"] in globex_ids and globex_scan["id"] not in acme_ids


def test_scan_results_are_scoped_to_tenant_accounts(acme_scan, globex_scan, acme_admin, globex_admin):
    assert set(acme_scan["account_ids"]) == ACME_ACCOUNTS
    assert globex_scan["account_ids"] == [GLOBEX_PROD]
    findings = globex_admin.get(f"/api/scans/{globex_scan['id']}/findings").json()["items"]
    assert {f["account_id"] for f in findings} == {GLOBEX_PROD}
    assert {f["resource_id"] for f in findings} == {"globex-backups-private", "sg-globex-ssh-open"}


# --------------------------------------------------------------------------- cross-tenant -> 404
@pytest.mark.parametrize("attacker", ["globex_admin", "globex_viewer"])
@pytest.mark.parametrize(
    "suffix",
    ["", "/findings", "/findings?status=FAIL", "/findings?page=2&page_size=1"],
    ids=["scan", "findings", "filtered", "paged"],
)
def test_foreign_scan_and_findings_are_404(request, acme_scan, attacker, suffix):
    client = request.getfixturevalue(attacker)
    r = client.get(f"/api/scans/{acme_scan['id']}{suffix}")
    assert r.status_code == 404
    assert acme_scan["id"] not in r.text or "not found" in r.text.lower()


@pytest.mark.parametrize("attacker", ["acme_admin", "acme_viewer"])
def test_acme_cannot_read_globex_scan(request, globex_scan, attacker):
    client = request.getfixturevalue(attacker)
    assert client.get(f"/api/scans/{globex_scan['id']}").status_code == 404
    assert client.get(f"/api/scans/{globex_scan['id']}/findings").status_code == 404


@BUG_005
@pytest.mark.parametrize("attacker", ["globex_admin", "globex_viewer"])
def test_foreign_csv_export_is_404(request, acme_scan, attacker):
    r = request.getfixturevalue(attacker).get(f"/api/scans/{acme_scan['id']}/findings.csv")
    assert r.status_code == 404, f"leaked {len(r.content)} bytes of another tenant's findings"


@BUG_005
def test_foreign_csv_body_contains_no_victim_data(acme_scan, globex_admin):
    r = globex_admin.get(f"/api/scans/{acme_scan['id']}/findings.csv")
    assert "acme" not in r.text.lower()


def test_foreign_delete_is_404_and_does_not_delete(acme_admin, globex_admin, scan_factory):
    scan = scan_factory.create(acme_admin, [ACME_GCP])
    assert globex_admin.delete(f"/api/scans/{scan['id']}").status_code == 404
    assert acme_admin.get(f"/api/scans/{scan['id']}").status_code == 200


def test_foreign_delete_by_bearer_viewer_cannot_delete_either(bearer, acme_admin, scan_factory):
    scan = scan_factory.create(acme_admin, [ACME_GCP])
    client, _ = bearer("globex_admin")
    assert client.delete(f"/api/scans/{scan['id']}").status_code == 404
    assert acme_admin.get(f"/api/scans/{scan['id']}").status_code == 200


def test_cross_tenant_response_is_indistinguishable_from_unknown_id(acme_scan, globex_admin):
    """No existence oracle: foreign id and random id must produce identical answers."""
    foreign = globex_admin.get(f"/api/scans/{acme_scan['id']}")
    unknown = globex_admin.get("/api/scans/scn_000000000000")
    assert foreign.status_code == unknown.status_code == 404
    assert foreign.json() == unknown.json()


# --------------------------------------------------------------------------- foreign account ids -> 422
@pytest.mark.parametrize(
    ("who", "foreign"),
    [
        ("globex_admin", ["445566778899"]),
        ("globex_admin", [ACME_GCP]),
        ("globex_admin", [GLOBEX_PROD, ACME_GCP]),  # one legit + one foreign
        ("acme_admin", [GLOBEX_PROD]),
        ("acme_admin", [ACME_GCP, GLOBEX_PROD]),
    ],
    ids=[
        "globex->acme-aws",
        "globex->acme-gcp",
        "globex-own-plus-foreign",
        "acme->globex",
        "acme-own-plus-foreign",
    ],
)
def test_foreign_account_id_in_scan_request_is_422(request, scan_factory, who, foreign):
    r = scan_factory.start(request.getfixturevalue(who), {"account_ids": foreign})
    assert r.status_code == 422
    assert "Unknown account IDs" in r.text


def test_rejected_foreign_request_creates_no_scan(acme_admin, globex_admin, scan_factory):
    before = globex_admin.get("/api/scans").json()["total"]
    scan_factory.start(globex_admin, {"account_ids": [ACME_GCP]})
    assert globex_admin.get("/api/scans").json()["total"] == before


# --------------------------------------------------------------------------- uploads are tenant-scoped
def test_foreign_tenant_cannot_put_content_to_someones_upload(acme_admin, globex_admin):
    presigned = acme_admin.post("/api/uploads/presign", json={"filename": "s.json"}).json()
    r = globex_admin.put(presigned["upload_url"], json=snapshot(aws_account("x-1")))
    assert r.status_code == 404


def test_foreign_tenant_cannot_scan_someones_upload(acme_admin, globex_admin, scan_factory):
    upload_id = make_upload(
        acme_admin, snapshot(aws_account("iso-1", {"s3_buckets": [bucket("secret-bkt")]}))
    )
    r = scan_factory.start(globex_admin, {"upload_id": upload_id})
    assert r.status_code == 422


def test_uploaded_snapshot_scan_is_visible_only_to_uploader(acme_admin, globex_admin, scan_factory):
    upload_id = make_upload(
        acme_admin, snapshot(aws_account("iso-2", {"s3_buckets": [bucket("only-acme-sees")]}))
    )
    r = scan_factory.start(acme_admin, {"upload_id": upload_id})
    assert r.status_code == 202
    scan_id = r.json()["id"]
    assert globex_admin.get(f"/api/scans/{scan_id}").status_code == 404
    assert scan_id not in {
        s["id"] for s in globex_admin.get("/api/scans", params={"page_size": 100}).json()["items"]
    }


# --------------------------------------------------------------------------- injection in identifiers
@pytest.mark.parametrize(
    "scan_id", ["x' OR '1'='1", "scn_1; DROP TABLE scans;--", "%27%20OR%201=1--", "scn_%"]
)
def test_hostile_scan_ids_give_404_not_data_or_errors(acme_admin, scan_id):
    r = acme_admin.get(f"/api/scans/{scan_id}")
    assert r.status_code in (404, 405), r.text  # never 200 / 500
