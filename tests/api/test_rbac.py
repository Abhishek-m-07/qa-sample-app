"""Role-based access control: admin vs viewer, for both API-key and bearer credentials."""

import pytest
from bugs import BUG_006
from support import ApiClient, aws_account, bucket, make_upload, snapshot

pytestmark = pytest.mark.api

READ_ONLY_ROUTES = ["/api/auth/me", "/api/checks", "/api/accounts", "/api/scans"]


@pytest.mark.parametrize("path", READ_ONLY_ROUTES)
def test_viewer_can_read(acme_viewer, path):
    assert acme_viewer.get(path).status_code == 200


def test_viewer_can_read_scan_findings_and_csv(acme_viewer, acme_scan):
    sid = acme_scan["id"]
    assert acme_viewer.get(f"/api/scans/{sid}").status_code == 200
    assert acme_viewer.get(f"/api/scans/{sid}/findings").status_code == 200
    assert acme_viewer.get(f"/api/scans/{sid}/findings.csv").status_code == 200


def test_viewer_cannot_start_scan(acme_viewer, scan_factory):
    r = scan_factory.start(acme_viewer, {})
    assert r.status_code == 403


def test_viewer_cannot_start_scan_even_with_valid_account_ids(acme_viewer, scan_factory):
    r = scan_factory.start(acme_viewer, {"account_ids": ["acme-gcp-platform"]})
    assert r.status_code == 403


def test_viewer_cannot_presign(acme_viewer):
    assert acme_viewer.post("/api/uploads/presign", json={"filename": "s.json"}).status_code == 403


def test_viewer_cannot_upload_content(acme_admin, acme_viewer):
    presigned = acme_admin.post("/api/uploads/presign", json={"filename": "s.json"}).json()
    r = acme_viewer.put(presigned["upload_url"], json=snapshot(aws_account("v-1")))
    assert r.status_code == 403


@BUG_006
def test_viewer_cannot_delete_scan(acme_admin, acme_viewer, scan_factory):
    scan = scan_factory.create(acme_admin, ["acme-gcp-platform"])
    r = acme_viewer.delete(f"/api/scans/{scan['id']}")
    assert r.status_code == 403
    assert acme_admin.get(f"/api/scans/{scan['id']}").status_code == 200, "viewer destroyed an admin's scan"


def test_admin_can_do_everything_a_viewer_cannot(acme_admin, scan_factory):
    scan = scan_factory.create(acme_admin, ["acme-gcp-platform"])
    upload_id = make_upload(acme_admin, snapshot(aws_account("rbac-1", {"s3_buckets": [bucket("b")]})))
    assert upload_id.startswith("upl_")
    assert acme_admin.delete(f"/api/scans/{scan['id']}").status_code == 204


def test_bearer_viewer_is_restricted_like_api_key_viewer(bearer, scan_factory):
    client, _ = bearer("acme_viewer")
    assert client.get("/api/scans").status_code == 200
    assert scan_factory.start(client, {}).status_code == 403
    assert client.post("/api/uploads/presign", json={"filename": "s.json"}).status_code == 403


def test_bearer_admin_can_start_and_delete(bearer, scan_factory):
    client, _ = bearer("acme_admin")
    scan = scan_factory.create(client, ["acme-gcp-platform"])
    assert client.delete(f"/api/scans/{scan['id']}").status_code == 204


def test_role_is_decided_server_side_not_by_client_headers(base_url, users, scan_factory):
    """Spoofed role-ish headers must not elevate a viewer."""
    c = ApiClient(
        base_url, {"X-API-Key": users["acme_viewer"].key, "X-Role": "admin", "X-Org-Id": "org_globex"}
    )
    assert scan_factory.start(c, {}).status_code == 403
    assert c.get("/api/auth/me").json()["org_id"] == "org_acme"
