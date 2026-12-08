"""Signed uploads: POST /api/uploads/presign + PUT /api/uploads/{id}/content.

Spec: presign (admin) rejects path-traversal names (../, /, backslash) and non-JSON types (422) and returns a
signed upload_url with max_bytes = 5 MiB.  PUT enforces signature/expiry (403), max_bytes (413) and valid
snapshot JSON (400/422).
"""

import hashlib
import hmac
import json
import os
import re
import time
from urllib.parse import parse_qs, urlparse

import pytest
from bugs import BUG_008, BUG_009, BUG_010, BUG_011
from support import aws_account, bucket, snapshot, wait_terminal

pytestmark = pytest.mark.api

MAX_BYTES = 5 * 1024 * 1024
BACKSLASH = chr(92)


def presign(client, filename="snapshot.json", **extra):
    return client.post("/api/uploads/presign", json={"filename": filename, **extra})


def good_snapshot(extra_name: str = ""):
    return snapshot(
        aws_account(
            "up-1", {"s3_buckets": [bucket("up-good"), bucket("up-bad", good=False)]}, name=extra_name or "up"
        )
    )


# ------------------------------------------------------------------------- presign: happy path
def test_presign_returns_signed_url_and_limits(acme_admin):
    r = presign(acme_admin)
    assert r.status_code == 201
    body = r.json()
    assert set(body) == {"upload_id", "upload_url", "expires_at", "max_bytes"}
    assert body["max_bytes"] == MAX_BYTES
    assert re.fullmatch(r"upl_[0-9a-f]{12}", body["upload_id"])
    url = urlparse(body["upload_url"])
    assert url.path == f"/api/uploads/{body['upload_id']}/content"
    q = parse_qs(url.query)
    assert q["sig"][0] and int(q["exp"][0]) > time.time()
    assert int(q["exp"][0]) - time.time() <= 15 * 60 + 5, "signature should be short-lived"


def test_each_presign_yields_a_distinct_upload_and_signature(acme_admin):
    a, b = presign(acme_admin).json(), presign(acme_admin).json()
    assert a["upload_id"] != b["upload_id"]
    assert (
        parse_qs(urlparse(a["upload_url"]).query)["sig"] != parse_qs(urlparse(b["upload_url"]).query)["sig"]
    )


def test_presign_requires_authentication(anon):
    assert presign(anon).status_code == 401


# ------------------------------------------------------------------------- presign: validation
@BUG_008
@pytest.mark.parametrize(
    "filename",
    [
        "../snapshot.json",
        "../../etc/passwd",
        "..",
        "/etc/passwd",
        "dir/snapshot.json",
        BACKSLASH + "snapshot.json",
        ".." + BACKSLASH + "snapshot.json",
        "dir" + BACKSLASH + "snapshot.json",
        "",
    ],
    ids=[
        "dotdot-slash",
        "deep-traversal",
        "dotdot",
        "absolute",
        "subdir",
        "leading-backslash",
        "dotdot-backslash",
        "win-subdir",
        "empty",
    ],
)
def test_presign_rejects_path_traversal_and_separators(acme_admin, filename):
    r = presign(acme_admin, filename)
    assert r.status_code == 422, f"accepted {filename!r}: {r.text}"


def test_presign_accepts_plain_json_filenames(acme_admin):
    for name in ("snapshot.json", "acme-2026-11-01.json", "a.b.json"):
        assert presign(acme_admin, name).status_code == 201, name


@pytest.mark.parametrize(
    "content_type",
    [
        "text/plain",
        "text/html",
        "application/xml",
        "application/octet-stream",
        "application/jsonx",
        "image/png",
        "",
    ],
)
def test_presign_rejects_non_json_content_types(acme_admin, content_type):
    assert presign(acme_admin, "s.json", content_type=content_type).status_code == 422


def test_presign_requires_filename(acme_admin):
    assert acme_admin.post("/api/uploads/presign", json={}).status_code == 422
    assert acme_admin.post("/api/uploads/presign", json={"filename": 5}).status_code == 422


@BUG_009
def test_filename_cannot_inject_query_parameters_into_signed_url(acme_admin):
    r = presign(acme_admin, "x.json&exp=1&sig=evil")
    if r.status_code == 422:  # rejecting the name outright is also acceptable
        return
    params = parse_qs(urlparse(r.json()["upload_url"]).query)
    assert len(params["exp"]) == 1 and len(params["sig"]) == 1, params


# ------------------------------------------------------------------------- PUT: happy path
def test_put_valid_snapshot_marks_upload_ready_and_is_scannable(acme_admin, scan_factory):
    p = presign(acme_admin).json()
    put = acme_admin.put(p["upload_url"], json=good_snapshot())
    assert put.status_code == 200
    assert put.json() == {"upload_id": p["upload_id"], "status": "READY"}
    started = scan_factory.start(acme_admin, {"upload_id": p["upload_id"]})
    assert started.status_code == 202
    done = wait_terminal(acme_admin, started.json()["id"])
    assert done["status"] == "COMPLETED"
    assert done["account_ids"] == ["up-1"]
    assert done["counts"] == {"PASS": 1, "FAIL": 1, "CANNOT_SCAN": 0}
    assert done["score"] == 50.0


def test_exactly_max_bytes_is_accepted(acme_admin):
    """Boundary: a valid snapshot of exactly 5 MiB must be allowed."""
    p = presign(acme_admin).json()
    base = json.dumps(good_snapshot(), separators=(",", ":"))  # account name is "up" (2 chars)
    padding = MAX_BYTES - (len(base.encode()) - len("up"))
    body = json.dumps(good_snapshot(extra_name="x" * padding), separators=(",", ":")).encode()
    assert len(body) == MAX_BYTES
    r = acme_admin.put(p["upload_url"], data=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 200


# ------------------------------------------------------------------------- PUT: size
@BUG_010
@pytest.mark.parametrize("extra", [1, 1024, MAX_BYTES], ids=["one-byte-over", "1KiB-over", "double-size"])
def test_oversized_upload_is_413(acme_admin, extra):
    p = presign(acme_admin).json()
    base = json.dumps(good_snapshot(), separators=(",", ":"))
    pad = MAX_BYTES + extra - len(base.encode()) + len("up")
    body = json.dumps(good_snapshot(extra_name="x" * pad), separators=(",", ":")).encode()
    assert len(body) == MAX_BYTES + extra
    r = acme_admin.put(p["upload_url"], data=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 413


# ------------------------------------------------------------------------- PUT: signature / expiry
def _query(url):
    return {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}


def test_tampered_signature_is_403(acme_admin):
    p = presign(acme_admin).json()
    q = _query(p["upload_url"])
    bad_sig = ("0" if q["sig"][0] != "0" else "1") + q["sig"][1:]
    url = f"/api/uploads/{p['upload_id']}/content?sig={bad_sig}&exp={q['exp']}"
    assert acme_admin.put(url, json=good_snapshot()).status_code == 403


def test_extending_expiry_invalidates_signature(acme_admin):
    p = presign(acme_admin).json()
    q = _query(p["upload_url"])
    url = f"/api/uploads/{p['upload_id']}/content?sig={q['sig']}&exp={int(q['exp']) + 86400}"
    assert acme_admin.put(url, json=good_snapshot()).status_code == 403


def test_signature_is_bound_to_the_upload_id(acme_admin):
    a, b = presign(acme_admin).json(), presign(acme_admin).json()
    qb = _query(b["upload_url"])
    url = f"/api/uploads/{a['upload_id']}/content?sig={qb['sig']}&exp={qb['exp']}"
    assert acme_admin.put(url, json=good_snapshot()).status_code == 403


def test_past_expiry_is_403(acme_admin):
    p = presign(acme_admin).json()
    q = _query(p["upload_url"])
    url = f"/api/uploads/{p['upload_id']}/content?sig={q['sig']}&exp={int(time.time()) - 60}"
    assert acme_admin.put(url, json=good_snapshot()).status_code == 403


@pytest.mark.skipif(
    not os.environ.get("MG_SECRET_KEY"),
    reason="MG_SECRET_KEY not provided: cannot forge a validly signed URL",
)
def test_validly_signed_but_expired_url_is_403_with_expiry_reason(acme_admin, users):
    """Proves the EXPIRY rule on its own (a correct signature, only the clock is wrong)."""
    p = presign(acme_admin).json()
    exp = int(time.time()) - 5
    msg = f"{p['upload_id']}:{users['acme_admin'].org_id}:{exp}".encode()
    sig = hmac.new(os.environ["MG_SECRET_KEY"].encode(), msg, hashlib.sha256).hexdigest()[:24]
    r = acme_admin.put(f"/api/uploads/{p['upload_id']}/content?sig={sig}&exp={exp}", json=good_snapshot())
    assert r.status_code == 403
    assert "expired" in r.text.lower()


def test_missing_signature_or_expiry_is_422(acme_admin):
    p = presign(acme_admin).json()
    base = f"/api/uploads/{p['upload_id']}/content"
    q = _query(p["upload_url"])
    assert acme_admin.put(f"{base}?exp={q['exp']}", json={}).status_code == 422
    assert acme_admin.put(f"{base}?sig={q['sig']}", json={}).status_code == 422


def test_put_to_unknown_upload_is_404(acme_admin):
    assert (
        acme_admin.put("/api/uploads/upl_000000000000/content?sig=a&exp=9999999999", json={}).status_code
        == 404
    )


def test_put_requires_authentication(acme_admin, anon):
    p = presign(acme_admin).json()
    assert anon.put(p["upload_url"], json=good_snapshot()).status_code == 401


# ------------------------------------------------------------------------- PUT: content validity
@pytest.mark.parametrize(
    "payload",
    [b"{not json", b"", b"\xff\xfe\x00binary", b'{"snapshot_taken_at": ', b"<html></html>"],
    ids=["broken-json", "empty-body", "binary", "truncated", "html"],
)
def test_non_json_body_is_rejected(acme_admin, payload):
    p = presign(acme_admin).json()
    r = acme_admin.put(p["upload_url"], data=payload, headers={"Content-Type": "application/json"})
    assert r.status_code in (400, 422)


@BUG_011
@pytest.mark.parametrize(
    "payload",
    [
        {},
        [],
        [1, 2, 3],
        "just a string",
        42,
        None,
        {"foo": "bar"},
        {"snapshot_taken_at": "2026-11-01T00:00:00Z"},
        {"accounts": []},
        {"snapshot_taken_at": "2026-11-01T00:00:00Z", "accounts": "oops"},
        {"snapshot_taken_at": "2026-11-01T00:00:00Z", "accounts": [1, 2]},
        {"snapshot_taken_at": "not-a-date", "accounts": [aws_account("x")]},
    ],
    ids=["empty-object", "empty-array", "array", "string", "number", "null", "unrelated-object", "no-accounts-key",
         "no-timestamp", "accounts-not-list", "accounts-not-objects", "bad-timestamp"],
)  # fmt: skip
def test_valid_json_that_is_not_a_snapshot_is_rejected(acme_admin, payload):
    p = presign(acme_admin).json()
    r = acme_admin.put(
        p["upload_url"], data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
    )
    assert r.status_code in (400, 422), f"accepted {payload!r}"


@BUG_011
def test_rejected_upload_never_becomes_scannable(acme_admin, scan_factory):
    p = presign(acme_admin).json()
    acme_admin.put(p["upload_url"], data=b'{"foo": 1}', headers={"Content-Type": "application/json"})
    r = scan_factory.start(acme_admin, {"upload_id": p["upload_id"]})
    assert r.status_code == 422


def test_unfinished_upload_cannot_be_scanned(acme_admin, scan_factory):
    p = presign(acme_admin).json()  # PENDING: nothing PUT yet
    assert scan_factory.start(acme_admin, {"upload_id": p["upload_id"]}).status_code == 422


def test_unknown_upload_id_in_scan_request_is_422(acme_admin, scan_factory):
    assert scan_factory.start(acme_admin, {"upload_id": "upl_000000000000"}).status_code == 422
