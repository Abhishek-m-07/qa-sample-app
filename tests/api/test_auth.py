"""API-key authentication, bearer-token handling and GET /api/auth/me."""

import base64
import json

import pytest
from support import ApiClient

pytestmark = pytest.mark.api

# Every route except /api/health requires credentials.
PROTECTED = [
    ("GET", "/api/auth/me"),
    ("GET", "/api/checks"),
    ("GET", "/api/accounts"),
    ("GET", "/api/scans"),
    ("POST", "/api/scans"),
    ("GET", "/api/scans/scn_000000000000"),
    ("DELETE", "/api/scans/scn_000000000000"),
    ("GET", "/api/scans/scn_000000000000/findings"),
    ("GET", "/api/scans/scn_000000000000/findings.csv"),
    ("POST", "/api/uploads/presign"),
    ("PUT", "/api/uploads/upl_000000000000/content?sig=x&exp=9999999999"),
]


def test_health_is_public_and_ok(anon):
    r = anon.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


@pytest.mark.parametrize("who", ["acme_admin", "acme_viewer", "globex_admin", "globex_viewer"])
def test_api_key_me_returns_identity(base_url, users, who):
    u = users[who]
    r = ApiClient(base_url, {"X-API-Key": u.key}).get("/api/auth/me")
    assert r.status_code == 200
    assert r.json() == {"org_id": u.org_id, "org_name": u.org_name, "role": u.role, "email": u.email}


@pytest.mark.parametrize(("method", "path"), PROTECTED)
def test_no_credentials_is_401(anon, method, path):
    r = anon.request(method, path)
    assert r.status_code == 401, f"{method} {path} -> {r.status_code}"


@pytest.mark.parametrize(("method", "path"), PROTECTED)
def test_invalid_api_key_is_401(base_url, method, path):
    r = ApiClient(base_url, {"X-API-Key": "definitely-not-a-key"}).request(method, path)
    assert r.status_code == 401, f"{method} {path} -> {r.status_code}"


@pytest.mark.parametrize(
    "bad_key",
    ["", "ACME-ADMIN-KEY-01", "acme-admin-key-0", "acme-admin-key-01'--", "acme-admin-key-01x"],
    ids=["empty", "wrong-case", "truncated", "sql-ish", "extra-char"],
)
def test_near_miss_api_keys_are_rejected(base_url, bad_key):
    """Keys are exact-match secrets: no case folding, no prefix matching."""
    r = ApiClient(base_url).get("/api/auth/me", headers={"X-API-Key": bad_key})
    assert r.status_code == 401


def test_error_body_does_not_echo_the_submitted_key(base_url):
    secret_like = "zz-probe-key-123456"
    r = ApiClient(base_url, {"X-API-Key": secret_like}).get("/api/auth/me")
    assert r.status_code == 401
    assert secret_like not in r.text


# -------------------------------------------------------------------------- password login
def test_login_with_valid_password_requires_mfa(anon, users):
    u = users["acme_admin"]
    r = anon.post("/api/auth/login", json={"email": u.email, "password": u.password})
    assert r.status_code == 200
    body = r.json()
    assert body["mfa_required"] is True
    assert body["challenge_token"]
    assert "access_token" not in body  # password alone must never yield a session


@pytest.mark.parametrize(
    ("email", "password"),
    [
        ("alice@acme.example", "wrong-password"),
        ("alice@acme.example", ""),
        ("nobody@acme.example", "AcmeAdmin!2026"),
        ("", ""),
    ],
    ids=["wrong-password", "empty-password", "unknown-user", "empty-both"],
)
def test_login_with_bad_credentials_is_401(anon, email, password):
    r = anon.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 401


def test_login_does_not_reveal_whether_the_account_exists(anon, users):
    wrong_pw = anon.post("/api/auth/login", json={"email": users["acme_admin"].email, "password": "nope"})
    unknown = anon.post("/api/auth/login", json={"email": "ghost@acme.example", "password": "nope"})
    assert wrong_pw.status_code == unknown.status_code == 401
    assert wrong_pw.json() == unknown.json()


@pytest.mark.parametrize("body", [{}, {"email": "a@b.c"}, {"password": "x"}, {"email": 5, "password": []}])
def test_login_validates_payload_shape(anon, body):
    assert anon.post("/api/auth/login", json=body).status_code == 422


# -------------------------------------------------------------------------- bearer tokens
def test_bearer_token_me_matches_api_key_me(bearer, acme_admin):
    client, _ = bearer("acme_admin")
    assert client.get("/api/auth/me").json() == acme_admin.get("/api/auth/me").json()


@pytest.mark.parametrize(
    "header",
    ["Bearer", "Bearer ", "Bearer abc", "Bearer a.b", "Bearer .", "Basic YWxpY2U6cHc=", "Token abc"],
)
def test_malformed_authorization_headers_are_401(base_url, header):
    r = ApiClient(base_url).get("/api/auth/me", headers={"Authorization": header})
    assert r.status_code == 401


def test_tampered_bearer_signature_is_401(bearer, base_url):
    _, token = bearer("acme_viewer")
    payload, sig = token.split(".", 1)
    forged = f"{payload}.{'0' * len(sig)}"
    r = ApiClient(base_url, {"Authorization": f"Bearer {forged}"}).get("/api/auth/me")
    assert r.status_code == 401


def test_bearer_payload_cannot_be_edited_to_escalate_role(bearer, base_url):
    """Viewer token with the role claim rewritten to admin but the old signature must be rejected."""
    _, token = bearer("acme_viewer")
    raw, sig = token.split(".", 1)
    claims = json.loads(base64.urlsafe_b64decode(raw.encode()))
    assert claims["role"] == "viewer"
    claims["role"] = "admin"
    forged_raw = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).decode()
    r = ApiClient(base_url, {"Authorization": f"Bearer {forged_raw}.{sig}"}).get("/api/auth/me")
    assert r.status_code == 401


def test_bearer_payload_cannot_be_edited_to_switch_tenant(bearer, base_url):
    _, token = bearer("acme_admin")
    raw, sig = token.split(".", 1)
    claims = json.loads(base64.urlsafe_b64decode(raw.encode()))
    claims["org_id"], claims["org_name"] = "org_globex", "Org Globex"
    forged_raw = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).decode()
    r = ApiClient(base_url, {"Authorization": f"Bearer {forged_raw}.{sig}"}).get("/api/scans")
    assert r.status_code == 401
