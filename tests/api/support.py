"""Black-box helpers for the API suite: HTTP client, TOTP, polling, snapshot builders, scan factory.

Nothing here imports the SUT. Everything talks to API_BASE_URL over HTTP (and DB_PATH via sqlite3).
"""

import base64
import hashlib
import hmac
import struct
import time
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

import requests

TERMINAL = {"COMPLETED", "FAILED"}
STATUS_RANK = {"FAIL": 0, "CANNOT_SCAN": 1, "PASS": 2}
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
FINDING_FIELDS = [
    "id", "scan_id", "check_id", "title", "provider", "account_id",
    "region", "resource_id", "status", "severity", "details", "resource_description",
]  # fmt: skip


# ----------------------------------------------------------------------------- HTTP
class ApiClient:
    """Thin wrapper around requests.Session: fixed base URL, fixed auth headers, sane timeout."""

    def __init__(self, base_url: str, headers: dict[str, str] | None = None, label: str = "anon"):
        self.base_url = base_url.rstrip("/")
        self.label = label
        self.session = requests.Session()
        self.session.headers.update(headers or {})

    def request(self, method: str, path: str, **kw) -> requests.Response:
        kw.setdefault("timeout", 30)
        url = path if path.startswith("http") else self.base_url + path
        return self.session.request(method, url, **kw)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, **kw):
        return self.request("POST", path, **kw)

    def put(self, path, **kw):
        return self.request("PUT", path, **kw)

    def delete(self, path, **kw):
        return self.request("DELETE", path, **kw)

    def __repr__(self):
        return f"<ApiClient {self.label}>"


@dataclass(frozen=True)
class User:
    key: str
    email: str
    password: str
    totp_secret: str
    org_id: str
    org_name: str
    role: str


def half_up(passed: int, failed: int) -> float | None:
    """round(100 * PASS / (PASS + FAIL), 1) half-up; None when nothing is scorable (spec formula)."""
    total = passed + failed
    if total == 0:
        return None
    return float((Decimal(100 * passed) / Decimal(total)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


# ----------------------------------------------------------------------------- TOTP (RFC 6238)
_USED_CODES: set[tuple[str, int]] = set()


def totp_at(secret: str, step: int) -> str:
    key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def fresh_code(secret: str) -> str:
    """A valid code this process has not submitted yet.

    The server accepts steps -1/0/+1 and is *supposed* to reject replays, so a suite that logs in many times
    must never reuse a code. Prefer the current step, then neighbours; if all three are spent, wait for the
    next 30 s step.
    """
    while True:
        now = int(time.time() // 30)
        for step in (now, now - 1, now + 1):
            if (secret, step) not in _USED_CODES:
                _USED_CODES.add((secret, step))
                return totp_at(secret, step)
        time.sleep(30 - (time.time() % 30) + 0.5)


# ----------------------------------------------------------------------------- polling
def poll_until(fn, *, timeout: float = 30.0, interval: float = 0.25, what: str = "condition"):
    """Call fn() until it returns a truthy value; fail with a clear message at the deadline (no blind sleeps)."""
    deadline = time.monotonic() + timeout
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout}s waiting for {what}")
        time.sleep(interval)


def wait_terminal(client: ApiClient, scan_id: str, timeout: float = 30.0) -> dict:
    def check():
        r = client.get(f"/api/scans/{scan_id}")
        assert r.status_code == 200, r.text
        body = r.json()
        return body if body["status"] in TERMINAL else None

    return poll_until(check, timeout=timeout, what=f"scan {scan_id} to finish")


def all_findings(client: ApiClient, scan_id: str, **filters) -> list[dict]:
    """Every finding of a scan (follows pages, ignores the server's `total`)."""
    items: list[dict] = []
    page = 1
    while True:
        r = client.get(f"/api/scans/{scan_id}/findings", params={**filters, "page": page, "page_size": 100})
        assert r.status_code == 200, r.text
        chunk = r.json()["items"]
        items += chunk
        if len(chunk) < 100:
            return items
        page += 1


def sort_key(f: dict):
    return (STATUS_RANK[f["status"]], SEVERITY_RANK[f["severity"]], f["check_id"], f["resource_id"] or "")


# ----------------------------------------------------------------------------- snapshot builders
ALL_TRUE = {
    "block_public_acls": True,
    "ignore_public_acls": True,
    "block_public_policy": True,
    "restrict_public_buckets": True,
}


def snapshot(*accounts, taken_at: str = "2026-11-01T00:00:00Z") -> dict:
    return {"snapshot_taken_at": taken_at, "accounts": list(accounts)}


def aws_account(
    account_id: str, resources: dict | None = None, errors: dict | None = None, name=None
) -> dict:
    return {
        "provider": "aws",
        "account_id": account_id,
        "name": name or account_id,
        "simulated_latency_ms": 0,
        "errors": errors or {},
        "resources": resources or {},
    }


def bucket(name: str, *, good: bool = True, **extra) -> dict:
    return {
        "name": name,
        "region": "us-east-1",
        "public_access_block": ALL_TRUE if good else None,
        **extra,
    }


def make_upload(client: ApiClient, snap, filename: str = "snapshot.json") -> str:
    """presign -> PUT content; returns the READY upload_id."""
    p = client.post("/api/uploads/presign", json={"filename": filename})
    assert p.status_code == 201, p.text
    body = p.json()
    put = client.put(body["upload_url"], json=snap)
    assert put.status_code == 200, put.text
    return body["upload_id"]


# ----------------------------------------------------------------------------- scan factory
class ScanFactory:
    """Creates scans and guarantees they are deleted again (data isolation / repeatable runs)."""

    def __init__(self):
        self._created: list[tuple[ApiClient, str]] = []

    def start(self, client: ApiClient, body: dict | None = None) -> requests.Response:
        """POST /api/scans without asserting; tracks the scan if the server accepted it."""
        r = client.post("/api/scans", json=body if body is not None else {})
        if r.status_code == 202:
            self._created.append((client, r.json()["id"]))
        return r

    def create(self, client: ApiClient, account_ids=None, *, wait: bool = True) -> dict:
        body = {"account_ids": account_ids} if account_ids is not None else {}
        r = self.start(client, body)
        assert r.status_code == 202, r.text
        scan = r.json()
        return wait_terminal(client, scan["id"]) if wait else scan

    def cleanup(self):
        for client, scan_id in reversed(self._created):
            try:
                wait_terminal(client, scan_id, timeout=60)
                client.delete(f"/api/scans/{scan_id}")
            except Exception:  # noqa: BLE001 - best-effort teardown must never mask the real failure
                pass
        self._created.clear()
