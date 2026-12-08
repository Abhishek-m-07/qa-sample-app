"""Fixtures for the black-box API suite."""

import os
import sqlite3
from pathlib import Path

import pytest
from support import ApiClient, ScanFactory, User, fresh_code


def _env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.exit(
            f"Missing environment variable {name}. Copy qa.env.example to qa.env (see README).", returncode=2
        )
    return value


@pytest.fixture(scope="session")
def base_url() -> str:
    return os.environ.get("API_BASE_URL", "http://localhost:8000").rstrip("/")


@pytest.fixture(scope="session")
def users() -> dict[str, User]:
    out = {}
    for org, org_name in (("ACME", "Org Acme"), ("GLOBEX", "Org Globex")):
        for role in ("ADMIN", "VIEWER"):
            p = f"{org}_{role}_"
            out[f"{org.lower()}_{role.lower()}"] = User(
                key=_env(p + "KEY"),
                email=_env(p + "EMAIL"),
                password=_env(p + "PASSWORD"),
                totp_secret=_env(p + "TOTP_SECRET"),
                org_id=f"org_{org.lower()}",
                org_name=org_name,
                role=role.lower(),
            )
    return out


@pytest.fixture(scope="session", autouse=True)
def _api_is_up(base_url):
    import requests

    try:
        r = requests.get(f"{base_url}/api/health", timeout=5)
    except requests.RequestException as exc:
        pytest.exit(
            f"API not reachable at {base_url}: {exc}. Start the SUT first (docker compose up -d --build --wait).",
            returncode=2,
        )
    assert r.status_code == 200


def _key_client(base_url, user: User, label: str) -> ApiClient:
    return ApiClient(base_url, {"X-API-Key": user.key}, label)


@pytest.fixture(scope="session")
def anon(base_url) -> ApiClient:
    return ApiClient(base_url, label="anonymous")


@pytest.fixture(scope="session")
def acme_admin(base_url, users) -> ApiClient:
    return _key_client(base_url, users["acme_admin"], "acme-admin")


@pytest.fixture(scope="session")
def acme_viewer(base_url, users) -> ApiClient:
    return _key_client(base_url, users["acme_viewer"], "acme-viewer")


@pytest.fixture(scope="session")
def globex_admin(base_url, users) -> ApiClient:
    return _key_client(base_url, users["globex_admin"], "globex-admin")


@pytest.fixture(scope="session")
def globex_viewer(base_url, users) -> ApiClient:
    return _key_client(base_url, users["globex_viewer"], "globex-viewer")


@pytest.fixture(scope="session")
def bearer(base_url, users):
    """bearer("acme_admin") -> (ApiClient with Bearer token, raw token).

    Logs in at most once per user per session. That matters: the server accepts only 3 TOTP steps and is
    meant to reject replays, so every extra login would eventually have to wait for the next 30 s step.
    """
    cache: dict[str, tuple[ApiClient, str]] = {}
    anon = ApiClient(base_url)

    def _bearer(who: str):
        if who not in cache:
            user = users[who]
            r = anon.post("/api/auth/login", json={"email": user.email, "password": user.password})
            assert r.status_code == 200, r.text
            m = anon.post(
                "/api/auth/mfa",
                json={"challenge_token": r.json()["challenge_token"], "code": fresh_code(user.totp_secret)},
            )
            assert m.status_code == 200, m.text
            token = m.json()["access_token"]
            cache[who] = (
                ApiClient(base_url, {"Authorization": f"Bearer {token}"}, f"bearer:{user.email}"),
                token,
            )
        return cache[who]

    return _bearer


@pytest.fixture
def scan_factory():
    factory = ScanFactory()
    yield factory
    factory.cleanup()


@pytest.fixture(scope="session")
def acme_scan(acme_admin):
    """One COMPLETED full Acme scan shared by the read-only tests (filters, sorting, CSV, ...)."""
    factory = ScanFactory()
    scan = factory.create(acme_admin)
    yield scan
    factory.cleanup()


@pytest.fixture(scope="session")
def globex_scan(globex_admin):
    factory = ScanFactory()
    scan = factory.create(globex_admin)
    yield scan
    factory.cleanup()


@pytest.fixture(scope="session")
def db_path() -> Path:
    raw = os.environ.get("DB_PATH")
    if not raw:
        pytest.skip("DB_PATH not set - direct SQLite assertions skipped")
    path = Path(raw)
    if not path.exists():
        pytest.skip(f"DB_PATH {path} does not exist on this machine")
    return path


@pytest.fixture
def db(db_path):
    """Read-only SQLite connection (the suite only observes the DB, it never writes)."""
    conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    yield conn
    conn.close()
