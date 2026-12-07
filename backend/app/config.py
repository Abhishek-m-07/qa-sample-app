"""Application configuration, tenant directory, and test credentials."""

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ApiPrincipal:
    org_id: str
    org_name: str
    role: str
    email: str


@dataclass(frozen=True)
class UserAccount:
    email: str
    password: str
    org_id: str
    org_name: str
    role: str
    totp_secret: str


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    db_path: Path
    upload_dir: Path
    scan_workers: int
    secret_key: str
    max_upload_bytes: int


ORGANISATIONS = {
    "org_acme": "acme_inventory.json",
    "org_globex": "globex_inventory.json",
}

API_KEYS: dict[str, ApiPrincipal] = {
    "acme-admin-key-01": ApiPrincipal("org_acme", "Org Acme", "admin", "alice@acme.example"),
    "acme-viewer-key-01": ApiPrincipal("org_acme", "Org Acme", "viewer", "bob@acme.example"),
    "globex-admin-key-01": ApiPrincipal("org_globex", "Org Globex", "admin", "carol@globex.example"),
    "globex-viewer-key-01": ApiPrincipal("org_globex", "Org Globex", "viewer", "dan@globex.example"),
}

USERS: dict[str, UserAccount] = {
    "alice@acme.example": UserAccount(
        email="alice@acme.example",
        password="AcmeAdmin!2026",
        org_id="org_acme",
        org_name="Org Acme",
        role="admin",
        totp_secret="JBSWY3DPEHPK3PXP",
    ),
    "bob@acme.example": UserAccount(
        email="bob@acme.example",
        password="AcmeViewer!2026",
        org_id="org_acme",
        org_name="Org Acme",
        role="viewer",
        totp_secret="JBSWY3DPEHPK3PXQ",
    ),
    "carol@globex.example": UserAccount(
        email="carol@globex.example",
        password="GlobexAdmin!2026",
        org_id="org_globex",
        org_name="Org Globex",
        role="admin",
        totp_secret="JBSWY3DPEHPK3PXR",
    ),
    "dan@globex.example": UserAccount(
        email="dan@globex.example",
        password="GlobexViewer!2026",
        org_id="org_globex",
        org_name="Org Globex",
        role="viewer",
        totp_secret="JBSWY3DPEHPK3PXS",
    ),
}


def load_settings() -> Settings:
    """Load runtime configuration from environment variables."""
    workers = int(os.environ.get("MG_SCAN_WORKERS", "4"))
    return Settings(
        data_dir=Path(os.environ.get("MG_DATA_DIR", "/app/data")),
        db_path=Path(os.environ.get("MG_DB_PATH", "/var/lib/minigauntlet/scans.db")),
        upload_dir=Path(os.environ.get("MG_UPLOAD_DIR", "/var/lib/minigauntlet/uploads")),
        scan_workers=max(1, workers),
        secret_key=os.environ.get("MG_SECRET_KEY", "mini-gauntlet-staging-secret-2026"),
        max_upload_bytes=int(os.environ.get("MG_MAX_UPLOAD_BYTES", str(5 * 1024 * 1024))),
    )
