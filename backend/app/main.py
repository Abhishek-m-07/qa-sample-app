"""Mini Gauntlet REST API entrypoint."""

from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
from typing import Annotated
import uuid

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app import db
from app.auth import AuthService, Principal, get_auth_service, require_admin, require_principal
from app.checks import CHECK_CATALOG, scan_snapshot
from app.config import ORGANISATIONS, Settings, load_settings
from app.models import (
    AccountOut,
    AuthTokenOut,
    CheckOut,
    FindingPage,
    HealthOut,
    LoginOut,
    LoginRequest,
    MfaRequest,
    PresignOut,
    PresignRequest,
    ScanOut,
    ScanPage,
    ScanRequest,
    UploadCompleteOut,
)
from app.uploads import UploadService

logger = logging.getLogger("mini_gauntlet")


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _load_org_snapshot(settings: Settings, org_id: str) -> dict:
    filename = ORGANISATIONS[org_id]
    path = settings.data_dir / filename
    return json.loads(path.read_text(encoding="utf-8"))


def _execute_scan(
    database: db.Database,
    snapshot: dict,
    scan_id: str,
    account_ids: list[str],
    workers: int,
) -> None:
    try:
        findings = scan_snapshot(snapshot, account_ids, workers=workers)
        with database.connect() as conn:
            db.complete_scan(conn, scan_id, findings, _utc_iso())
    except Exception as exc:
        logger.exception("Scan %s failed", scan_id)
        with database.connect() as conn:
            db.fail_scan(conn, scan_id, _utc_iso(), str(exc))


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    database = db.Database(cfg.db_path)
    auth_service = AuthService(cfg.secret_key)
    upload_service = UploadService(cfg)
    executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="scan")

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        database.initialise(_utc_iso())
        yield
        executor.shutdown(wait=True)

    app = FastAPI(title="Mini Gauntlet API", version="2.4.0-rc", lifespan=lifespan)
    app.state.settings = cfg
    app.state.db = database
    app.state.auth_service = auth_service
    app.state.upload_service = upload_service
    app.state.executor = executor

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health", response_model=HealthOut, tags=["Health"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/auth/me", tags=["Auth"])
    def whoami(principal: Principal = Depends(require_principal)) -> dict[str, str]:
        return {
            "org_id": principal.org_id,
            "org_name": principal.org_name,
            "role": principal.role,
            "email": principal.email,
        }

    @app.post("/api/auth/login", response_model=LoginOut, tags=["Auth"])
    def login(
        body: LoginRequest, auth: AuthService = Depends(get_auth_service)
    ) -> dict[str, object]:
        user = auth.verify_password(body.email, body.password)
        token = auth.create_challenge(user)
        return {"mfa_required": True, "challenge_token": token}

    @app.post("/api/auth/mfa", response_model=AuthTokenOut, tags=["Auth"])
    def verify_mfa(
        body: MfaRequest, auth: AuthService = Depends(get_auth_service)
    ) -> dict[str, object]:
        token, user = auth.verify_mfa(body.challenge_token, body.code)
        return {
            "access_token": token,
            "token_type": "bearer",
            "org_id": user.org_id,
            "role": user.role,
        }

    @app.get("/api/checks", response_model=list[CheckOut], tags=["Checks"])
    def list_checks(_principal: Principal = Depends(require_principal)) -> list[dict[str, str]]:
        return [
            {
                "id": c.id,
                "title": c.title,
                "provider": c.provider,
                "severity": c.severity,
            }
            for c in CHECK_CATALOG
        ]

    @app.get("/api/accounts", response_model=list[AccountOut], tags=["Accounts"])
    def list_accounts(principal: Principal = Depends(require_principal)) -> list[dict[str, str]]:
        snapshot = _load_org_snapshot(cfg, principal.org_id)
        return [
            {
                "account_id": acc["account_id"],
                "provider": acc["provider"],
                "name": acc.get("name", acc["account_id"]),
            }
            for acc in snapshot["accounts"]
        ]

    @app.post("/api/uploads/presign", status_code=201, response_model=PresignOut, tags=["Uploads"])
    def presign_upload(
        body: PresignRequest, principal: Principal = Depends(require_admin)
    ) -> dict[str, object]:
        presigned = upload_service.create_presigned(
            principal.org_id, body.filename, body.content_type
        )
        with database.connect() as conn:
            db.insert_upload(
                conn,
                str(presigned["upload_id"]),
                principal.org_id,
                body.filename,
                _utc_iso(),
            )
        return presigned

    @app.put(
        "/api/uploads/{upload_id}/content",
        response_model=UploadCompleteOut,
        tags=["Uploads"],
    )
    async def upload_content(
        upload_id: str,
        request: Request,
        sig: str = Query(...),
        exp: int = Query(...),
        principal: Principal = Depends(require_admin),
    ) -> dict[str, str]:
        with database.connect() as conn:
            row = db.get_upload(conn, upload_id, principal.org_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Upload not found")
        raw_body = await request.body()
        dest = upload_service.store_content(upload_id, principal.org_id, sig, exp, raw_body)
        with database.connect() as conn:
            db.mark_upload_ready(conn, upload_id, str(dest))
        return {"upload_id": upload_id, "status": "READY"}

    @app.post("/api/scans", status_code=202, response_model=ScanOut, tags=["Scans"])
    def start_scan(
        body: ScanRequest | None = None,
        principal: Principal = Depends(require_admin),
    ) -> dict[str, object]:
        upload_id = body.upload_id if body else None
        if upload_id:
            with database.connect() as conn:
                upload_row = db.get_upload(conn, upload_id, principal.org_id)
                if upload_row is None or upload_row["status"] != "READY":
                    raise HTTPException(status_code=422, detail="Upload not found or not READY")
                snapshot = json.loads(Path(upload_row["file_path"]).read_text(encoding="utf-8"))
        else:
            snapshot = _load_org_snapshot(cfg, principal.org_id)

        accounts_list = snapshot.get("accounts", []) if isinstance(snapshot, dict) else []
        owned_ids = [acc["account_id"] for acc in accounts_list if isinstance(acc, dict) and "account_id" in acc]
        requested = body.account_ids if body and body.account_ids is not None else owned_ids
        unknown = [aid for aid in requested if aid not in owned_ids]
        if unknown:
            raise HTTPException(status_code=422, detail=f"Unknown account IDs: {', '.join(unknown)}")

        scan_id = f"scn_{uuid.uuid4().hex[:12]}"
        with database.connect() as conn:
            db.insert_scan(conn, scan_id, principal.org_id, _utc_iso(), requested, upload_id)
            row = db.get_scan(conn, scan_id, principal.org_id)
            summary = db.summarise_scan(row, [])

        executor.submit(_execute_scan, database, snapshot, scan_id, requested, cfg.scan_workers)
        return summary

    @app.get("/api/scans", response_model=ScanPage, tags=["Scans"])
    def list_scans(
        page: Annotated[int, Query(ge=1)] = 1,
        page_size: Annotated[int, Query(ge=1, le=100)] = 20,
        principal: Principal = Depends(require_principal),
    ) -> dict[str, object]:
        with database.connect() as conn:
            rows, total = db.list_scans(conn, principal.org_id, page, page_size)
            tallies = db.tally_findings(conn, [r["id"] for r in rows])
            items = [db.summarise_scan(r, tallies[r["id"]]) for r in rows]
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    @app.get("/api/scans/{scan_id}", response_model=ScanOut, tags=["Scans"])
    def get_scan(
        scan_id: str, principal: Principal = Depends(require_principal)
    ) -> dict[str, object]:
        with database.connect() as conn:
            row = db.get_scan(conn, scan_id, principal.org_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Scan not found")
            tally = db.tally_findings(conn, [scan_id])[scan_id]
            return db.summarise_scan(row, tally)

    @app.get("/api/scans/{scan_id}/findings", response_model=FindingPage, tags=["Findings"])
    def list_findings(
        scan_id: str,
        status: str | None = None,
        severity: str | None = None,
        provider: str | None = None,
        account_id: str | None = None,
        check_id: str | None = None,
        page: Annotated[int, Query(ge=1)] = 1,
        page_size: Annotated[int, Query(ge=1, le=100)] = 25,
        principal: Principal = Depends(require_principal),
    ) -> dict[str, object]:
        filters = {
            "status": status,
            "severity": severity,
            "provider": provider,
            "account_id": account_id,
            "check_id": check_id,
        }
        with database.connect() as conn:
            row = db.get_scan(conn, scan_id, principal.org_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Scan not found")
            items, total = db.page_findings(conn, scan_id, filters, page, page_size)
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    @app.get("/api/scans/{scan_id}/findings.csv", tags=["Findings"])
    def download_findings_csv(
        scan_id: str,
        status: str | None = None,
        severity: str | None = None,
        provider: str | None = None,
        account_id: str | None = None,
        check_id: str | None = None,
        _principal: Principal = Depends(require_principal),
    ) -> Response:
        filters = {
            "status": status,
            "severity": severity,
            "provider": provider,
            "account_id": account_id,
            "check_id": check_id,
        }
        with database.connect() as conn:
            row = db.get_scan_by_id(conn, scan_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Scan not found")
            csv_body = db.export_findings_csv(conn, scan_id, filters)
        return Response(
            csv_body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}-findings.csv"'},
        )

    @app.delete("/api/scans/{scan_id}", status_code=204, tags=["Scans"])
    def delete_scan(
        scan_id: str, principal: Principal = Depends(require_principal)
    ) -> Response:
        with database.connect() as conn:
            row = db.get_scan(conn, scan_id, principal.org_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Scan not found")
            if row["status"] == "RUNNING":
                raise HTTPException(status_code=409, detail="Scan is still running")
            db.delete_scan(conn, scan_id)
        return Response(status_code=204)

    return app


app = create_app()
