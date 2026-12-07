"""Signed upload presigning and payload verification."""

import hashlib
import hmac
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException

from app.config import Settings


class UploadService:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._secret = settings.secret_key.encode("utf-8")
        self._settings.upload_dir.mkdir(parents=True, exist_ok=True)

    def create_presigned(
        self, org_id: str, filename: str, content_type: str
    ) -> dict[str, object]:
        if content_type != "application/json":
            raise HTTPException(status_code=422, detail="Only application/json uploads are allowed")

        upload_id = f"upl_{uuid.uuid4().hex[:12]}"
        exp_ts = int(time.time()) + 900
        sig = self._sign(upload_id, org_id, exp_ts)
        expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "upload_id": upload_id,
            "upload_url": f"/api/uploads/{upload_id}/content?path={filename}&sig={sig}&exp={exp_ts}",
            "expires_at": expires_at,
            "max_bytes": self._settings.max_upload_bytes,
        }

    def store_content(
        self, upload_id: str, org_id: str, sig: str, exp: int, body: bytes
    ) -> Path:
        if time.time() > exp:
            raise HTTPException(status_code=403, detail="Upload signature expired")
        expected = self._sign(upload_id, org_id, exp)
        if not hmac.compare_digest(expected, sig):
            raise HTTPException(status_code=403, detail="Invalid upload signature")

        try:
            json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

        dest = self._settings.upload_dir / f"{upload_id}.json"
        dest.write_bytes(body)
        return dest

    def _sign(self, upload_id: str, org_id: str, exp: int) -> str:
        msg = f"{upload_id}:{org_id}:{exp}".encode()
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()[:24]
