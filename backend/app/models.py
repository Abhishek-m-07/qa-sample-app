"""Pydantic request and response schemas."""

from typing import Literal

from pydantic import BaseModel, Field, field_validator

Provider = Literal["aws", "azure", "gcp"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
FindingStatus = Literal["PASS", "FAIL", "CANNOT_SCAN"]
ScanStatus = Literal["RUNNING", "COMPLETED", "FAILED"]
Role = Literal["admin", "viewer"]


class HealthOut(BaseModel):
    status: Literal["ok"]


class LoginRequest(BaseModel):
    email: str
    password: str


class LoginOut(BaseModel):
    mfa_required: bool = True
    challenge_token: str


class MfaRequest(BaseModel):
    challenge_token: str
    code: str


class AuthTokenOut(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    org_id: str
    role: Role


class CheckOut(BaseModel):
    id: str
    title: str
    provider: Provider
    severity: Severity


class AccountOut(BaseModel):
    account_id: str
    provider: Provider
    name: str


class PresignRequest(BaseModel):
    filename: str
    content_type: str = "application/json"


class PresignOut(BaseModel):
    upload_id: str
    upload_url: str
    expires_at: str
    max_bytes: int


class UploadCompleteOut(BaseModel):
    upload_id: str
    status: Literal["READY"]


class ScanRequest(BaseModel):
    account_ids: list[str] | None = None
    upload_id: str | None = None

    @field_validator("account_ids")
    @classmethod
    def validate_account_ids(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        if len(value) == 0:
            raise ValueError("account_ids must not be empty")
        if len(set(value)) != len(value):
            raise ValueError("account_ids must not contain duplicates")
        return value


class StatusCounts(BaseModel):
    PASS: int
    FAIL: int
    CANNOT_SCAN: int


class SeverityCounts(BaseModel):
    CRITICAL: int
    HIGH: int
    MEDIUM: int
    LOW: int


class ScanOut(BaseModel):
    id: str
    status: ScanStatus
    started_at: str
    finished_at: str | None
    account_ids: list[str]
    counts: StatusCounts
    fail_by_severity: SeverityCounts
    score: float | None = Field(default=None)
    account_scores: dict[str, float | None]


class ScanPage(BaseModel):
    items: list[ScanOut]
    total: int
    page: int
    page_size: int


class FindingOut(BaseModel):
    id: int
    scan_id: str
    check_id: str
    title: str
    provider: Provider
    account_id: str
    region: str | None
    resource_id: str | None
    status: FindingStatus
    severity: Severity
    details: str
    resource_description: str | None


class FindingPage(BaseModel):
    items: list[FindingOut]
    total: int
    page: int
    page_size: int
