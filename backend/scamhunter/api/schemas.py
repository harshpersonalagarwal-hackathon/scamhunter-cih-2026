from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, Field


class Verdict(StrEnum):
    SUSPICIOUS = "SUSPICIOUS"
    NO_STRONG_EVIDENCE = "NO_STRONG_EVIDENCE"
    INCONCLUSIVE = "INCONCLUSIVE"


class CheckStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class HealthResponse(BaseModel):
    status: str
    version: str = "0.2.0"
    rss_mb: float = 0.0
    db: str
    redis: str
    queue: str
    ollama: str
    explainer: str
    ocr: str


class CheckCreateResponse(BaseModel):
    check_id: UUID
    status: CheckStatus
    cached: bool = False


class EvidenceOut(BaseModel):
    rule_hint: str | None = None
    kind: str
    title: str
    detail: str
    weight_hint: int = 0
    source: str
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class FiredRuleOut(BaseModel):
    id: str
    weight: int
    hard: bool = False
    reason_key: str


class CheckEvent(BaseModel):
    seq: int
    step: str
    status: str
    summary: str
    timestamp: datetime


class CheckResultResponse(BaseModel):
    check_id: UUID
    status: CheckStatus
    input_kind: str
    detected_lang: str | None = None
    masked_text: str | None = None
    verdict: Verdict | None = None
    score: int | None = None
    summary: str | None = None
    reasons: list[str] = Field(default_factory=list)
    next_steps: list[str] = Field(default_factory=list)
    checked: list[str] = Field(default_factory=list)
    fired_rules: list[FiredRuleOut] = Field(default_factory=list)
    evidence_items: list[EvidenceOut] = Field(default_factory=list)
    explainer_mode: str | None = None
    cached: bool = False
    created_at: datetime
    completed_at: datetime | None = None


class PackCreateRequest(BaseModel):
    check_id: UUID
    amount_inr: float = Field(gt=0)
    utr: str = Field(pattern=r"^\d{12}$")
    incident_time: datetime
    bank_or_app: str = Field(min_length=1, max_length=120)
    suspect_identifier: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=2000)
    language: str = Field(default="en", pattern=r"^(en|hi|mr)$")


class PackCreateResponse(BaseModel):
    pack_id: UUID
    case_id: str
    manifest_sha256: str
    pdf_sha256: str
    download_url: str
    complaint_text: str = ""
    created_at: datetime | None = None


class PackVerifyResponse(BaseModel):
    status: str
    pack_id: UUID | None = None
    case_id: str | None = None
    manifest_sha256: str | None = None
    expected_pdf_sha256: str | None = None
    pdf_sha256: str
    warnings: list[str] = Field(default_factory=list)


class AnalystQueueItem(BaseModel):
    check_id: UUID
    input_kind: str
    verdict: Verdict | None = None
    summary: str | None = None
    created_at: datetime
    reviewed: bool = False


class ReviewRequest(BaseModel):
    reviewer: str = Field(min_length=1, max_length=100)
    decision: str = Field(min_length=1, max_length=32)
    notes: str | None = Field(default=None, max_length=1000)


class ReviewResponse(BaseModel):
    review_id: UUID
    check_id: UUID
    decision: str
    created_at: datetime


class DemoScenarioOut(BaseModel):
    name: str
    title: str
    description: str
    input_kind: str
