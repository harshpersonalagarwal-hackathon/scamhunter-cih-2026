from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from scamhunter.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class CheckRecord(Base):
    __tablename__ = "checks"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    input_kind: Mapped[str] = mapped_column(String(32))
    detected_lang: Mapped[str | None] = mapped_column(String(16), default=None)
    masked_text: Mapped[str | None] = mapped_column(Text, default=None)
    upload_sha256: Mapped[str | None] = mapped_column(String(64), default=None)
    upload_mime: Mapped[str | None] = mapped_column(String(128), default=None)

    status: Mapped[str] = mapped_column(String(24), default="queued", index=True)
    verdict: Mapped[str | None] = mapped_column(String(32), default=None, index=True)
    score: Mapped[int | None] = mapped_column(Integer, default=None)
    summary: Mapped[str | None] = mapped_column(Text, default=None)

    reasons: Mapped[list[str]] = mapped_column(JSON, default=list)
    next_steps: Mapped[list[str]] = mapped_column(JSON, default=list)
    checked: Mapped[list[str]] = mapped_column(JSON, default=list)
    fired_rules: Mapped[list[dict[str, object]]] = mapped_column(JSON, default=list)
    explainer_mode: Mapped[str | None] = mapped_column(String(32), default=None)
    events: Mapped[list[dict[str, object]]] = mapped_column(JSON, default=list)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        onupdate=utcnow,
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)

    evidence_items: Mapped[list["EvidenceItemRecord"]] = relationship(
        back_populates="check",
        cascade="all, delete-orphan",
    )
    packs: Mapped[list["PackRecord"]] = relationship(
        back_populates="check",
        cascade="all, delete-orphan",
    )
    reviews: Mapped[list["ReviewRecord"]] = relationship(
        back_populates="check",
        cascade="all, delete-orphan",
    )


class EvidenceItemRecord(Base):
    __tablename__ = "evidence_items"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    check_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("checks.id", ondelete="CASCADE"),
        index=True,
    )
    rule_hint: Mapped[str | None] = mapped_column(String(64), default=None)
    kind: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(200))
    detail: Mapped[str] = mapped_column(Text)
    weight_hint: Mapped[int] = mapped_column(Integer, default=0)
    source: Mapped[str] = mapped_column(String(64))
    confidence: Mapped[float] = mapped_column(Float, default=1.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    check: Mapped[CheckRecord] = relationship(back_populates="evidence_items")


class PackRecord(Base):
    __tablename__ = "packs"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    check_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("checks.id", ondelete="CASCADE"),
        index=True,
    )
    case_id: Mapped[str] = mapped_column(String(64), unique=True)
    manifest_sha256: Mapped[str] = mapped_column(String(64))
    pdf_sha256: Mapped[str] = mapped_column(String(64), index=True)
    pdf_path: Mapped[str] = mapped_column(String(512))
    language: Mapped[str] = mapped_column(String(16), default="en")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    check: Mapped[CheckRecord] = relationship(back_populates="packs")


class ReviewRecord(Base):
    __tablename__ = "reviews"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    check_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("checks.id", ondelete="CASCADE"),
        index=True,
    )
    reviewer: Mapped[str] = mapped_column(String(100))
    decision: Mapped[str] = mapped_column(String(32))
    notes: Mapped[str | None] = mapped_column(Text, default=None)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    check: Mapped[CheckRecord] = relationship(back_populates="reviews")
