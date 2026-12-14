import hashlib
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

import httpx
import psutil
from fastapi import APIRouter, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload
from sse_starlette.sse import EventSourceResponse

from scamhunter.api.schemas import (
    CheckCreateResponse,
    CheckResultResponse,
    CheckStatus,
    EvidenceOut,
    FiredRuleOut,
    HealthResponse,
    Verdict,
)
from scamhunter.engine.fuse import FiredRule
from scamhunter.events import stream_check_events
from scamhunter.explain.template import render_template_explanation
from scamhunter.intake.ocr import check_tesseract_langs
from scamhunter.intake.redact import redact_text
from scamhunter.intake.text_norm import decode_text_bytes, normalize_whitespace
from scamhunter.intake.upload import UploadError, validate_and_store_upload
from scamhunter.logging import get_logger
from scamhunter.models import CheckRecord
from scamhunter.trust.evidence import TrustEvidence
from scamhunter.worker import enqueue_or_run_inline

log = get_logger(__name__)
router = APIRouter()
limiter = Limiter(key_func=get_remote_address, headers_enabled=False)


async def default_ollama_probe(base_url: str) -> bool:
    try:
        async with httpx.AsyncClient(timeout=1.0) as client:
            resp = await client.get(f"{base_url.rstrip('/')}/api/tags")
            return resp.status_code == 200
    except (httpx.HTTPError, OSError):
        return False


def default_ocr_probe() -> str:
    available, _ = check_tesseract_langs()
    return "tesseract" if available else "unavailable"


def normalize_content_hash(
    text: str | None,
    upload_sha256: str | None,
    lang: str = "en",
) -> str:
    norm_text = normalize_whitespace(text or "")
    safe_lang = lang if lang in ("en", "hi", "mr") else "en"
    raw = f"{safe_lang}:{norm_text}:{upload_sha256 or ''}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def db_unavailable_error() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail="Database is temporarily unavailable. Please try again shortly.",
    )


@router.get("/health", response_model=HealthResponse)
async def health(request: Request) -> JSONResponse:
    state = request.app.state
    db_ok = await state.db_probe(state.engine)

    redis_ok = False
    if state.redis_client is not None:
        try:
            await state.redis_client.ping()
            redis_ok = True
        except (RedisError, OSError):
            redis_ok = False

    ollama_ok = await state.ollama_probe(state.settings.ollama_base_url)
    ocr_engine = state.ocr_probe()

    inline_mode = state.settings.queue.lower() == "inline"
    db_status = "ok" if db_ok else "down"
    redis_status = "ok" if redis_ok else "down"
    queue_status = "inline" if inline_mode else ("ok" if redis_ok else "degraded")
    ollama_status = "ok" if ollama_ok else "down"
    explainer_status = "ollama" if ollama_ok else "template"
    ocr_status = "ok" if ocr_engine != "unavailable" else "unavailable"
    rss_mb = round(psutil.Process().memory_info().rss / (1024 * 1024), 1)

    if not db_ok:
        overall = "down"
        status_code = 503
    elif (not inline_mode and not redis_ok) or not ollama_ok or ocr_status != "ok":
        overall = "degraded"
        status_code = 200
    else:
        overall = "ok"
        status_code = 200

    body = HealthResponse(
        status=overall,
        version=state.settings.app_version,
        rss_mb=rss_mb,
        db=db_status,
        redis=redis_status,
        queue=queue_status,
        ollama=ollama_status,
        explainer=explainer_status,
        ocr=ocr_status,
    )
    return JSONResponse(status_code=status_code, content=body.model_dump())


@router.post("/checks", status_code=202, response_model=CheckCreateResponse)
@limiter.limit("30/minute")
async def create_check(
    request: Request,
    text: Annotated[str | None, Form()] = None,
    file: Annotated[UploadFile | None, File()] = None,
    lang: Annotated[str, Form()] = "en",
) -> CheckCreateResponse:
    settings = request.app.state.settings
    decoded_text = decode_text_bytes(text) if text is not None else None
    ui_lang = lang if lang in ("en", "hi", "mr") else "en"
    trimmed_text = decoded_text.strip() if decoded_text is not None else ""

    if decoded_text is not None and len(decoded_text) > settings.max_text_chars:
        raise HTTPException(
            status_code=413,
            detail=f"Text exceeds {settings.max_text_chars} character limit",
        )

    if not trimmed_text and file is None:
        raise HTTPException(status_code=422, detail="Add text, a link or a file")

    stored = None
    if file is not None:
        try:
            stored = await validate_and_store_upload(file, settings)
        except UploadError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    if stored is not None and trimmed_text:
        input_kind = "apk" if stored.kind == "apk" else "mixed"
    elif stored is not None:
        input_kind = stored.kind
    else:
        input_kind = "text"

    masked_text: str | None = None
    if trimmed_text:
        masked_text, _ = redact_text(trimmed_text)

    content_hash = normalize_content_hash(
        trimmed_text,
        stored.sha256 if stored else None,
        lang=ui_lang,
    )
    cutoff = datetime.now(UTC) - timedelta(seconds=settings.dedupe_window_seconds)

    try:
        async with request.app.state.session_factory() as session:
            existing_res = await session.execute(
                select(CheckRecord)
                .where(CheckRecord.content_hash == content_hash)
                .order_by(CheckRecord.created_at.desc())
                .limit(1)
            )
            existing = existing_res.scalar_one_or_none()
            if (
                existing is not None
                and existing.status == CheckStatus.DONE.value
                and as_utc(existing.created_at) >= cutoff
            ):
                return CheckCreateResponse(
                    check_id=existing.id,
                    status=CheckStatus(existing.status),
                    cached=True,
                )

            record = CheckRecord(
                content_hash=content_hash,
                input_kind=input_kind,
                masked_text=masked_text,
                upload_sha256=stored.sha256 if stored else None,
                upload_mime=stored.mime_type if stored else None,
                status=CheckStatus.QUEUED.value,
            )
            session.add(record)
            await session.commit()
            check_id = record.id
    except (SQLAlchemyError, OSError) as exc:
        log.error("db.unavailable", error=str(exc))
        raise db_unavailable_error() from exc

    await enqueue_or_run_inline(
        check_id=check_id,
        arq_pool=request.app.state.redis_client,
        session_factory=request.app.state.session_factory,
        settings=settings,
        notifier=request.app.state.notifier,
        pending_tasks=request.app.state.pending_tasks,
        run_inline=request.app.state.inline_worker,
        ui_lang=ui_lang,
    )
    log.info("check.created", check_id=str(check_id), input_kind=input_kind)
    return CheckCreateResponse(check_id=check_id, status=CheckStatus.QUEUED, cached=False)


@router.get("/checks/{check_id}", response_model=CheckResultResponse)
async def get_check(
    check_id: UUID,
    request: Request,
    lang: Annotated[str | None, Query()] = None,
) -> CheckResultResponse:
    try:
        async with request.app.state.session_factory() as session:
            result = await session.execute(
                select(CheckRecord)
                .options(selectinload(CheckRecord.evidence_items))
                .where(CheckRecord.id == check_id)
            )
            record = result.scalar_one_or_none()
    except (SQLAlchemyError, OSError) as exc:
        log.error("db.unavailable", error=str(exc))
        raise db_unavailable_error() from exc

    if record is None:
        raise HTTPException(status_code=404, detail="Check not found")

    summary = record.summary
    reasons = list(record.reasons or [])
    next_steps = list(record.next_steps or [])
    fired_rules = [FiredRuleOut.model_validate(rule) for rule in (record.fired_rules or [])]

    if (
        lang in ("en", "hi", "mr")
        and record.status == CheckStatus.DONE.value
        and record.verdict is not None
        and record.explainer_mode == "template"
        and record.input_kind != "unknown"
    ):
        short_input = any(
            item.rule_hint == "analysis_incomplete" and item.source == "intake"
            for item in record.evidence_items
        )
        empty_image = (
            record.input_kind == "image"
            and not (record.masked_text or "").strip()
            and any(
                item.rule_hint == "analysis_incomplete" and item.source == "ocr"
                for item in record.evidence_items
            )
        )
        localized = render_template_explanation(
            Verdict(record.verdict),
            [
                FiredRule(
                    id=r.id,
                    weight=r.weight,
                    hard=r.hard,
                    reason_key=r.reason_key,
                )
                for r in fired_rules
            ],
            lang=lang,
            short_input=short_input,
            empty_image=empty_image,
            evidence=[
                TrustEvidence(
                    rule_hint=item.rule_hint,
                    kind=item.kind,
                    title=item.title,
                    detail=item.detail,
                    weight_hint=item.weight_hint,
                    source=item.source,
                    confidence=item.confidence,
                )
                for item in record.evidence_items
            ],
        )
        summary = localized.summary
        reasons = localized.reasons
        next_steps = localized.next_steps

    return CheckResultResponse(
        check_id=record.id,
        status=CheckStatus(record.status),
        input_kind=record.input_kind,
        detected_lang=record.detected_lang,
        masked_text=record.masked_text,
        verdict=Verdict(record.verdict) if record.verdict else None,
        score=record.score,
        summary=summary,
        reasons=reasons,
        next_steps=next_steps,
        checked=list(record.checked or []),
        fired_rules=fired_rules,
        evidence_items=[
            EvidenceOut(
                rule_hint=item.rule_hint,
                kind=item.kind,
                title=item.title,
                detail=item.detail,
                weight_hint=item.weight_hint,
                source=item.source,
                confidence=item.confidence,
            )
            for item in record.evidence_items
        ],
        explainer_mode=record.explainer_mode,
        cached=False,
        created_at=as_utc(record.created_at),
        completed_at=as_utc(record.completed_at) if record.completed_at else None,
    )


@router.get("/checks/{check_id}/events")
async def get_check_events(
    check_id: UUID,
    request: Request,
    after: Annotated[int, Query(ge=0)] = 0,
    last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
) -> EventSourceResponse:
    try:
        async with request.app.state.session_factory() as session:
            exists = await session.scalar(select(CheckRecord.id).where(CheckRecord.id == check_id))
    except (SQLAlchemyError, OSError) as exc:
        log.error("db.unavailable", error=str(exc))
        raise db_unavailable_error() from exc

    if exists is None:
        raise HTTPException(status_code=404, detail="Check not found")

    after_seq = after
    if last_event_id is not None and last_event_id.isdigit():
        after_seq = max(after_seq, int(last_event_id))

    return EventSourceResponse(
        stream_check_events(
            check_id=check_id,
            session_factory=request.app.state.session_factory,
            notifier=request.app.state.notifier,
            redis_client=request.app.state.redis_client,
            after_seq=after_seq,
        )
    )
