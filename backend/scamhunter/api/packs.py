from __future__ import annotations

import hashlib
import io
import re
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from PIL import Image, UnidentifiedImageError
from pydantic import ValidationError
from sqlalchemy import or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload

from scamhunter.api.checks import as_utc, db_unavailable_error
from scamhunter.api.schemas import PackCreateRequest, PackCreateResponse, PackVerifyResponse
from scamhunter.config import Settings
from scamhunter.intake.upload import read_bounded_upload, sniff_payload
from scamhunter.logging import get_logger
from scamhunter.models import CheckRecord, PackRecord
from scamhunter.pack.pdf_builder import (
    PackAttachment,
    PackBuildInput,
    build_complaint_text,
    build_pack_pdf,
)
from scamhunter.pack.verify_pdf import analyze_pdf_forensics, extract_pdf_inspect_data

log = get_logger(__name__)
router = APIRouter()

_MAX_SCREENSHOTS = 10
_MAX_VERIFY_PDF_BYTES = 20 * 1024 * 1024


async def _parse_pack_request(
    request: Request,
    settings: Settings,
) -> tuple[PackCreateRequest, list[PackAttachment]]:
    content_type = (request.headers.get("content-type") or "").lower()
    attachments: list[PackAttachment] = []

    if content_type.startswith("multipart/form-data"):
        form = await request.form()
        raw_fields = {
            "check_id": form.get("check_id"),
            "amount_inr": form.get("amount_inr"),
            "utr": form.get("utr"),
            "incident_time": form.get("incident_time"),
            "bank_or_app": form.get("bank_or_app"),
            "suspect_identifier": form.get("suspect_identifier"),
            "description": form.get("description"),
            "language": form.get("language") or "en",
        }
        try:
            payload = PackCreateRequest.model_validate(raw_fields)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from exc

        uploaded_items: list[UploadFile] = []
        for field_name in ("screenshots", "files"):
            for item in form.getlist(field_name):
                if isinstance(item, UploadFile) or hasattr(item, "read"):
                    uploaded_items.append(item)  # type: ignore[arg-type]

        if len(uploaded_items) > _MAX_SCREENSHOTS:
            raise HTTPException(
                status_code=422,
                detail=f"At most {_MAX_SCREENSHOTS} screenshots can be attached",
            )

        for idx, up in enumerate(uploaded_items):
            raw_bytes = await read_bounded_upload(
                up, settings.max_image_bytes, settings.max_image_mb
            )
            if not raw_bytes:
                raise HTTPException(status_code=422, detail="Attached screenshot is empty")
            kind, _ = sniff_payload(raw_bytes)
            if kind != "image":
                raise HTTPException(
                    status_code=415, detail="Attachments in a pack must be image files"
                )
            try:
                with Image.open(io.BytesIO(raw_bytes)) as img:
                    img.verify()
            except (UnidentifiedImageError, OSError, ValueError) as exc:
                raise HTTPException(
                    status_code=415, detail="Attached screenshot image could not be decoded"
                ) from exc
            fname = _safe_attachment_filename(getattr(up, "filename", None), idx)
            attachments.append(PackAttachment(filename=fname, content_bytes=raw_bytes))
        return payload, attachments

    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=422, detail="Invalid JSON payload") from exc
    try:
        payload = PackCreateRequest.model_validate(body)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc
    return payload, []


def _safe_attachment_filename(raw_name: str | None, idx: int) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", (raw_name or "").strip()).strip("._")
    return clean[:64] or f"screenshot_{idx + 1}.png"


@router.post("/packs", response_model=PackCreateResponse)
async def create_pack(request: Request) -> PackCreateResponse:
    settings: Settings = request.app.state.settings
    payload, attachments = await _parse_pack_request(request, settings)

    if as_utc(payload.incident_time) > datetime.now(UTC):
        raise HTTPException(status_code=422, detail="Incident time cannot be in the future")

    try:
        async with request.app.state.session_factory() as session:
            check_res = await session.execute(
                select(CheckRecord)
                .options(selectinload(CheckRecord.evidence_items))
                .where(CheckRecord.id == payload.check_id)
            )
            check_rec = check_res.scalar_one_or_none()
            if check_rec is None:
                raise HTTPException(status_code=404, detail="Check not found")

            build_input = PackBuildInput(
                check_id=str(payload.check_id),
                amount_inr=payload.amount_inr,
                utr=payload.utr,
                incident_time=payload.incident_time,
                bank_or_app=payload.bank_or_app,
                suspect_identifier=payload.suspect_identifier,
                description=payload.description,
                language=payload.language,
                verdict=check_rec.verdict or "INCONCLUSIVE",
                score=int(check_rec.score or 0),
                summary=check_rec.summary or "",
                masked_text=check_rec.masked_text,
                reasons=list(check_rec.reasons or []),
                evidence_rows=[
                    (item.source, item.title, item.detail) for item in check_rec.evidence_items
                ],
                attachments=attachments,
                generated_at=datetime.now(UTC),
            )
            built = build_pack_pdf(build_input)

            existing_res = await session.execute(
                select(PackRecord).where(
                    PackRecord.check_id == payload.check_id,
                    PackRecord.manifest_sha256 == built.manifest_sha256,
                )
            )
            existing = existing_res.scalar_one_or_none()
            if existing is not None:
                return PackCreateResponse(
                    pack_id=existing.id,
                    case_id=existing.case_id,
                    manifest_sha256=existing.manifest_sha256,
                    pdf_sha256=existing.pdf_sha256,
                    download_url=f"/api/packs/{existing.id}.pdf",
                    complaint_text=build_complaint_text(
                        build_input,
                        case_id=existing.case_id,
                        manifest_sha256=existing.manifest_sha256,
                    ),
                    created_at=existing.created_at,
                )

            pack_id = uuid4()
            pack_dir = settings.pack_path
            pack_dir.mkdir(parents=True, exist_ok=True)
            pdf_file = pack_dir / f"{pack_id}.pdf"
            pdf_file.write_bytes(built.pdf_bytes)

            record = PackRecord(
                id=pack_id,
                check_id=payload.check_id,
                case_id=built.case_id,
                manifest_sha256=built.manifest_sha256,
                pdf_sha256=built.pdf_sha256,
                pdf_path=str(pdf_file),
                language=payload.language,
            )
            session.add(record)
            await session.commit()
    except HTTPException:
        raise
    except (SQLAlchemyError, OSError) as exc:
        log.error("db.unavailable", error=str(exc))
        raise db_unavailable_error() from exc

    return PackCreateResponse(
        pack_id=pack_id,
        case_id=built.case_id,
        manifest_sha256=built.manifest_sha256,
        pdf_sha256=built.pdf_sha256,
        download_url=f"/api/packs/{pack_id}.pdf",
        complaint_text=built.complaint_text,
        created_at=built.generated_at,
    )


@router.get("/packs/{pack_id}.pdf")
async def download_pack(pack_id: UUID, request: Request) -> FileResponse:
    try:
        async with request.app.state.session_factory() as session:
            result = await session.execute(select(PackRecord).where(PackRecord.id == pack_id))
            record = result.scalar_one_or_none()
    except (SQLAlchemyError, OSError) as exc:
        log.error("db.unavailable", error=str(exc))
        raise db_unavailable_error() from exc

    if record is None:
        raise HTTPException(status_code=404, detail="Pack not found")

    return FileResponse(
        path=record.pdf_path,
        media_type="application/pdf",
        filename=f"{record.case_id}.pdf",
    )


@router.post("/packs/verify", response_model=PackVerifyResponse)
async def verify_pack(
    request: Request,
    file: Annotated[UploadFile, File()],
) -> PackVerifyResponse:
    content = await read_bounded_upload(file, _MAX_VERIFY_PDF_BYTES, 20)
    if not content:
        raise HTTPException(status_code=422, detail="Uploaded PDF file is empty")
    digest = hashlib.sha256(content).hexdigest()
    try:
        async with request.app.state.session_factory() as session:
            result = await session.execute(
                select(PackRecord).where(PackRecord.pdf_sha256 == digest)
            )
            record = result.scalar_one_or_none()
            if record is not None:
                return PackVerifyResponse(
                    status="match",
                    pack_id=record.id,
                    case_id=record.case_id,
                    manifest_sha256=record.manifest_sha256,
                    expected_pdf_sha256=record.pdf_sha256,
                    pdf_sha256=digest,
                )

            inspected = extract_pdf_inspect_data(content)
            clauses = []
            if inspected.case_ids:
                clauses.append(PackRecord.case_id.in_(list(inspected.case_ids)))
            if inspected.sha256_claims:
                clauses.append(PackRecord.manifest_sha256.in_(list(inspected.sha256_claims)))
            if clauses:
                mod_res = await session.execute(select(PackRecord).where(or_(*clauses)).limit(1))
                mod_rec = mod_res.scalar_one_or_none()
                if mod_rec is not None:
                    forensics = analyze_pdf_forensics(inspected, digest=digest, server_known=True)
                    return PackVerifyResponse(
                        status="modified",
                        pack_id=mod_rec.id,
                        case_id=mod_rec.case_id,
                        manifest_sha256=mod_rec.manifest_sha256,
                        expected_pdf_sha256=mod_rec.pdf_sha256,
                        pdf_sha256=digest,
                        warnings=forensics.warnings,
                    )
    except (SQLAlchemyError, OSError) as exc:
        log.error("db.unavailable", error=str(exc))
        raise db_unavailable_error() from exc

    forensics = analyze_pdf_forensics(inspected, digest=digest, server_known=False)
    claimed_case_id = inspected.case_ids[0] if inspected.case_ids else None
    claimed_sha = inspected.sha256_claims[0] if inspected.sha256_claims else None
    if forensics.claims_scamhunter and (forensics.tampered or forensics.warnings):
        return PackVerifyResponse(
            status="modified",
            case_id=claimed_case_id,
            manifest_sha256=claimed_sha,
            pdf_sha256=digest,
            warnings=forensics.warnings,
        )

    return PackVerifyResponse(
        status="unknown",
        case_id=claimed_case_id,
        manifest_sha256=claimed_sha,
        pdf_sha256=digest,
        warnings=forensics.warnings,
    )
