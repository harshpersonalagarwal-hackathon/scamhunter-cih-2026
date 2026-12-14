import hashlib
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from scamhunter.api.checks import as_utc, db_unavailable_error
from scamhunter.api.schemas import PackCreateRequest, PackCreateResponse, PackVerifyResponse
from scamhunter.logging import get_logger
from scamhunter.models import CheckRecord, PackRecord

log = get_logger(__name__)
router = APIRouter()


@router.post("/packs", response_model=PackCreateResponse)
async def create_pack(payload: PackCreateRequest, request: Request) -> PackCreateResponse:
    if as_utc(payload.incident_time) > datetime.now(UTC):
        raise HTTPException(status_code=422, detail="Incident time cannot be in the future")

    try:
        async with request.app.state.session_factory() as session:
            check_exists = await session.scalar(
                select(CheckRecord.id).where(CheckRecord.id == payload.check_id)
            )
            if check_exists is None:
                raise HTTPException(status_code=404, detail="Check not found")

            pack_id = uuid4()
            case_id = f"SH-{str(pack_id)[:8].upper()}"
            manifest_sha = hashlib.sha256(
                f"{case_id}:{payload.check_id}:{payload.utr}".encode()
            ).hexdigest()

            pack_dir = request.app.state.settings.pack_path
            pack_dir.mkdir(parents=True, exist_ok=True)
            pdf_file = pack_dir / f"{pack_id}.pdf"
            stub_pdf = f"%PDF-1.4\n% ScamHunter Pack {case_id}\n%%EOF\n".encode()
            pdf_file.write_bytes(stub_pdf)
            pdf_sha = hashlib.sha256(stub_pdf).hexdigest()

            record = PackRecord(
                id=pack_id,
                check_id=payload.check_id,
                case_id=case_id,
                manifest_sha256=manifest_sha,
                pdf_sha256=pdf_sha,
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
        case_id=case_id,
        manifest_sha256=manifest_sha,
        pdf_sha256=pdf_sha,
        download_url=f"/api/packs/{pack_id}.pdf",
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
    content = await file.read()
    digest = hashlib.sha256(content).hexdigest()
    try:
        async with request.app.state.session_factory() as session:
            result = await session.execute(
                select(PackRecord).where(PackRecord.pdf_sha256 == digest)
            )
            record = result.scalar_one_or_none()
    except (SQLAlchemyError, OSError) as exc:
        log.error("db.unavailable", error=str(exc))
        raise db_unavailable_error() from exc

    if record is None:
        return PackVerifyResponse(status="unknown", pdf_sha256=digest)

    return PackVerifyResponse(
        status="match",
        pack_id=record.id,
        case_id=record.case_id,
        pdf_sha256=digest,
    )
