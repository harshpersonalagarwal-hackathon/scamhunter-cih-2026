from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload

from scamhunter.api.checks import as_utc, db_unavailable_error
from scamhunter.api.schemas import AnalystQueueItem, ReviewRequest, ReviewResponse, Verdict
from scamhunter.logging import get_logger
from scamhunter.models import CheckRecord, ReviewRecord

log = get_logger(__name__)
router = APIRouter()


@router.get("/analyst/queue", response_model=list[AnalystQueueItem])
async def analyst_queue(request: Request) -> list[AnalystQueueItem]:
    try:
        async with request.app.state.session_factory() as session:
            result = await session.execute(
                select(CheckRecord)
                .options(selectinload(CheckRecord.reviews))
                .where(CheckRecord.verdict == Verdict.INCONCLUSIVE.value)
                .order_by(CheckRecord.created_at.desc())
                .limit(100)
            )
            records = result.scalars().all()
    except (SQLAlchemyError, OSError) as exc:
        log.error("db.unavailable", error=str(exc))
        raise db_unavailable_error() from exc

    return [
        AnalystQueueItem(
            check_id=rec.id,
            input_kind=rec.input_kind,
            verdict=Verdict(rec.verdict) if rec.verdict else None,
            summary=rec.summary,
            created_at=as_utc(rec.created_at),
            reviewed=bool(rec.reviews),
        )
        for rec in records
    ]


@router.post("/analyst/{check_id}/review", response_model=ReviewResponse)
async def submit_review(
    check_id: UUID,
    payload: ReviewRequest,
    request: Request,
) -> ReviewResponse:
    try:
        async with request.app.state.session_factory() as session:
            exists = await session.scalar(select(CheckRecord.id).where(CheckRecord.id == check_id))
            if exists is None:
                raise HTTPException(status_code=404, detail="Check not found")

            review = ReviewRecord(
                check_id=check_id,
                reviewer=payload.reviewer,
                decision=payload.decision,
                notes=payload.notes,
            )
            session.add(review)
            await session.commit()
            await session.refresh(review)
    except HTTPException:
        raise
    except (SQLAlchemyError, OSError) as exc:
        log.error("db.unavailable", error=str(exc))
        raise db_unavailable_error() from exc

    return ReviewResponse(
        review_id=review.id,
        check_id=review.check_id,
        decision=review.decision,
        created_at=as_utc(review.created_at),
    )
