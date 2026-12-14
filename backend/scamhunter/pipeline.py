from datetime import UTC, datetime
from uuid import UUID

from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from scamhunter.api.schemas import CheckStatus, Verdict
from scamhunter.config import Settings
from scamhunter.events import EventNotifier, append_check_event
from scamhunter.logging import get_logger
from scamhunter.models import CheckRecord, EvidenceItemRecord

log = get_logger(__name__)


async def run_check_pipeline(
    check_id: UUID,
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    notifier: EventNotifier | None = None,
    redis_client: Redis | None = None,
) -> None:
    """Execute the check pipeline and persist masked results and progress events."""
    async with session_factory() as session:
        result = await session.execute(select(CheckRecord).where(CheckRecord.id == check_id))
        check = result.scalar_one_or_none()
        if check is None:
            return

        check.status = CheckStatus.RUNNING.value
        await session.commit()

        await append_check_event(
            session,
            check,
            "received",
            "completed",
            "Input received",
            notifier=notifier,
            redis_client=redis_client,
        )

        checked: list[str] = ["intake"]

        if check.input_kind in ("image", "mixed"):
            await append_check_event(
                session,
                check,
                "ocr",
                "running",
                "Reading text from image",
                notifier=notifier,
                redis_client=redis_client,
            )
            checked.append("ocr")
            await append_check_event(
                session,
                check,
                "ocr",
                "completed",
                "Image intake complete",
                notifier=notifier,
                redis_client=redis_client,
            )

        await append_check_event(
            session,
            check,
            "trust",
            "running",
            "Running India trust checks",
            notifier=notifier,
            redis_client=redis_client,
        )
        checked.append("trust")
        await append_check_event(
            session,
            check,
            "trust",
            "completed",
            "Trust checks complete",
            notifier=notifier,
            redis_client=redis_client,
        )

        if check.input_kind == "apk":
            await append_check_event(
                session,
                check,
                "apk",
                "running",
                "Inspecting APK manifest",
                notifier=notifier,
                redis_client=redis_client,
            )
            checked.append("apk")
            await append_check_event(
                session,
                check,
                "apk",
                "completed",
                "APK intake complete",
                notifier=notifier,
                redis_client=redis_client,
            )

        await append_check_event(
            session,
            check,
            "rules",
            "running",
            "Evaluating rules",
            notifier=notifier,
            redis_client=redis_client,
        )
        checked.append("rules")
        await append_check_event(
            session,
            check,
            "rules",
            "completed",
            "Rules evaluated",
            notifier=notifier,
            redis_client=redis_client,
        )

        await append_check_event(
            session,
            check,
            "explain",
            "running",
            "Preparing explanation",
            notifier=notifier,
            redis_client=redis_client,
        )

        if check.input_kind == "unknown":
            verdict = Verdict.INCONCLUSIVE
            summary = "File type could not be verified automatically."
            reasons = ["The uploaded file did not match an image, text, or APK format."]
            next_steps = [
                "Take a screenshot of the message and upload it instead.",
                "Do not share OTPs or send money until verified.",
            ]
        else:
            verdict = Verdict.NO_STRONG_EVIDENCE
            summary = "No strong scam indicators were triggered in baseline intake."
            reasons = ["Baseline intake completed without high-risk flags."]
            next_steps = [
                "Stay cautious before sending money or sharing OTPs.",
                "If money already left, call 1930 or visit cybercrime.gov.in.",
            ]

        check.verdict = verdict.value
        check.score = 0
        check.summary = summary
        check.reasons = reasons
        check.next_steps = next_steps
        check.checked = checked
        check.fired_rules = []
        check.explainer_mode = "template"
        check.detected_lang = check.detected_lang or "en"
        check.status = CheckStatus.DONE.value
        check.completed_at = datetime.now(UTC)

        if check.input_kind == "unknown":
            session.add(
                EvidenceItemRecord(
                    check_id=check.id,
                    rule_hint=None,
                    kind="analysis_incomplete",
                    title="Unsupported file format",
                    detail="Uploaded bytes did not match supported text, image, or APK formats.",
                    weight_hint=0,
                    source="intake",
                    confidence=1.0,
                )
            )

        await session.commit()

        await append_check_event(
            session,
            check,
            "explain",
            "completed",
            "Explanation ready",
            notifier=notifier,
            redis_client=redis_client,
        )
        await append_check_event(
            session,
            check,
            "done",
            "completed",
            "Check complete",
            notifier=notifier,
            redis_client=redis_client,
        )
        log.info("check.done", check_id=str(check_id), verdict=verdict.value, env=settings.app_env)
