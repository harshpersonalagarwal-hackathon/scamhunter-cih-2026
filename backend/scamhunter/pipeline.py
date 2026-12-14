from datetime import UTC, datetime
from uuid import UUID

from redis.asyncio import Redis
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from scamhunter.api.schemas import CheckStatus, Verdict
from scamhunter.config import Settings
from scamhunter.engine.fuse import evaluate_rules
from scamhunter.events import EventNotifier, append_check_event
from scamhunter.explain.template import render_template_explanation
from scamhunter.intake.lang import detect_language
from scamhunter.intake.text_norm import extract_urls, is_enough_text
from scamhunter.logging import get_logger
from scamhunter.models import CheckRecord, EvidenceItemRecord
from scamhunter.trust.evidence import TrustEvidence
from scamhunter.trust.runner import run_trust_checks

log = get_logger(__name__)


async def run_check_pipeline(
    check_id: UUID,
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    notifier: EventNotifier | None = None,
    redis_client: Redis | None = None,
    ui_lang: str = "en",
) -> None:
    """Execute intake, trust checks, rules engine, and explanation on masked check input."""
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
        evidences: list[TrustEvidence] = []
        masked_text = check.masked_text or ""
        short_text_input = False

        if masked_text:
            extracted = extract_urls(masked_text)
            enough = is_enough_text(masked_text, has_urls=bool(extracted.urls))
            lang_res = detect_language(masked_text, ui_lang=ui_lang)
            check.detected_lang = lang_res.detected_lang
            if not enough:
                short_text_input = True
                evidences.append(
                    TrustEvidence(
                        rule_hint="analysis_incomplete",
                        kind="analysis_incomplete",
                        title="Not enough text to analyze",
                        detail="Input has too few readable words or links to score reliably.",
                        weight_hint=0,
                        source="intake",
                        confidence=1.0,
                    )
                )
        else:
            check.detected_lang = ui_lang if ui_lang in ("en", "hi", "mr") else "en"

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
        if masked_text:
            trust_res = run_trust_checks(masked_text)
            checked.extend(trust_res.checked)
            evidences.extend(trust_res.evidence)
        else:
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

        if check.input_kind == "unknown":
            evidences.append(
                TrustEvidence(
                    rule_hint="analysis_incomplete",
                    kind="analysis_incomplete",
                    title="Unsupported file format",
                    detail="Uploaded bytes did not match supported text, image, or APK formats.",
                    weight_hint=0,
                    source="intake",
                    confidence=1.0,
                )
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
        engine_res = evaluate_rules(
            evidences,
            checked=checked,
            has_enough_text=not short_text_input and check.input_kind != "unknown",
            suspicious_threshold=settings.rule_threshold_suspicious,
        )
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

        exp = render_template_explanation(
            engine_res.verdict,
            engine_res.fired_rules,
            lang=ui_lang,
            short_input=short_text_input,
        )
        summary = exp.summary
        reasons = list(exp.reasons)
        next_steps = list(exp.next_steps)

        if check.input_kind == "unknown" and engine_res.verdict == Verdict.INCONCLUSIVE:
            summary = "File type could not be verified automatically."
            reasons = ["The uploaded file did not match an image, text, or APK format."]

        check.verdict = engine_res.verdict.value
        check.score = engine_res.score
        check.summary = summary
        check.reasons = reasons
        check.next_steps = next_steps
        check.checked = engine_res.checked
        check.fired_rules = [
            {
                "id": rule.id,
                "weight": rule.weight,
                "hard": rule.hard,
                "reason_key": rule.reason_key,
            }
            for rule in engine_res.fired_rules
        ]
        check.explainer_mode = exp.explainer_mode
        check.status = CheckStatus.DONE.value
        check.completed_at = datetime.now(UTC)

        await session.execute(
            delete(EvidenceItemRecord).where(EvidenceItemRecord.check_id == check.id)
        )
        for item in engine_res.evidence:
            session.add(
                EvidenceItemRecord(
                    check_id=check.id,
                    rule_hint=item.rule_hint,
                    kind=item.kind,
                    title=item.title,
                    detail=item.detail,
                    weight_hint=item.weight_hint,
                    source=item.source,
                    confidence=item.confidence,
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
        log.info(
            "check.done",
            check_id=str(check_id),
            verdict=check.verdict,
            score=check.score,
            env=settings.app_env,
        )
