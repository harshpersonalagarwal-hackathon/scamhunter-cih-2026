import asyncio
from datetime import UTC, datetime
from uuid import UUID

from PIL import UnidentifiedImageError
from redis.asyncio import Redis
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from scamhunter.agents.apk import analyze_apk_file
from scamhunter.agents.qr import (
    QrScanResult,
    analyze_qr_payloads,
    analyze_upi_payload,
    decode_qr_payloads,
)
from scamhunter.api.schemas import CheckStatus, Verdict
from scamhunter.config import Settings
from scamhunter.engine.fuse import evaluate_rules
from scamhunter.events import EventNotifier, append_check_event
from scamhunter.explain.template import render_template_explanation
from scamhunter.intake.lang import detect_language
from scamhunter.intake.ocr import OcrResult, extract_text_from_image, preprocess_image
from scamhunter.intake.redact import redact_text
from scamhunter.intake.text_norm import extract_urls, is_enough_text
from scamhunter.logging import get_logger
from scamhunter.models import CheckRecord, EvidenceItemRecord
from scamhunter.trust.evidence import TrustEvidence
from scamhunter.trust.runner import run_trust_checks

log = get_logger(__name__)


def _scan_image_sync(raw_bytes: bytes, timeout_seconds: float) -> tuple[OcrResult, list[str]]:
    try:
        prep = preprocess_image(raw_bytes)
    except (UnidentifiedImageError, OSError, ValueError):
        return (
            OcrResult(
                text="",
                sender_text="",
                failed=True,
                error="Image file could not be decoded cleanly",
            ),
            [],
        )
    ocr_res = extract_text_from_image(prep, timeout_seconds=timeout_seconds)
    qr_payloads = decode_qr_payloads(prep)
    return ocr_res, qr_payloads


def _mask_evidence_list(items: list[TrustEvidence]) -> list[TrustEvidence]:
    return [
        TrustEvidence(
            rule_hint=item.rule_hint,
            kind=item.kind,
            title=redact_text(item.title)[0],
            detail=redact_text(item.detail)[0],
            weight_hint=item.weight_hint,
            source=item.source,
            confidence=item.confidence,
        )
        for item in items
    ]


async def _run_image_and_qr_stage(
    session: AsyncSession,
    check: CheckRecord,
    user_masked_text: str,
    settings: Settings,
    notifier: EventNotifier | None,
    redis_client: Redis | None,
) -> tuple[str, str, list[TrustEvidence], list[str], bool, bool]:
    await append_check_event(
        session,
        check,
        "ocr",
        "running",
        "Reading screenshot text and QR codes",
        notifier=notifier,
        redis_client=redis_client,
    )

    stage_evidence: list[TrustEvidence] = []
    stage_checked = ["ocr"]

    if not check.upload_sha256:
        stage_evidence.append(
            TrustEvidence(
                rule_hint="analysis_incomplete",
                kind="ocr",
                title="Image upload reference missing",
                detail="No stored image attachment was found for OCR scanning.",
                weight_hint=0,
                source="ocr",
                confidence=1.0,
            )
        )
        await append_check_event(
            session,
            check,
            "ocr",
            "failed",
            "No image file available for OCR",
            notifier=notifier,
            redis_client=redis_client,
        )
        return user_masked_text, "", stage_evidence, stage_checked, False, True

    upload_file = settings.upload_path / check.upload_sha256
    if not upload_file.exists():
        stage_evidence.append(
            TrustEvidence(
                rule_hint="analysis_incomplete",
                kind="ocr",
                title="Uploaded image expired or missing",
                detail="The uploaded image file could not be read from temporary storage.",
                weight_hint=0,
                source="ocr",
                confidence=1.0,
            )
        )
        await append_check_event(
            session,
            check,
            "ocr",
            "failed",
            "Uploaded image file missing",
            notifier=notifier,
            redis_client=redis_client,
        )
        return user_masked_text, "", stage_evidence, stage_checked, False, True

    raw_bytes = upload_file.read_bytes()
    ocr_res, qr_payloads = await asyncio.to_thread(
        _scan_image_sync, raw_bytes, settings.ocr_timeout_seconds
    )

    ocr_masked = redact_text(ocr_res.text)[0] if ocr_res.text.strip() else ""
    combined_text = "\n".join(part for part in (user_masked_text, ocr_masked) if part)
    check.masked_text = combined_text or None

    qr_scan: QrScanResult = analyze_qr_payloads(qr_payloads, context_text=combined_text)
    if qr_scan.readable or not ocr_masked:
        stage_checked.append("qr_decode")
    stage_evidence.extend(qr_scan.evidence)

    if ocr_res.failed:
        stage_evidence.append(
            TrustEvidence(
                rule_hint="analysis_incomplete",
                kind="ocr",
                title="OCR failed to read image text",
                detail=ocr_res.error or "Image text extraction did not finish.",
                weight_hint=0,
                source="ocr",
                confidence=1.0,
            )
        )
        await append_check_event(
            session,
            check,
            "ocr",
            "failed",
            ocr_res.error or "OCR step failed",
            notifier=notifier,
            redis_client=redis_client,
        )
    else:
        conf_note = (
            f" (conf={ocr_res.mean_confidence:.0f}%, psm={ocr_res.psm_used}, "
            f"lines={len(ocr_res.line_confidences)})"
            if ocr_masked
            else ""
        )
        if ocr_res.missing_langs:
            msg = (
                f"OCR complete (missing language data: {', '.join(ocr_res.missing_langs)})"
                f"{conf_note}"
            )
        else:
            msg = f"Screenshot text and QR scan complete{conf_note}"
        await append_check_event(
            session,
            check,
            "ocr",
            "completed",
            msg,
            notifier=notifier,
            redis_client=redis_client,
        )

    if ocr_masked and ocr_res.low_confidence and not ocr_res.failed:
        stage_evidence.append(
            TrustEvidence(
                rule_hint="analysis_incomplete",
                kind="ocr",
                title="Low screenshot text clarity",
                detail=(
                    f"OCR mean confidence was {ocr_res.mean_confidence:.0f}% "
                    f"(line confidences: {ocr_res.line_confidences[:5]}). Try a clearer screenshot."
                ),
                weight_hint=0,
                source="ocr",
                confidence=max(0.1, round(ocr_res.mean_confidence / 100.0, 2)),
            )
        )

    empty_image = not ocr_masked and not qr_scan.readable and not user_masked_text
    if empty_image and not ocr_res.failed:
        stage_evidence.append(
            TrustEvidence(
                rule_hint="analysis_incomplete",
                kind="analysis_incomplete",
                title="No readable text or QR found in image",
                detail=(
                    "We could not read any text or QR code from this image. "
                    "Try a clearer screenshot."
                ),
                weight_hint=0,
                source="ocr",
                confidence=1.0,
            )
        )

    return combined_text, ocr_masked, stage_evidence, stage_checked, qr_scan.readable, empty_image


async def run_check_pipeline(
    check_id: UUID,
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    notifier: EventNotifier | None = None,
    redis_client: Redis | None = None,
    ui_lang: str = "en",
) -> None:
    """Execute intake, OCR/QR scan, trust checks, rules engine, and explanation."""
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
        combined_text = check.masked_text or ""
        user_only_text = combined_text
        ocr_masked_text = ""
        short_text_input = False
        qr_readable = False
        empty_image = False

        if check.input_kind in ("image", "mixed"):
            (
                combined_text,
                ocr_masked_text,
                img_evs,
                img_checked,
                qr_readable,
                empty_image,
            ) = await _run_image_and_qr_stage(
                session,
                check,
                combined_text,
                settings,
                notifier,
                redis_client,
            )
            checked.extend(img_checked)
            evidences.extend(img_evs)

        if combined_text:
            extracted = extract_urls(combined_text)
            enough = qr_readable or is_enough_text(combined_text, has_urls=bool(extracted.urls))
            lang_res = detect_language(combined_text, ui_lang=ui_lang)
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

        await append_check_event(
            session,
            check,
            "trust",
            "running",
            "Running India trust checks",
            notifier=notifier,
            redis_client=redis_client,
        )
        if combined_text:
            if ocr_masked_text and not user_only_text:
                trust_res = run_trust_checks(combined_text, ocr_mode=True)
                checked.extend(trust_res.checked)
                evidences.extend(trust_res.evidence)
                urls_seen = trust_res.urls_checked
            elif ocr_masked_text and user_only_text:
                ocr_trust = run_trust_checks(ocr_masked_text, ocr_mode=True)
                combined_trust = run_trust_checks(combined_text, ocr_mode=False)
                checked.extend(combined_trust.checked)
                evidences.extend(ocr_trust.evidence)
                evidences.extend(combined_trust.evidence)
                urls_seen = combined_trust.urls_checked
            else:
                trust_res = run_trust_checks(combined_text, ocr_mode=False)
                checked.extend(trust_res.checked)
                evidences.extend(trust_res.evidence)
                urls_seen = trust_res.urls_checked
            for url in urls_seen:
                if url.lower().startswith("upi://"):
                    evidences.extend(analyze_upi_payload(url, context_text=combined_text))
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

        apk_failed = False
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
            if not check.upload_sha256:
                apk_failed = True
                evidences.append(
                    TrustEvidence(
                        rule_hint="analysis_incomplete",
                        kind="apk",
                        title="APK upload reference missing",
                        detail="No stored APK file was found for static inspection.",
                        weight_hint=0,
                        source="apk",
                        confidence=1.0,
                    )
                )
            else:
                apk_path = settings.upload_path / check.upload_sha256
                apk_res = await asyncio.to_thread(
                    analyze_apk_file,
                    apk_path,
                    context_text=combined_text,
                    timeout_seconds=20.0,
                )
                evidences.extend(apk_res.evidence)
                apk_failed = apk_res.failed
                if not apk_res.failed:
                    checked.append("official_apps_registry")
            await append_check_event(
                session,
                check,
                "apk",
                "failed" if apk_failed else "completed",
                "APK analysis could not finish cleanly"
                if apk_failed
                else "APK manifest and certificate inspection complete",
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
        safe_evidences = _mask_evidence_list(evidences)
        has_enough = (
            (not short_text_input)
            and (not empty_image)
            and (check.input_kind != "unknown")
            and (
                qr_readable or bool(combined_text) or (check.input_kind == "apk" and not apk_failed)
            )
        )
        engine_res = evaluate_rules(
            safe_evidences,
            checked=checked,
            has_enough_text=has_enough,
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
            empty_image=empty_image,
            evidence=engine_res.evidence,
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
