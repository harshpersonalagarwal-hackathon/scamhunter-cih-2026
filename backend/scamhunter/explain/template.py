from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

from scamhunter.api.schemas import Verdict
from scamhunter.engine.fuse import FiredRule
from scamhunter.trust.evidence import TrustEvidence

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


@dataclass(frozen=True)
class LanguageTemplates:
    summaries: dict[str, str]
    next_steps: dict[str, tuple[str, ...]]
    reasons: dict[str, str]


@dataclass(frozen=True)
class ExplanationResult:
    summary: str
    reasons: list[str]
    next_steps: list[str]
    explainer_mode: str = "template"


_CACHE: dict[str, tuple[int, LanguageTemplates]] = {}


def load_language_templates(lang: str) -> LanguageTemplates:
    code = lang if lang in ("en", "hi", "mr") else "en"
    path = (_TEMPLATES_DIR / f"{code}.yaml").resolve()
    mtime = path.stat().st_mtime_ns
    cached = _CACHE.get(code)
    if cached is not None and cached[0] == mtime:
        return cached[1]

    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    summaries = {str(k): str(v) for k, v in (raw.get("summaries") or {}).items()}
    next_steps = {
        str(k): tuple(str(step) for step in steps)
        for k, steps in (raw.get("next_steps") or {}).items()
    }
    reasons = {str(k): str(v) for k, v in (raw.get("reasons") or {}).items()}
    loaded = LanguageTemplates(summaries=summaries, next_steps=next_steps, reasons=reasons)
    _CACHE[code] = (mtime, loaded)
    return loaded


def render_template_explanation(
    verdict: Verdict,
    fired_rules: Sequence[FiredRule],
    lang: str = "en",
    *,
    short_input: bool = False,
    empty_image: bool = False,
    evidence: Sequence[TrustEvidence] = (),
) -> ExplanationResult:
    """Render grounded verdict summary, reasons, and next steps from local YAML templates."""
    tpl = load_language_templates(lang)
    if verdict == Verdict.INCONCLUSIVE and empty_image:
        summary_key = "INCONCLUSIVE_IMAGE_EMPTY"
    elif verdict == Verdict.INCONCLUSIVE and short_input:
        summary_key = "INCONCLUSIVE_SHORT"
    else:
        summary_key = verdict.value
    summary = tpl.summaries.get(summary_key) or tpl.summaries[verdict.value]
    steps = list(tpl.next_steps.get(verdict.value, ()))

    large_amount_title = next(
        (ev.title for ev in evidence if ev.rule_hint == "qr.large_amount"),
        "",
    )

    reasons: list[str] = []
    seen: set[str] = set()
    for rule in fired_rules:
        text = tpl.reasons.get(rule.reason_key)
        if text:
            if rule.reason_key == "qr_large_amount" and "(Rs " in large_amount_title:
                amt_tag = "(" + large_amount_title.split("(", 1)[1]
                text = f"{text.rstrip('.')} {amt_tag}."
            if text not in seen:
                seen.add(text)
                reasons.append(text)
        if len(reasons) >= 5:
            break

    return ExplanationResult(
        summary=summary,
        reasons=reasons,
        next_steps=steps,
        explainer_mode="template",
    )
