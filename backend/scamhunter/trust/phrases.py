import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from scamhunter.trust.evidence import TrustEvidence

_DEFAULT_PHRASES_PATH = Path(__file__).resolve().parents[2] / "data" / "scam_phrases.yaml"


@dataclass(frozen=True)
class PhraseCategory:
    category_id: str
    rule_hint: str
    title: str
    weight: int
    phrases: tuple[str, ...]
    regexes: tuple[re.Pattern[str], ...] = ()


_PHRASES_CACHE: dict[Path, tuple[int, tuple[PhraseCategory, ...]]] = {}


def load_scam_phrases(path: Path | None = None) -> tuple[PhraseCategory, ...]:
    resolved = (path or _DEFAULT_PHRASES_PATH).resolve()
    mtime = resolved.stat().st_mtime_ns
    cached = _PHRASES_CACHE.get(resolved)
    if cached is not None and cached[0] == mtime:
        return cached[1]

    with resolved.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    cats: list[PhraseCategory] = []
    for item in raw.get("categories", []):
        compiled = tuple(
            re.compile(str(pat), re.IGNORECASE) for pat in item.get("regexes", []) if pat
        )
        cats.append(
            PhraseCategory(
                category_id=str(item["id"]),
                rule_hint=str(item["rule_hint"]),
                title=str(item["title"]),
                weight=int(item["weight"]),
                phrases=tuple(str(p).lower() for p in item.get("phrases", [])),
                regexes=compiled,
            )
        )
    result = tuple(cats)
    _PHRASES_CACHE[resolved] = (mtime, result)
    return result


def analyze_scam_phrases(text: str, path: Path | None = None) -> list[TrustEvidence]:
    """Match multilingual Indian scam tactic phrases and threat regexes in lowercase text."""
    lower = text.lower()
    if not lower.strip():
        return []

    categories = load_scam_phrases(path)
    evidences: list[TrustEvidence] = []
    for cat in categories:
        hits = [phrase for phrase in cat.phrases if phrase in lower]
        for pattern in cat.regexes:
            m = pattern.search(text)
            if m:
                matched_str = m.group(0).strip().lower()
                if matched_str and matched_str not in hits:
                    hits.append(matched_str)
        if not hits:
            continue
        evidences.append(
            TrustEvidence(
                rule_hint=cat.rule_hint,
                kind="phrase",
                title=cat.title,
                detail=f"Matched {cat.category_id} indicator(s): {', '.join(hits[:3])}.",
                weight_hint=cat.weight,
                source="trust",
                confidence=0.95 if len(hits) >= 2 else 0.85,
            )
        )
    return evidences
