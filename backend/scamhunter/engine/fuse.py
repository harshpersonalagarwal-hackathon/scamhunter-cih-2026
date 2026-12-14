import ast
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scamhunter.api.schemas import Verdict
from scamhunter.config import get_settings
from scamhunter.engine.expr import (
    RuleConfigError,
    UnknownRuleFieldError,
    eval_rule_expression,
    validate_expression,
)
from scamhunter.logging import get_logger
from scamhunter.trust.evidence import TrustEvidence

log = get_logger(__name__)

_DEFAULT_RULES_PATH = Path(__file__).resolve().parents[1].parent / "data" / "rules.yaml"


@dataclass(frozen=True)
class RuleDef:
    id: str
    when: str
    compiled: ast.Expression
    weight: int
    hard: bool
    reason_key: str


@dataclass(frozen=True)
class FiredRule:
    id: str
    weight: int
    hard: bool
    reason_key: str


@dataclass(frozen=True)
class EngineResult:
    verdict: Verdict
    score: int
    fired_rules: list[FiredRule] = field(default_factory=list)
    evidence: list[TrustEvidence] = field(default_factory=list)
    checked: list[str] = field(default_factory=list)


_RULES_CACHE: dict[Path, tuple[int, tuple[RuleDef, ...]]] = {}


def load_rules(path: Path | None = None) -> tuple[RuleDef, ...]:
    """Load and validate rules.yaml, raising RuleConfigError on syntax or schema errors."""
    resolved = (path or _DEFAULT_RULES_PATH).resolve()
    mtime = resolved.stat().st_mtime_ns
    cached = _RULES_CACHE.get(resolved)
    if cached is not None and cached[0] == mtime:
        return cached[1]

    try:
        raw_text = resolved.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise RuleConfigError(f"Failed to parse rules file {resolved}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise RuleConfigError(f"Rules file {resolved} must contain a top-level `rules` list.")

    parsed_rules: list[RuleDef] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(data["rules"]):
        if not isinstance(item, dict):
            raise RuleConfigError(f"Rule #{idx} in {resolved} must be a mapping.")
        rule_id = item.get("id")
        when = item.get("when")
        weight = item.get("weight")
        reason_key = item.get("reason_key")
        hard = bool(item.get("hard", False))
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise RuleConfigError(f"Rule #{idx} is missing a string `id`.")
        if rule_id in seen_ids:
            raise RuleConfigError(f"Duplicate rule id `{rule_id}` in {resolved}.")
        if not isinstance(when, str) or not when.strip():
            raise RuleConfigError(f"Rule `{rule_id}` is missing a string `when` expression.")
        if not isinstance(weight, int) or isinstance(weight, bool):
            raise RuleConfigError(f"Rule `{rule_id}` weight must be an integer.")
        if not isinstance(reason_key, str) or not reason_key.strip():
            raise RuleConfigError(f"Rule `{rule_id}` is missing `reason_key`.")

        compiled = validate_expression(when.strip())
        seen_ids.add(rule_id)
        parsed_rules.append(
            RuleDef(
                id=rule_id.strip(),
                when=when.strip(),
                compiled=compiled,
                weight=weight,
                hard=hard,
                reason_key=reason_key.strip(),
            )
        )

    result = tuple(parsed_rules)
    _RULES_CACHE[resolved] = (mtime, result)
    return result


def deduplicate_evidence(items: Sequence[TrustEvidence]) -> list[TrustEvidence]:
    """Deduplicate evidence items deterministically while preserving order."""
    seen: set[tuple[str, str, str]] = set()
    out: list[TrustEvidence] = []
    for item in items:
        key = (item.rule_hint, item.kind, item.detail)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def evaluate_rules(
    evidence: Sequence[TrustEvidence],
    *,
    checked: Sequence[str] = (),
    has_enough_text: bool = True,
    rules: Sequence[RuleDef] | None = None,
    rules_path: Path | None = None,
    suspicious_threshold: int | None = None,
) -> EngineResult:
    """Evaluate deduplicated evidence through declarative rules to produce verdict and score."""
    threshold = (
        suspicious_threshold
        if suspicious_threshold is not None
        else get_settings().rule_threshold_suspicious
    )
    loaded_rules = rules if rules is not None else load_rules(path=rules_path)
    deduped = deduplicate_evidence(evidence)

    evidence_hints = frozenset(item.rule_hint for item in deduped)
    positive_count = sum(1 for item in deduped if item.weight_hint < 0)
    negative_count = sum(1 for item in deduped if item.weight_hint > 0)
    incomplete = "analysis_incomplete" in evidence_hints

    context: dict[str, object] = {
        "evidence_hints": evidence_hints,
        "positive_count": positive_count,
        "negative_count": negative_count,
        "signal_count": len(deduped),
        "incomplete": incomplete,
        "has_enough_text": has_enough_text,
        "has_claim": any(h.startswith("claim.") for h in evidence_hints),
        "has_threat": any(h.startswith("threat.") for h in evidence_hints),
        "has_ask": any(h.startswith("ask.") for h in evidence_hints),
        "has_lure": any(h.startswith("lure.") for h in evidence_hints),
    }

    fired: list[FiredRule] = []
    for rule in loaded_rules:
        try:
            matched = eval_rule_expression(rule.compiled, context)
        except UnknownRuleFieldError as exc:
            log.warning("engine.unknown_rule_field", rule_id=rule.id, error=str(exc))
            continue
        if matched:
            fired.append(
                FiredRule(
                    id=rule.id,
                    weight=rule.weight,
                    hard=rule.hard,
                    reason_key=rule.reason_key,
                )
            )

    fired.sort(key=lambda r: (-r.weight, r.id))

    any_hard = any(r.hard for r in fired)
    raw_score = sum(r.weight for r in fired)
    score = max(0, min(100, raw_score))
    if any_hard and score < threshold:
        score = max(score, threshold)

    if any_hard or score >= threshold:
        verdict = Verdict.SUSPICIOUS
    elif incomplete or not has_enough_text:
        verdict = Verdict.INCONCLUSIVE
    else:
        verdict = Verdict.NO_STRONG_EVIDENCE

    checked_list = list(dict.fromkeys([*checked, "rules_engine"]))

    return EngineResult(
        verdict=verdict,
        score=score,
        fired_rules=fired,
        evidence=deduped,
        checked=checked_list,
    )
