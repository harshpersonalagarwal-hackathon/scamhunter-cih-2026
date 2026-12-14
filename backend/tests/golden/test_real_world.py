from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

from scamhunter.agents.qr import analyze_upi_payload
from scamhunter.api.schemas import Verdict
from scamhunter.engine.fuse import EngineResult, evaluate_rules
from scamhunter.trust.runner import run_trust_checks

_CASES_PATH = Path(__file__).with_name("real_world_cases.yaml")


@dataclass(frozen=True)
class RealWorldCase:
    case_id: str
    case_set: str
    lang: str
    expected: str
    text: str


def _load_cases() -> list[RealWorldCase]:
    raw = yaml.safe_load(_CASES_PATH.read_text(encoding="utf-8"))
    out: list[RealWorldCase] = []
    for item in raw.get("cases", []):
        out.append(
            RealWorldCase(
                case_id=str(item["id"]),
                case_set=str(item["set"]),
                lang=str(item["lang"]),
                expected=str(item["expected"]),
                text=str(item["text"]),
            )
        )
    return out


_ALL_CASES = _load_cases()
_SET_A_CASES = [c for c in _ALL_CASES if c.case_set == "A"]
_SET_B_CASES = [c for c in _ALL_CASES if c.case_set == "B"]
_EXPECTED_MAP = {
    "S": Verdict.SUSPICIOUS,
    "N": Verdict.NO_STRONG_EVIDENCE,
}


def _evaluate_text(text: str) -> EngineResult:
    trust_res = run_trust_checks(text)
    evidences = list(trust_res.evidence)
    for url in trust_res.urls_checked:
        if url.lower().startswith("upi://"):
            evidences.extend(analyze_upi_payload(url, context_text=text))
    return evaluate_rules(evidences)


@pytest.mark.parametrize("case", _SET_A_CASES, ids=[c.case_id for c in _SET_A_CASES])
def test_set_a_real_world_cases(case: RealWorldCase) -> None:
    res = _evaluate_text(case.text)
    expected_verdict = _EXPECTED_MAP[case.expected]
    assert res.verdict == expected_verdict, (
        f"{case.case_id} ({case.lang}) expected {expected_verdict.value}, got {res.verdict.value} "
        f"(score={res.score}, fired={[r.id for r in res.fired_rules]}, "
        f"hints={[e.rule_hint for e in res.evidence]})"
    )


def test_a27_kyc_pan_unofficial_link_regression() -> None:
    case = next(c for c in _SET_A_CASES if c.case_id == "a27")
    res = _evaluate_text(case.text)
    fired_ids = {r.id for r in res.fired_rules}
    hints = {e.rule_hint for e in res.evidence}

    assert res.verdict == Verdict.SUSPICIOUS
    assert res.score >= 80
    assert "url.sensitive_keywords" in fired_ids
    assert "channel.anomaly" in hints
    assert {
        "rule.claim_plus_ask",
        "rule.threat_plus_ask",
        "rule.ask_plus_channel_anomaly",
    } <= fired_ids
    assert "claim.bank_wallet" in hints
    assert "threat.consequence" in hints
    assert "threat.urgency" in hints
    assert "ask.click" in hints


@pytest.mark.parametrize("case", _SET_B_CASES, ids=[c.case_id for c in _SET_B_CASES])
def test_set_b_holdout_real_world_cases(case: RealWorldCase) -> None:
    res = _evaluate_text(case.text)
    expected_verdict = _EXPECTED_MAP[case.expected]
    assert res.verdict == expected_verdict, (
        f"Holdout {case.case_id} ({case.lang}) expected {expected_verdict.value}, "
        f"got {res.verdict.value} (score={res.score}, "
        f"fired={[r.id for r in res.fired_rules]}, "
        f"hints={[e.rule_hint for e in res.evidence]})"
    )
