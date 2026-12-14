from pathlib import Path

from scamhunter.trust.signals import analyze_signals, load_signals_config


def test_window_gap_and_ordering_respects_max_gap_and_sentence(tmp_path: Path) -> None:
    cfg_path = tmp_path / "signals.yaml"
    cfg_path.write_text(
        """
spelling_map:
  turunt: turant
  bta: batao
families:
  - id: "ask.secret"
    title: "Asks for secret"
    weight: 65
    negation_guard: true
    windows:
      - a: ["share", "batao"]
        b: ["otp", "pin"]
        max_gap: 3
        ordered: false
        same_sentence: true
        not_near: ["sent to"]
        not_near_gap: 2
""",
        encoding="utf-8",
    )
    cfg = load_signals_config(cfg_path)

    # Within max_gap=3 -> matches (also normalizes bta -> batao and 0tp -> otp)
    evs_hit = analyze_signals("Please bta your 0tp now", config=cfg)
    assert [e.rule_hint for e in evs_hit] == ["ask.secret"]

    # Too far apart (> 3 tokens between share and otp) -> no match
    evs_far = analyze_signals("Please share one two three four five otp", config=cfg)
    assert evs_far == []

    # Across a sentence boundary when same_sentence=true -> no match
    evs_sent = analyze_signals("Please share details. Here is your otp.", config=cfg)
    assert evs_sent == []


def test_negation_guard_suppresses_warnings_without_blocking_next_sentence(tmp_path: Path) -> None:
    cfg_path = tmp_path / "signals.yaml"
    cfg_path.write_text(
        """
spelling_map: {}
families:
  - id: "ask.secret"
    title: "Asks for secret"
    weight: 65
    negation_guard: true
    windows:
      - a: ["share", "ask", "asks", "बताएं", "सांगा"]
        b: ["otp", "pin", "ओटीपी"]
        max_gap: 4
        ordered: false
        same_sentence: true
""",
        encoding="utf-8",
    )
    cfg = load_signals_config(cfg_path)

    for warning in (
        "Do not share your OTP with anyone.",
        "SBI never asks for your OTP or PIN.",
        "बैंक कभी भी आपका ओटीपी न बताएं किसी को।",
        "ओटीपी कधीही कोणासोबत शेअर सांगा करू नका.",
    ):
        assert analyze_signals(warning, config=cfg) == [], f"Should negate: {warning}"

    # A warning in sentence 1 must not suppress an actual ask in sentence 2.
    tricky = "Do not share with strangers. Share your OTP with our agent now."
    assert [e.rule_hint for e in analyze_signals(tricky, config=cfg)] == ["ask.secret"]


def test_ocr_noise_tolerance_only_applies_in_ocr_mode() -> None:
    noisy_ocr = (
        "Urgent: Your b1ock acc0unt is suspended. Ver1fy KYC now or pay rnoney charge today."
    )
    ocr_hints = {e.rule_hint for e in analyze_signals(noisy_ocr, ocr_mode=True)}
    assert "claim.bank_wallet" in ocr_hints
    assert "threat.consequence" in ocr_hints
    assert "ask.pay" in ocr_hints

    # Edit distance 1 (e.g. "bant" -> "bank", "bloked" -> "blocked") works ONLY when ocr_mode=True.
    typo_scam = "Your bant accout is bloked today. Pay verification charges."
    assert "threat.consequence" not in {
        e.rule_hint for e in analyze_signals(typo_scam, ocr_mode=False)
    }
    typo_ocr_hints = {e.rule_hint for e in analyze_signals(typo_scam, ocr_mode=True)}
    assert {"claim.bank_wallet", "threat.consequence", "ask.pay"} <= typo_ocr_hints

    # Common 4-letter stopwords must NOT false-trigger ask.pay even with ocr_mode=True.
    benign_ocr = "I sent 500 for dinner split. Back at bank branch tomorrow."
    assert "ask.pay" not in {e.rule_hint for e in analyze_signals(benign_ocr, ocr_mode=True)}
