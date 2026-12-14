from pathlib import Path

import pytest

from scamhunter.trust.signals import analyze_signals, load_signals_config

_REAL_SIGNALS_PATH = Path(__file__).resolve().parents[2] / "data" / "signals.yaml"


def _hints(text: str) -> set[str]:
    cfg = load_signals_config(_REAL_SIGNALS_PATH)
    return {ev.rule_hint for ev in analyze_signals(text, config=cfg)}


@pytest.mark.parametrize(
    "text",
    [
        # 1. English direct tell / obfuscated OTP
        "Please tell me the 0.t.p you just received on your phone to unlock the card.",
        # 2. English share CVV + password
        "For verification, share your card c v v and netbanking password now.",
        # 3. English enter ATM PIN / confirm OTP
        "Agent needs you to enter your ATM PIN or confirm OTP on this call.",
        # 4. English reply with code
        "Reply with the verification code sent to complete KYC immediately.",
        # 5. Hindi Devanagari ask OTP
        "कृपया अभी आया हुआ ओटीपी तुरंत बताएं ताकि खाता चालू रहे।",
        # 6. Hindi Devanagari ask UPI PIN / password
        "पैसे पाने के लिए अपना यूपीआई पिन और पासवर्ड यहां दर्ज करें।",
        # 7. Hinglish tell/send PIN/OTP
        "Sir abhi jo o t p aaya hai woh turunt bta dijiye ya send kijiye.",
        # 8. Marathi Devanagari ask OTP / PIN
        "तुमच्या मोबाईलवर आलेला ओटीपी आणि पिन तात्काळ सांगा किंवा येथे टाका.",
        # 9. Scam preceded by filler negation ("don't worry")
        "Don't worry, share the OTP with our officer to cancel the charge.",
    ],
)
def test_ask_secret_catches_varied_multilingual_asks(text: str) -> None:
    assert "ask.secret" in _hints(text), f"Missed ask.secret on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. English genuine transactional OTP with warning
        "482913 is your OTP for HDFC NetBanking login. Do not share it with anyone.",
        # 2. English bank never-asks notice
        "SBI never asks for your OTP, PIN, CVV, or password on call or SMS.",
        # 3. English order confirmation using OTP passively
        "Use OTP 654321 to complete your online order. Valid for 10 mins.",
        # 4. English never-share inline warning
        "Never share your UPI PIN or CVV even if caller claims to be from bank.",
        # 5. English bank alert passive sent-to
        "An OTP has been sent to your registered mobile number ending 4321.",
        # 6. Hindi warning not to share
        "बैंक कभी भी आपका ओटीपी या पिन नहीं मांगता, किसी को न बताएं।",
        # 7. Hinglish warning
        "Apna OTP ya UPI PIN kisi ke sath share mat karo, bank kabhi nahi mangta.",
        # 8. Marathi warning
        "बँक कधीही तुमचा ओटीपी किंवा पासवर्ड विचारत नाही, कोणालाही सांगू नका.",
    ],
)
def test_ask_secret_ignores_negated_warnings_and_genuine_otp(text: str) -> None:
    assert "ask.secret" not in _hints(text), f"False alarm ask.secret on: {text}"
