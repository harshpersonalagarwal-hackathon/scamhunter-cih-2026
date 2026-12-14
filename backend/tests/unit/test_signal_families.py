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


@pytest.mark.parametrize(
    "text",
    [
        # 1. English QR scan to receive refund
        "Please scan the QR code below to receive your pending Rs 3,200 refund.",
        # 2. English UPI PIN to get cashback
        "Enter your UPI PIN on the payment screen to get Rs 1,500 cashback directly.",
        # 3. English claim prize via QR/PIN
        "Approve the collect request and put your PIN to claim lottery prize.",
        # 4. Hindi Devanagari QR scan for refund
        "अपना रिफंड प्राप्त करने के लिए कृपया यह क्यूआर कोड स्कैन करें और पिन डालें।",
        # 5. Hindi Devanagari cashback via PIN
        "कैशबैक पाने के लिए यूपीआई पिन दर्ज करें तुरंत पैसे आ जाएंगे।",
        # 6. Hinglish scan/PIN to receive money
        "Bhai paise paane ke liye ye QR scan karke apna upi pin dalo, cashback milega.",
        # 7. Marathi Devanagari scan QR for refund / prize
        "परतावा मिळवण्यासाठी हा क्यूआर कोड स्कॅन करा आणि यूपीआय पिन टाका.",
        # 8. Marathi prize claim via PIN
        "बक्षीस रक्कम खात्यात येण्यासाठी कृपया पिन टाका आणि स्वीकार करा.",
    ],
)
def test_ask_receive_trap_catches_varied_multilingual_traps(text: str) -> None:
    assert "ask.receive_trap" in _hints(text), f"Missed ask.receive_trap on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. Legitimate merchant payment QR
        "Scan this QR code at the counter to pay Rs 240 for your coffee.",
        # 2. Cashback credit confirmation (no QR/PIN prompt)
        "Congratulations! Cashback of Rs 50 has been credited to your wallet.",
        # 3. Refund status SMS (no QR/PIN prompt)
        "Your refund of Rs 899 has been initiated and will reflect in 3 business days.",
        # 4. Merchant receipt note with "get bill"
        "Scan QR to pay merchant and get your printed GST bill at desk 2.",
        # 5. Genuine Marathi bill payment instruction
        "तुमचा यूपीआय पिन टाकून वीज बिल वेळेवर भरा.",
    ],
)
def test_ask_receive_trap_ignores_normal_qr_and_refund_sms(text: str) -> None:
    assert "ask.receive_trap" not in _hints(text), f"False alarm ask.receive_trap on: {text}"
