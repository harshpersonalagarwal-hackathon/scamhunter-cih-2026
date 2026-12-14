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


@pytest.mark.parametrize(
    "text",
    [
        # 1. Hinglish bijli + kat di jayegi + aaj raat + call officer
        (
            "Dear consumer, aapki bijli connection aaj raat 9:30 pm ko kat di jayegi. "
            "Turant officer 9000000011 ko call karo."
        ),
        # 2. Hinglish light + band + whatsapp number
        (
            "Aapka ghar ka light connection aaj raat band kar diya jayega, bill update nahi hai. "
            "Officer 9000000012 pe WhatsApp karein."
        ),
        # 3. Hinglish kaat + jayegi spelling variant + bnd
        (
            "Aaj rat bijlee ka meter bnd ho jaega aur line kaat di jaegi. "
            "Contact helpline 9000000013."
        ),
        # 4. English electricity disconnection + officer mobile
        (
            "Electricity power will be disconnected tonight at 9:30 pm due to unpaid bill. "
            "Call officer 9000000014."
        ),
        # 5. English gas connection stopped + call
        (
            "Your piped gas connection will be stopped today unless KYC updated. "
            "Call gas office 9000000015 urgently."
        ),
        # 6. English telecom SIM deactivation + call
        (
            "Airtel alert: your SIM will be deactivated within 2 hours for incomplete e-KYC. "
            "Contact 9000000016 immediately."
        ),
        # 7. Hindi Devanagari utility threat
        "आपका बिजली कनेक्शन आज रात काट दिया जाएगा। तुरंत अधिकारी से 9000000017 पर संपर्क करें।",
        # 8. Marathi Devanagari utility threat
        "तुमचे वीज कनेक्शन आज रात्री खंडित केले जाईल. तात्काळ 9000000018 वर संपर्क साधा.",
    ],
)
def test_utility_threat_families_catch_hinglish_en_hi_mr(text: str) -> None:
    hints = _hints(text)
    assert "claim.utility_telecom" in hints, f"Missed claim.utility_telecom on: {text}"
    assert "threat.consequence" in hints, f"Missed threat.consequence on: {text}"
    assert "ask.call" in hints, f"Missed ask.call on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. BESCOM scheduled line maintenance notice
        (
            "BESCOM maintenance notice: power supply in Sector 4 will be off tomorrow "
            "10am to 1pm for line work."
        ),
        # 2. Society generator/light maintenance notice
        "Society notice: building light will remain off from 2pm to 4pm today for maintenance.",
        # 3. Genuine Mahadiscom bill SMS
        (
            "Your Mahadiscom electricity bill of Rs 1,240 for Dec is generated. "
            "Pay by 28-12 at https://www.mahadiscom.in"
        ),
        # 4. Genuine telecom recharge confirmation
        "Dear customer, your Airtel recharge of Rs 299 is successful. Validity 28 days.",
        # 5. Normal friend chat about power cut
        "Yaar aaj light chali gayi hai 10 minute se, inverter chal raha hai.",
        # 6. Genuine Marathi prepaid/meter reading confirmation
        "तुमचे या महिन्याचे वीज बिल 850 रुपये आले आहे. धन्यवाद.",
    ],
)
def test_utility_lookalike_maintenance_and_bills_do_not_trigger_threat_plus_call(
    text: str,
) -> None:
    hints = _hints(text)
    assert not ({"threat.consequence", "ask.call"} <= hints), f"False alarm pair on: {text}"
    assert "ask.call" not in hints, f"Unexpected ask.call on: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. English money-back mistake to UPI
        "Sorry I sent Rs 5,000 to you by mistake, please return it to return99@okaxis urgently.",
        # 2. English accidentally transferred, send back to number
        "Hi I accidentally transferred Rs 2,500 to your number, kindly send back on 9000000020.",
        # 3. Hinglish galti se transfer, wapas bhejo
        (
            "Bhai galti se 4000 aapke account me transfer ho gaya hai, "
            "please is UPI pe wapas bhejo loan@paytm."
        ),
        # 4. Hinglish mistake refund without @ handle ("is number pe")
        "Sir galatise aapke phone pe 3000 bhej diya, turant is number 9000000021 pe wapis bhejo.",
        # 5. Hindi Devanagari mistake return trick
        "गलती से आपके खाते में 5000 रुपये ट्रांसफर हो गए हैं, कृपया इस नंबर 9000000022 पर वापस भेजें।",
        # 6. Marathi Devanagari mistake return trick
        "चुकून तुमच्या खात्यावर 2000 रुपये पाठवले आहेत, कृपया या यूपीआय आयडीवर परत पाठवा test@ybl.",
        # 7. Processing / customs / tax fee ask
        "Your parcel is held at customs; pay Rs 49 clearance fee immediately to avoid seizure.",
        # 8. Safe account verification transfer ask
        "Transfer your savings to the RBI verification account now for safety check.",
    ],
)
def test_ask_pay_and_money_back_catch_multilingual_tricks(text: str) -> None:
    hints = _hints(text)
    assert "ask.pay" in hints, f"Missed ask.pay on: {text}"
    if any(w in text.lower() for w in ("mistake", "accidentally", "galti", "गलती", "चुकून")):
        assert "channel.anomaly" in hints, f"Missed channel.anomaly on money-back: {text}"


@pytest.mark.parametrize(
    "text",
    [
        # 1. Salary credit SMS
        (
            "Salary of Rs 65,000 for Dec has been credited to your A/c XX4321. "
            "Available bal Rs 82,400."
        ),
        # 2. Genuine UPI debit alert
        (
            "Rs 2,500 debited from A/c XX1234 on 14-12-26 to VPA swiggy@icici. "
            "If not you, call helpline."
        ),
        # 3. Friend splitting dinner bill
        "Hey, dinner came to Rs 1200 total. Split Rs 600 on GPay whenever you get time!",
        # 4. Society maintenance reminder
        "Hi all, society maintenance of Rs 2,000 is due by 10th. Pay to the treasurer as usual.",
        # 5. Official utility bill
        "Your Mahadiscom bill of Rs 1,240 is due by 28-12. Pay at https://www.mahadiscom.in",
        # 6. Normal LIC reminder
        (
            "Reminder: your LIC premium of Rs 4,210 is due on 20 Dec. "
            "Pay via the LIC app or any branch."
        ),
        # 7. Hindi genuine package delivery
        "आपका पैकेज आज डिलीवर हो गया है। धन्यवाद, इंडिया पोस्ट।",
        # 8. Hindi salary credit
        "आपके खाते में 45000 रुपये वेतन जमा हो गया है। धन्यवाद।",
    ],
)
def test_ask_pay_ignores_salary_debits_bill_splits_and_maintenance(text: str) -> None:
    hints = _hints(text)
    assert "ask.pay" not in hints, f"False alarm ask.pay on: {text}"
    assert "channel.anomaly" not in hints, f"False alarm channel.anomaly on: {text}"
