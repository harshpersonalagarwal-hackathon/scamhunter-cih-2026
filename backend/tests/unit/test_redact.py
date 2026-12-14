from hypothesis import given, settings
from hypothesis import strategies as st

from scamhunter.intake.redact import luhn_valid, redact_text, verhoeff_valid

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def _make_verhoeff_aadhaar(prefix11: str) -> str:
    c = 0
    for idx, ch in enumerate(reversed(prefix11), start=1):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return f"{prefix11}{_VERHOEFF_INV[c]}"


def _make_luhn_card(prefix15: str) -> str:
    total = 0
    for idx, ch in enumerate(reversed(prefix15), start=1):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    check = (10 - (total % 10)) % 10
    return f"{prefix15}{check}"


def test_mask_english_otp__red_01() -> None:
    masked, spans = redact_text("Your OTP is 482913. Do not share.")
    assert masked == "Your OTP is [OTP_1]. Do not share."
    assert len(spans) == 1
    assert spans[0].kind == "otp"


def test_mask_hindi_otp__red_02() -> None:
    masked, spans = redact_text("आपका ओटीपी 4829 है")
    assert masked == "आपका ओटीपी [OTP_1] है"
    assert len(spans) == 1
    assert spans[0].kind == "otp"


def test_mask_indian_mobile__red_03() -> None:
    masked, _ = redact_text("Call +91 9810000001 or +91 98100 00002 now")
    assert masked == "Call [PHONE_1] or [PHONE_2] now"


def test_non_mobile_10_digits_not_masked__red_04() -> None:
    masked, spans = redact_text("Reference ticket 1234567890 logged today")
    assert masked == "Reference ticket 1234567890 logged today"
    assert spans == []


def test_verhoeff_valid_aadhaar_masked__red_05() -> None:
    aadhaar = _make_verhoeff_aadhaar("23456789012")
    assert verhoeff_valid(aadhaar) is True
    spaced = f"{aadhaar[:4]} {aadhaar[4:8]} {aadhaar[8:]}"
    masked, spans = redact_text(f"Send Aadhaar {spaced} now")
    assert masked == "Send Aadhaar [AADHAAR_1] now"
    assert spans[0].kind == "aadhaar"


def test_twelve_digits_failing_verhoeff_near_utr_masked_utr__red_06() -> None:
    bad_verhoeff = "987654321000"
    if verhoeff_valid(bad_verhoeff):
        bad_verhoeff = "987654321001"
    masked, spans = redact_text(f"Payment UTR {bad_verhoeff} received")
    assert masked == "Payment UTR [UTR_1] received"
    assert spans[0].kind == "utr"


def test_pan_masked__red_07() -> None:
    masked, _ = redact_text("Submit PAN ABCDE1234F immediately")
    assert masked == "Submit PAN [PAN_1] immediately"


def test_luhn_valid_card_masked__red_08() -> None:
    card = _make_luhn_card("400000000000000")
    assert luhn_valid(card) is True
    grouped = f"{card[:4]} {card[4:8]} {card[8:12]} {card[12:]}"
    masked, spans = redact_text(f"Card {grouped} blocked")
    assert masked == "Card [CARD_1] blocked"
    assert spans[0].kind == "card"


def test_luhn_invalid_card_not_masked__red_09() -> None:
    bad_card = "4000 0000 0000 0001"
    assert luhn_valid(bad_card.replace(" ", "")) is False
    masked, _ = redact_text(f"Number {bad_card} printed")
    assert "[CARD_1]" not in masked


def test_upi_id_masked__red_10() -> None:
    masked, _ = redact_text("Pay to support@okfixture now")
    assert masked == "Pay to [UPI_1] now"


def test_email_masked__red_11() -> None:
    masked, _ = redact_text("Mail helpdesk@fixturebank.example for KYC")
    assert masked == "Mail [EMAIL_1] for KYC"


def test_same_phone_masked_with_same_token__red_12() -> None:
    masked, _ = redact_text("Call +91 9810000001 or 9810000001 again")
    assert masked == "Call [PHONE_1] or [PHONE_1] again"


@settings(max_examples=500, deadline=None)
@given(text=st.text())
def test_redaction_is_idempotent__red_13(text: str) -> None:
    once, _ = redact_text(text)
    twice, spans_twice = redact_text(once)
    assert twice == once
    assert spans_twice == []


@settings(max_examples=2000, deadline=None)
@given(text=st.text())
def test_redaction_never_raises_on_random_unicode__red_14(text: str) -> None:
    masked, _ = redact_text(text)
    assert isinstance(masked, str)
