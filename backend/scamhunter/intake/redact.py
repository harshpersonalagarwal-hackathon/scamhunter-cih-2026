import re
from dataclasses import dataclass

_PLACEHOLDER_RE = re.compile(r"\[(?:OTP|PHONE|AADHAAR|UTR|PAN|CARD|UPI|EMAIL)_\d+\]")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_UPI_RE = re.compile(r"(?<![\w/])([A-Za-z0-9._-]{2,}@[A-Za-z][A-Za-z0-9]{2,})(?![.\w])")
_PAN_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])")
_OTP_RE = re.compile(
    r"(?i)(\b(?:otp|pin|passcode)\b|ओटीपी|पिन)([^\d\u0966-\u096f]{0,20})([0-9\u0966-\u096f]{4,8})"
)
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_TWELVE_DIGITS_RE = re.compile(r"(?<!\d)(\d{4}[ -]?\d{4}[ -]?\d{4})(?!\d)")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+91[\s-]?([6-9]\d{4}[\s-]?\d{5})|(?:\+91[\s-]?|0)?([6-9]\d{9}))(?!\d)"
)
_UTR_CONTEXT_RE = re.compile(r"(?i)\b(?:utr|ref|reference|rrn|txn|transaction)\b|यूटीआर")

_DEVANAGARI_DIGITS = str.maketrans("०१२३४५६७८९", "0123456789")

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


@dataclass(frozen=True)
class RedactSpan:
    kind: str
    token: str
    start: int
    end: int


def verhoeff_valid(digits: str) -> bool:
    if len(digits) != 12 or not digits.isdigit() or digits[0] in ("0", "1"):
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


class _TokenAssigner:
    def __init__(self) -> None:
        self._tables: dict[str, dict[str, str]] = {}

    def token(self, kind: str, canonical: str) -> str:
        table = self._tables.setdefault(kind, {})
        existing = table.get(canonical)
        if existing is not None:
            return existing
        tok = f"[{kind.upper()}_{len(table) + 1}]"
        table[canonical] = tok
        return tok


def _sub_email_if_not_url(
    segment: str,
    match: re.Match[str],
    assigner: _TokenAssigner,
    spans: list[RedactSpan],
) -> str:
    # Preserve HTTP/HTTPS authority userinfo like `http://user@example.test` for URL checks.
    prefix_tok = segment[: match.start()].rsplit(None, 1)[-1] if match.start() > 0 else ""
    if "://" in prefix_tok:
        return match.group(0)
    raw = match.group(0)
    tok = assigner.token("email", raw.lower())
    spans.append(RedactSpan("email", tok, match.start(), match.end()))
    return tok


def _redact_segment(segment: str, assigner: _TokenAssigner, spans: list[RedactSpan]) -> str:
    out = _EMAIL_RE.sub(lambda m: _sub_email_if_not_url(segment, m, assigner, spans), segment)

    def _sub_upi(match: re.Match[str]) -> str:
        raw = match.group(1)
        tok = assigner.token("upi", raw.lower())
        spans.append(RedactSpan("upi", tok, match.start(1), match.end(1)))
        return tok

    out = _UPI_RE.sub(_sub_upi, out)

    def _sub_pan(match: re.Match[str]) -> str:
        raw = match.group(0)
        tok = assigner.token("pan", raw)
        spans.append(RedactSpan("pan", tok, match.start(), match.end()))
        return tok

    out = _PAN_RE.sub(_sub_pan, out)

    def _sub_otp(match: re.Match[str]) -> str:
        digits = match.group(3).translate(_DEVANAGARI_DIGITS)
        tok = assigner.token("otp", digits)
        spans.append(RedactSpan("otp", tok, match.start(3), match.end(3)))
        return f"{match.group(1)}{match.group(2)}{tok}"

    out = _OTP_RE.sub(_sub_otp, out)

    def _sub_card(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if not luhn_valid(digits):
            return raw
        tok = assigner.token("card", digits)
        spans.append(RedactSpan("card", tok, match.start(), match.end()))
        return tok

    out = _CARD_RE.sub(_sub_card, out)

    def _sub_twelve(match: re.Match[str]) -> str:
        raw = match.group(1)
        digits = re.sub(r"[ -]", "", raw)
        if len(digits) != 12:
            return raw
        if verhoeff_valid(digits):
            tok = assigner.token("aadhaar", digits)
            spans.append(RedactSpan("aadhaar", tok, match.start(1), match.end(1)))
            return tok
        prefix_window = out[max(0, match.start(1) - 24) : match.start(1)]
        if _UTR_CONTEXT_RE.search(prefix_window):
            tok = assigner.token("utr", digits)
            spans.append(RedactSpan("utr", tok, match.start(1), match.end(1)))
            return tok
        return raw

    out = _TWELVE_DIGITS_RE.sub(_sub_twelve, out)

    def _sub_phone(match: re.Match[str]) -> str:
        raw_digits = match.group(1) or match.group(2)
        digits = re.sub(r"[\s-]", "", raw_digits)
        tok = assigner.token("phone", digits)
        spans.append(RedactSpan("phone", tok, match.start(), match.end()))
        return tok

    out = _PHONE_RE.sub(_sub_phone, out)
    return out


def redact(text: str) -> tuple[str, list[RedactSpan]]:
    """Mask OTP, phone, Aadhaar, UTR, PAN, card, UPI, and email tokens deterministically."""
    if not text:
        return text, []

    assigner = _TokenAssigner()
    spans: list[RedactSpan] = []

    parts: list[str] = []
    cursor = 0
    for placeholder in _PLACEHOLDER_RE.finditer(text):
        if placeholder.start() > cursor:
            parts.append(_redact_segment(text[cursor : placeholder.start()], assigner, spans))
        parts.append(placeholder.group(0))
        cursor = placeholder.end()
    if cursor < len(text):
        parts.append(_redact_segment(text[cursor:], assigner, spans))

    return "".join(parts), spans


redact_text = redact
