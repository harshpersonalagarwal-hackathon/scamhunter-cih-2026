import re
from dataclasses import dataclass

_PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_OTP_RE = re.compile(r"(?i)(otp|pin|ओटीपी)([^\d]{0,16})(\d{4,8})")


@dataclass(frozen=True)
class RedactSpan:
    kind: str
    token: str
    start: int
    end: int


def redact_text(text: str) -> tuple[str, list[RedactSpan]]:
    """Apply baseline PII masking before persisting text; expanded in intake phase."""
    spans: list[RedactSpan] = []

    def _replace_otp(match: re.Match[str]) -> str:
        token = "[OTP_1]"
        spans.append(RedactSpan("otp", token, match.start(3), match.end(3)))
        return f"{match.group(1)}{match.group(2)}{token}"

    masked = _OTP_RE.sub(_replace_otp, text)
    masked = _PHONE_RE.sub("[PHONE_1]", masked)
    masked = _EMAIL_RE.sub("[EMAIL_1]", masked)
    return masked, spans
