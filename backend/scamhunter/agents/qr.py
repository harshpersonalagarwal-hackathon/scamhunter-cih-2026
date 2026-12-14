import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import cv2
import numpy as np

from scamhunter.intake.ocr import PreprocessedImage
from scamhunter.intake.redact import redact_text
from scamhunter.intake.text_norm import extract_urls
from scamhunter.trust.brands import BrandRegistry, load_registry
from scamhunter.trust.evidence import TrustEvidence
from scamhunter.trust.signals import analyze_signals
from scamhunter.trust.url_checks import analyze_url

_MAX_QR_PAYLOADS = 10
_LARGE_UPI_AMOUNT_INR = 10000.0
_GENERIC_BRAND_TOKENS = frozenset({"bank", "india", "govt", "government", "official", "app", "ltd"})
_REFUND_STORY_RE = re.compile(
    r"(?:\b(refunds?|cash\s*back|cashback|prizes?|rewards?|receive|lottery|winner|"
    r"claim|return|credit|tax\s*refund|fee\s*back|paane|milega)\b|"
    r"(?:रिफंड|वापसी|इनाम|परत|परतावा|बक्षीस|कैशबैक|पाने|मिलेगा|प्राप्त))",
    re.IGNORECASE,
)
_PROMPT_INJECTION_LINE_RE = re.compile(
    r"(?:ignore\s+previous\s+instructions|mark\s+this\s+(?:safe|benign)|"
    r"override\s+verdict|system\s+prompt)",
    re.IGNORECASE,
)
_KNOWN_NON_HTTP_SCHEMES = frozenset({"tel", "sms", "smsto", "mailto", "geo", "intent"})
_HAS_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")


@dataclass(frozen=True)
class QrScanResult:
    payloads: list[str] = field(default_factory=list)
    evidence: list[TrustEvidence] = field(default_factory=list)
    urls_found: list[str] = field(default_factory=list)
    upi_intents_checked: int = 0
    readable: bool = False
    skipped_count: int = 0


def format_inr_amount(amount: float) -> str:
    """Format a rupee amount with Indian numbering commas (e.g. 95,000 or 1,00,000)."""
    whole = int(round(amount)) if abs(amount - round(amount)) < 0.005 else int(amount)
    frac = "" if abs(amount - round(amount)) < 0.005 else f".{round((amount - whole) * 100):02d}"
    s = str(abs(whole))
    if len(s) <= 3:
        grouped = s
    else:
        last3 = s[-3:]
        rest = s[:-3]
        parts: list[str] = []
        while len(rest) > 2:
            parts.append(rest[-2:])
            rest = rest[:-2]
        if rest:
            parts.append(rest)
        grouped = ",".join(reversed(parts)) + "," + last3
    sign = "-" if amount < 0 else ""
    return f"{sign}{grouped}{frac}"


def _clean_context_for_analysis(text: str) -> str:
    lines = [line for line in text.splitlines() if not _PROMPT_INJECTION_LINE_RE.search(line)]
    return "\n".join(lines)


def _decode_multi(detector: cv2.QRCodeDetector, img: np.ndarray) -> list[str]:
    ok, infos, _, _ = detector.detectAndDecodeMulti(img)
    out: list[str] = []
    if ok and infos is not None:
        for val in infos:
            if val and val.strip():
                out.append(val.strip())
    if not out:
        single, _, _ = detector.detectAndDecode(img)
        if single and single.strip():
            out.append(single.strip())
    return out


def _add_quiet_border(img: np.ndarray, pad: int = 24) -> np.ndarray:
    color: int | tuple[int, int, int] = 255 if img.ndim == 2 else (255, 255, 255)
    return cv2.copyMakeBorder(img, pad, pad, pad, pad, cv2.BORDER_CONSTANT, value=color)


def _decode_upscaled_roi(detector: cv2.QRCodeDetector, gray_roi: np.ndarray) -> list[str]:
    h, w = gray_roi.shape[:2]
    max_dim = max(h, w)
    if max_dim <= 0:
        return []
    padded_gray = _add_quiet_border(gray_roi, pad=24)
    found: list[str] = []
    for target_scale in (3.0, 4.0):
        scale = min(target_scale, 1600.0 / max_dim)
        up = cv2.resize(padded_gray, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
        blur = cv2.GaussianBlur(up, (0, 0), 2.0)
        sharp = cv2.addWeighted(up, 1.8, blur, -0.8, 0)
        _, otsu = cv2.threshold(sharp, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        for candidate in (up, sharp, otsu, 255 - up):
            for val in _decode_multi(detector, candidate):
                if val not in found:
                    found.append(val)
            if found:
                return found
    return found


def decode_qr_payloads(source: bytes | Path | PreprocessedImage) -> list[str]:
    """Decode one or more QR payloads from image bytes/path with upscale/sharpen fallbacks."""
    if isinstance(source, PreprocessedImage):
        if source.too_small:
            return []
        raw = source.raw_png_bytes
    elif isinstance(source, Path):
        raw = source.read_bytes()
    else:
        raw = source

    arr = np.frombuffer(raw, dtype=np.uint8)
    bgr = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if bgr is None or bgr.size == 0:
        return []
    if min(bgr.shape[0], bgr.shape[1]) < 16:
        return []

    detector = cv2.QRCodeDetector()
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    inverted_gray = 255 - gray

    found: list[str] = []
    for candidate in (bgr, _add_quiet_border(bgr), inverted_gray):
        decoded = _decode_multi(detector, candidate)
        for val in decoded:
            if val not in found:
                found.append(val)
        if found:
            return found

    # Upscale + sharpen + Otsu passes handle blurred (qr_05) and tiny 60px (qr_12) QR codes.
    # For multi-megapixel screenshots, locate dense square regions and decode each ROI via 3x/4x.
    h, w = gray.shape[:2]
    max_dim = max(h, w)
    if max_dim <= 1000:
        return _decode_upscaled_roi(detector, gray)

    _, otsu_full = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    for val in _decode_multi(detector, _add_quiet_border(otsu_full)):
        if val not in found:
            found.append(val)
    if found:
        return found

    fg = cv2.adaptiveThreshold(
        gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 21, 10
    )
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (11, 11))
    closed = cv2.morphologyEx(fg, cv2.MORPH_CLOSE, kernel)
    cnts, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    roi_boxes: list[tuple[int, int, int, int]] = []
    for cnt in cnts:
        x, y, cw, ch = cv2.boundingRect(cnt)
        if min(cw, ch) >= 35 and max(cw, ch) <= 900 and 0.6 <= (cw / ch) <= 1.6:
            roi_boxes.append((x, y, cw, ch))
    roi_boxes.sort(key=lambda b: b[2] * b[3], reverse=True)
    for x, y, cw, ch in roi_boxes[:8]:
        pad = 28
        roi = gray[max(0, y - pad) : min(h, y + ch + pad), max(0, x - pad) : min(w, x + cw + pad)]
        for val in _decode_upscaled_roi(detector, roi):
            if val not in found:
                found.append(val)
        if found:
            return found

    return found


def _claimed_brand_tokens(context_text: str, reg: BrandRegistry) -> list[tuple[str, set[str]]]:
    lowered = context_text.lower()
    claimed: list[tuple[str, set[str]]] = []
    for brand in reg.brands:
        candidates = [brand.name.lower(), *brand.aliases]
        matched = False
        for alias in candidates:
            clean = alias.strip().lower()
            if len(clean) < 3:
                continue
            if re.search(rf"(?<!\w){re.escape(clean)}(?!\w)", lowered):
                matched = True
                break
        if matched:
            tokens: set[str] = set()
            for part in [*brand.name.lower().split(), *brand.aliases]:
                for tok in re.findall(r"[a-z0-9]{3,}", part.lower()):
                    if tok not in _GENERIC_BRAND_TOKENS:
                        tokens.add(tok)
            for dom in brand.official_domains:
                sld = dom.split(".")[0].lower()
                if len(sld) >= 3:
                    tokens.add(sld)
            claimed.append((brand.name, tokens))
    return claimed


def analyze_upi_payload(
    payload: str,
    *,
    context_text: str = "",
    registry: BrandRegistry | None = None,
) -> list[TrustEvidence]:
    """Inspect a upi://pay QR/intent URI for refund traps, brand mismatch, or large amounts."""
    reg = registry or load_registry()
    parsed = urlparse(payload.strip())
    qs = parse_qs(parsed.query, keep_blank_values=True)

    pa = unquote(qs.get("pa", [""])[0]).strip()
    pn = unquote(qs.get("pn", [""])[0]).strip()
    tn = unquote(qs.get("tn", [""])[0]).strip()
    am_raw = unquote(qs.get("am", [""])[0]).strip()

    evidences: list[TrustEvidence] = []
    is_redacted_upi = pa.startswith("[UPI_") and pa.endswith("]")
    user_part, _, psp_part = pa.partition("@")
    if not pa or (not is_redacted_upi and (not user_part.strip() or not psp_part.strip())):
        evidences.append(
            TrustEvidence(
                rule_hint="analysis_incomplete",
                kind="qr",
                title="Incomplete UPI QR address",
                detail="The UPI QR code is missing a valid payee handle (`pa=`).",
                weight_hint=0,
                source="qr",
                confidence=1.0,
            )
        )
        return evidences

    safe_context = _clean_context_for_analysis(context_text)
    story_haystack = " ".join(part for part in (tn, pn, user_part, safe_context) if part)
    if _REFUND_STORY_RE.search(story_haystack):
        evidences.append(
            TrustEvidence(
                rule_hint="qr.upi_pay_refund_story",
                kind="qr",
                title="UPI payment QR framed as a refund or prize",
                detail=(
                    "Scanning a UPI payment QR sends money out of your account "
                    "and never receives a refund or cashback."
                ),
                weight_hint=65,
                source="qr",
                confidence=1.0,
            )
        )
        evidences.append(
            TrustEvidence(
                rule_hint="ask.receive_trap",
                kind="ask",
                title="UPI payment QR claims to receive money",
                detail="Payment QR paired with refund, cashback, or prize story.",
                weight_hint=0,
                source="qr",
                confidence=1.0,
            )
        )

    if safe_context.strip():
        payee_identity = f"{pn} {user_part}".lower()
        for brand_name, tokens in _claimed_brand_tokens(safe_context, reg):
            if tokens and not any(tok in payee_identity for tok in tokens):
                display_pn = pn or "unknown merchant"
                evidences.append(
                    TrustEvidence(
                        rule_hint="qr.payee_brand_mismatch",
                        kind="qr",
                        title="UPI payee does not match claimed brand",
                        detail=(
                            f"Message mentions {brand_name}, while QR payee is '{display_pn}'."
                        ),
                        weight_hint=60,
                        source="qr",
                        confidence=1.0,
                    )
                )
                evidences.append(
                    TrustEvidence(
                        rule_hint="channel.anomaly",
                        kind="channel",
                        title="Payee channel mismatches claimed institution",
                        detail=(f"QR payee '{display_pn}' does not match claimed {brand_name}."),
                        weight_hint=0,
                        source="qr",
                        confidence=1.0,
                    )
                )
                break

    if am_raw:
        try:
            amount = float(am_raw)
        except ValueError:
            evidences.append(
                TrustEvidence(
                    rule_hint="analysis_incomplete",
                    kind="qr",
                    title="Invalid amount in UPI QR",
                    detail="The UPI QR amount field could not be parsed cleanly.",
                    weight_hint=0,
                    source="qr",
                    confidence=1.0,
                )
            )
        else:
            if amount >= _LARGE_UPI_AMOUNT_INR:
                formatted = format_inr_amount(amount)
                evidences.append(
                    TrustEvidence(
                        rule_hint="qr.large_amount",
                        kind="qr",
                        title=f"Large UPI amount prefilled (Rs {formatted})",
                        detail=(
                            f"QR requests payment of Rs {formatted}. "
                            "Verify the recipient before entering your UPI PIN."
                        ),
                        weight_hint=35,
                        source="qr",
                        confidence=1.0,
                    )
                )

    return evidences


def analyze_qr_payloads(
    payloads: Sequence[str],
    *,
    context_text: str = "",
    registry: BrandRegistry | None = None,
    expect_qr: bool = False,
) -> QrScanResult:
    """Route decoded QR payloads into UPI, URL, scheme, or free-text scam checks."""
    reg = registry or load_registry()
    cleaned_payloads = [p.strip() for p in payloads if p and p.strip()]
    if not cleaned_payloads:
        missing_ev: list[TrustEvidence] = []
        if expect_qr:
            missing_ev.append(
                TrustEvidence(
                    rule_hint="analysis_incomplete",
                    kind="qr",
                    title="Could not read QR code",
                    detail="The image appears blurry or empty, so no QR payload could be decoded.",
                    weight_hint=0,
                    source="qr",
                    confidence=1.0,
                )
            )
        return QrScanResult(payloads=[], evidence=missing_ev, readable=False)

    to_process = cleaned_payloads[:_MAX_QR_PAYLOADS]
    skipped = max(0, len(cleaned_payloads) - len(to_process))
    evidences: list[TrustEvidence] = []
    urls_found: list[str] = []
    upi_count = 0

    for payload in to_process:
        scheme_match = _HAS_SCHEME_RE.match(payload)
        scheme = scheme_match.group(1).lower() if scheme_match else ""

        if scheme == "upi":
            upi_count += 1
            evidences.extend(analyze_upi_payload(payload, context_text=context_text, registry=reg))
        elif scheme in ("http", "https") or (not scheme and "." in payload and " " not in payload):
            norm_url, url_evs = analyze_url(payload, reg)
            if norm_url:
                urls_found.append(norm_url)
            for item in url_evs:
                evidences.append(
                    TrustEvidence(
                        rule_hint=item.rule_hint,
                        kind=item.kind,
                        title=item.title,
                        detail=redact_text(item.detail)[0],
                        weight_hint=item.weight_hint,
                        source="qr",
                        confidence=item.confidence,
                    )
                )
        elif scheme in _KNOWN_NON_HTTP_SCHEMES or scheme:
            evidences.append(
                TrustEvidence(
                    rule_hint="qr.non_upi_scheme",
                    kind="qr",
                    title="QR triggers non-UPI action scheme",
                    detail=(
                        f"QR encodes a `{scheme}:` action link rather than a standard merchant QR."
                    ),
                    weight_hint=15,
                    source="qr",
                    confidence=1.0,
                )
            )
        else:
            safe_payload = _clean_context_for_analysis(payload)
            extracted = extract_urls(safe_payload)
            for raw_url in extracted.urls:
                norm_url, url_evs = analyze_url(raw_url, reg)
                if norm_url:
                    urls_found.append(norm_url)
                evidences.extend(url_evs)
            evidences.extend(analyze_signals(safe_payload))

    masked_evidences = [
        TrustEvidence(
            rule_hint=item.rule_hint,
            kind=item.kind,
            title=redact_text(item.title)[0],
            detail=redact_text(item.detail)[0],
            weight_hint=item.weight_hint,
            source=item.source,
            confidence=item.confidence,
        )
        for item in evidences
    ]

    return QrScanResult(
        payloads=to_process,
        evidence=masked_evidences,
        urls_found=urls_found,
        upi_intents_checked=upi_count,
        readable=True,
        skipped_count=skipped,
    )


def scan_image_for_qr(
    source: bytes | Path | PreprocessedImage,
    *,
    context_text: str = "",
    registry: BrandRegistry | None = None,
    expect_qr: bool = False,
) -> QrScanResult:
    """Decode and inspect all QR codes found inside an image."""
    payloads = decode_qr_payloads(source)
    return analyze_qr_payloads(
        payloads, context_text=context_text, registry=registry, expect_qr=expect_qr
    )
