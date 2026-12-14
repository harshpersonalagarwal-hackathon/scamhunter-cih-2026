import re
from pathlib import Path

from scamhunter.intake.text_norm import (
    extract_urls,
    ocr_confusable_variants,
    tokenize_for_matching,
)
from scamhunter.trust.brands import BrandRegistry, load_registry
from scamhunter.trust.evidence import TrustEvidence, TrustResult
from scamhunter.trust.signals import analyze_signals
from scamhunter.trust.trai import analyze_trai
from scamhunter.trust.url_checks import analyze_url

_WEB_CTA_TOKENS = frozenset(
    {
        "verify",
        "update",
        "submit",
        "redeem",
        "reactivate",
        "activate",
        "click",
        "open",
        "complete",
        "clear",
        "claim",
        "login",
        "क्लिक",
        "अपडेट",
        "तपासा",
        "उघडा",
        "खोलें",
    }
)

_PERSONAL_UPI_RE = re.compile(
    r"(?<![a-z0-9.])(?:[a-z0-9._-]+@(?:okaxis|okicici|oksbi|okhdfcbank|paytm|ybl|ibl|"
    r"axl|upi|fbl|apl|rapl|pingpay|icici|sbi|axisbank|fixtureupi)|upi[_ ]?\d+)\b",
    re.IGNORECASE,
)


def run_trust_checks(
    text: str,
    *,
    registry: BrandRegistry | None = None,
    brands_path: Path | None = None,
    signals_path: Path | None = None,
    ocr_mode: bool = False,
) -> TrustResult:
    """Run offline India trust checks (URLs, TRAI headers, Engine v2 signal families)."""
    reg = registry or load_registry(path=brands_path)
    extracted = extract_urls(text)

    checked = ["url_lookalike", "trai_header", "signal_families", "domain_allowlist"]
    seen_dedupe: set[tuple[str, str]] = set()
    evidences: list[TrustEvidence] = []

    def _append_unique(item: TrustEvidence) -> None:
        key = (item.rule_hint, item.detail)
        if key not in seen_dedupe:
            seen_dedupe.add(key)
            evidences.append(item)

    urls_checked: list[str] = []
    seen_urls: set[str] = set()
    for raw_url in extracted.urls:
        norm_url, url_evs = analyze_url(raw_url, reg)
        key_url = norm_url or raw_url
        if key_url not in seen_urls:
            seen_urls.add(key_url)
            urls_checked.append(key_url)
        for ev in url_evs:
            _append_unique(ev)

    if extracted.defanged_count > 0:
        _append_unique(
            TrustEvidence(
                rule_hint="url.defanged",
                kind="url",
                title="Defanged URL detected",
                detail="Input used masked link formatting such as `hxxp://` or `[.]`.",
                weight_hint=25,
                source="trust",
                confidence=1.0,
            )
        )
    if extracted.spaced_count > 0:
        _append_unique(
            TrustEvidence(
                rule_hint="url.spaced_dots",
                kind="url",
                title="Spaced dots used in URL host",
                detail="Input inserted spaces around dots in a link host.",
                weight_hint=25,
                source="trust",
                confidence=1.0,
            )
        )

    if extracted.skipped_urls:
        _append_unique(
            TrustEvidence(
                rule_hint="url.too_many_skipped",
                kind="url",
                title="Extra links were not checked",
                detail=(
                    f"Analyzed the first {len(extracted.urls)} links; "
                    f"{len(extracted.skipped_urls)} remaining link(s) skipped as not checked."
                ),
                weight_hint=10,
                source="trust",
                confidence=1.0,
            )
        )

    for ev in analyze_trai(text, reg):
        _append_unique(ev)
        if ev.rule_hint in ("trai.mobile_bank_sender", "trai.govt_wrong_suffix"):
            _append_unique(
                TrustEvidence(
                    rule_hint="channel.anomaly",
                    kind="channel",
                    title="Official claim sent through an unverified phone or SMS channel",
                    detail=ev.detail,
                    weight_hint=0,
                    source="trust",
                    confidence=0.95,
                )
            )

    for ev in analyze_signals(text, path=signals_path, ocr_mode=ocr_mode):
        _append_unique(ev)

    hints_now = {ev.rule_hint for ev in evidences}
    raw_tokens = {tok.text for tok in tokenize_for_matching(text).tokens}
    norm_tokens = set(raw_tokens)
    if ocr_mode:
        for tok_str in raw_tokens:
            norm_tokens.update(ocr_confusable_variants(tok_str))

    if "url.unofficial_link" in hints_now and "ask.click" not in hints_now:
        cta_hits = sorted(norm_tokens & _WEB_CTA_TOKENS)
        if cta_hits:
            _append_unique(
                TrustEvidence(
                    rule_hint="ask.click",
                    kind="ask",
                    title="Asks you to act on an unofficial link",
                    detail=f"Unofficial URL paired with action prompt: {', '.join(cta_hits[:3])}.",
                    weight_hint=20,
                    source="trust",
                    confidence=0.9,
                )
            )

    if (
        "claim.family" in hints_now
        and "channel.anomaly" not in hints_now
        and _PERSONAL_UPI_RE.search(text)
    ):
        _append_unique(
            TrustEvidence(
                rule_hint="channel.anomaly",
                kind="channel",
                title="Emergency or family request includes a personal UPI handle",
                detail="Message includes a personal UPI handle alongside a family/emergency claim.",
                weight_hint=25,
                source="trust",
                confidence=0.9,
            )
        )

    return TrustResult(
        evidence=evidences,
        checked=checked,
        urls_checked=urls_checked,
        skipped_urls=extracted.skipped_urls,
    )
