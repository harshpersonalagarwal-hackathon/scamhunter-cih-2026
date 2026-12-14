import re
from pathlib import Path

from scamhunter.intake.text_norm import extract_urls
from scamhunter.trust.brands import BrandRegistry, load_registry
from scamhunter.trust.evidence import TrustEvidence, TrustResult
from scamhunter.trust.phrases import analyze_scam_phrases
from scamhunter.trust.trai import analyze_trai
from scamhunter.trust.url_checks import analyze_url

_INSTITUTION_ACTION_CLAIM_RE = re.compile(
    r"(?i)(?:\b(?:e-?kyc|re-?kyc|kyc|pan\s+(?:card|update|details?)|aadhaar\s+(?:update|link)|"
    r"bank\s+(?:account|details?)|net\s*banking|internet\s*banking|debit\s*card|credit\s*card|"
    r"income\s+tax|tax\s+refund|reward\s+points?|e-?challan|challan|kyc/pan)\b|"
    r"केवाईसी|केवायसी|पॅन|बँक\s*खाते|खाता|ई-चालान|वीज)"
)


def run_trust_checks(
    text: str,
    *,
    registry: BrandRegistry | None = None,
    brands_path: Path | None = None,
    phrases_path: Path | None = None,
) -> TrustResult:
    """Run all offline India trust checks (URLs, TRAI headers, scam phrases) on input text."""
    reg = registry or load_registry(path=brands_path)
    extracted = extract_urls(text)

    checked = ["url_lookalike", "trai_header", "scam_phrases", "domain_allowlist"]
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

    for ev in analyze_scam_phrases(text, path=phrases_path):
        _append_unique(ev)

    if urls_checked and _INSTITUTION_ACTION_CLAIM_RE.search(text):
        _append_unique(
            TrustEvidence(
                rule_hint="claim.bank_kyc_pan",
                kind="claim",
                title="Bank, KYC, PAN, or government action claim",
                detail=("Message claims a bank, KYC/PAN, tax, or utility action alongside a link."),
                weight_hint=0,
                source="trust",
                confidence=0.95,
            )
        )

    return TrustResult(
        evidence=evidences,
        checked=checked,
        urls_checked=urls_checked,
        skipped_urls=extracted.skipped_urls,
    )
