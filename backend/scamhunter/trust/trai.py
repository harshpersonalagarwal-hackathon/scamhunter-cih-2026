import re
from dataclasses import dataclass

from scamhunter.trust.brands import BrandRegistry
from scamhunter.trust.evidence import TrustEvidence

_TRAI_SUFFIXED_RE = re.compile(
    r"(?<![A-Za-z0-9-])([A-Za-z]{2})-([A-Za-z0-9]{4,10})-([STGPstgp])(?![A-Za-z0-9-])"
)
_TRAI_UPPER_NO_SUFFIX_RE = re.compile(
    r"(?<![A-Za-z0-9-])([A-Z]{2})-([A-Z0-9]{4,10})(?![A-Za-z0-9-])"
)
_MALFORMED_TRAI_RE = re.compile(r"(?:^|\s)([A-Z]{2})-(?:\s|$|:)")
_MOBILE_SENDER_RE = re.compile(
    r"(?:^\s*|\b(?:from|sender|call|contact|whatsapp|helpline|officer|office|dial)\s*(?:on|at|:|-)?\s+)"
    r"(?:\+91[\s-]?)?([6-9]\d{9}|\[PHONE_\d+\])(?:\s*:|\s*-|\s+|$)"
    r"|(?:\+91[\s-]?)?(?:[6-9]\d{9}|\[PHONE_\d+\])\s*(?:पर|वर)\s*(?:संपर्क|कॉल|बात)"
    r"|(?:अधिकारी|कस्टमर\s*केयर|हेल्पलाइन|संपर्क)\s*(?:से|वर|पर)?\s*(?:\+91[\s-]?)?(?:[6-9]\d{9}|\[PHONE_\d+\])",
    re.MULTILINE | re.IGNORECASE,
)

_GOVT_CLAIMS_RE = re.compile(
    r"(?i)\b(?:rto|e-?challan|challan|police|cbi|income\s+tax|tax|cyber\s+cell|"
    r"crime\s+branch|narcotics|enforcement|trai|telecom|uidai|aadhaar|govt|"
    r"government|customs|court|warrant)\b"
    r"|चालान|आरटीओ|सीबीआई|पुलिस|गिरफ्तारी|साइबर\s+सेल"
)
_BANK_CLAIMS_RE = re.compile(
    r"(?i)\b(?:kyc|account\s+blocked|account\s+suspended|credit\s+card|debit\s+card|"
    r"upi|bank|electricity|gas\s+connection|gas\s+office|loan)\b"
    r"|केवाईसी|केवायसी|खाता|बैंक|वीज|बिजली"
)
_KYC_EXPIRE_RE = re.compile(
    r"(?i)\b(?:kyc|update|verify|blocked|suspended|expire)\b|केवाईसी|केवायसी|बंद"
)


@dataclass(frozen=True)
class TraiHeader:
    raw: str
    circle: str
    sender_id: str
    suffix: str | None
    kind: str


def parse_trai_header(text: str) -> TraiHeader | None:
    """Parse DLT/TRAI SMS header such as VM-FXGOVT-G, vm-fxbank-s, AD-KAVACH, or malformed XX-."""
    match = _TRAI_SUFFIXED_RE.search(text)
    if match:
        suffix = match.group(3).upper()
        kind_map = {"S": "service", "T": "transactional", "P": "promotional", "G": "government"}
        return TraiHeader(
            raw=match.group(0),
            circle=match.group(1).upper(),
            sender_id=match.group(2).upper(),
            suffix=suffix,
            kind=kind_map[suffix],
        )

    no_suffix = _TRAI_UPPER_NO_SUFFIX_RE.search(text)
    if no_suffix:
        return TraiHeader(
            raw=no_suffix.group(0),
            circle=no_suffix.group(1).upper(),
            sender_id=no_suffix.group(2).upper(),
            suffix=None,
            kind="none",
        )

    malformed = _MALFORMED_TRAI_RE.search(text)
    if malformed:
        return TraiHeader(
            raw=malformed.group(0).strip(),
            circle=malformed.group(1).upper(),
            sender_id="",
            suffix=None,
            kind="unknown",
        )
    return None


def analyze_trai(text: str, registry: BrandRegistry) -> list[TrustEvidence]:
    """Evaluate TRAI SMS header compliance or mobile-number impersonation claims."""
    evidences: list[TrustEvidence] = []
    header = parse_trai_header(text)
    govt_claim = bool(_GOVT_CLAIMS_RE.search(text))
    bank_claim = bool(_BANK_CLAIMS_RE.search(text))
    kyc_claim = bool(_KYC_EXPIRE_RE.search(text))

    if header is not None:
        if header.kind == "unknown":
            evidences.append(
                TrustEvidence(
                    rule_hint="trai.malformed",
                    kind="trai",
                    title="Malformed SMS sender header",
                    detail=f"Header `{header.raw}` could not be verified.",
                    weight_hint=10,
                    source="trust",
                    confidence=0.7,
                )
            )
            return evidences

        brand = registry.sender_to_brand.get(header.sender_id)
        if govt_claim or (brand is not None and brand.kind == "govt"):
            if header.suffix == "G":
                evidences.append(
                    TrustEvidence(
                        rule_hint="trust.trai_govt",
                        kind="trai",
                        title="Government TRAI header suffix (-G)",
                        detail=f"Sender `{header.raw.upper()}` uses the `-G` government suffix.",
                        weight_hint=-15,
                        source="trust",
                        confidence=0.9,
                    )
                )
            else:
                evidences.append(
                    TrustEvidence(
                        rule_hint="trai.govt_wrong_suffix",
                        kind="trai",
                        title="Government claim not sent on `-G` header",
                        detail=(
                            f"Government/police/RTO claim via `{header.raw}` "
                            f"(`suffix: {header.kind}`) instead of `-G`."
                        ),
                        weight_hint=55,
                        source="trust",
                        confidence=1.0,
                    )
                )

        if header.suffix == "P" and kyc_claim:
            evidences.append(
                TrustEvidence(
                    rule_hint="trai.promotional_kyc",
                    kind="trai",
                    title="Promotional `-P` header used for KYC/account alert",
                    detail=(
                        f"Promotional SMS header `{header.raw}` should not carry urgent "
                        "KYC or account suspension notices."
                    ),
                    weight_hint=45,
                    source="trust",
                    confidence=1.0,
                )
            )
        elif header.suffix is None:
            evidences.append(
                TrustEvidence(
                    rule_hint="trai.no_suffix",
                    kind="trai",
                    title="SMS header missing TRAI category suffix",
                    detail=(
                        f"Sender `{header.raw}` omits the `-S/-T/-P/-G` suffix (`suffix: none`)."
                    ),
                    weight_hint=15,
                    source="trust",
                    confidence=0.8,
                )
            )
        return evidences

    # Check if message claims bank/govt/electricity authority from a regular 10-digit mobile.
    mobile_match = _MOBILE_SENDER_RE.search(text)
    if mobile_match and (bank_claim or govt_claim):
        evidences.append(
            TrustEvidence(
                rule_hint="trai.mobile_bank_sender",
                kind="trai",
                title="Institutional claim sent from a 10-digit mobile number",
                detail=(
                    "Banks and government agencies use alphanumeric headers, "
                    "not personal 10-digit mobile numbers."
                ),
                weight_hint=45,
                source="trust",
                confidence=1.0,
            )
        )
    return evidences
