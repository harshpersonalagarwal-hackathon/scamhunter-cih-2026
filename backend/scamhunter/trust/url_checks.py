import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlsplit

import tldextract

from scamhunter.trust.brands import BrandRegistry
from scamhunter.trust.evidence import TrustEvidence

# Never touch network PSL mirrors in tests or offline environments (URL-20).
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_CONFUSABLE_TRANS = str.maketrans(
    "аеёорсухіїјѕкмнтвАЕОРСУХІКМНТВαειορτυχνκ０１ｌ",
    "aeeopcyxiijSkmhtbaeopcyxikmhtbaeioptyxvk01l".lower(),
)
_PERCENT_HOST_RE = re.compile(r"%[0-9a-fA-F]{2}")
_DEFANG_TOKEN_RE = re.compile(r"\bhxxps?://|\[\.\]|\(\.\)|\{\.\}|\[:\]", re.IGNORECASE)
_SPACED_DOT_HOST_RE = re.compile(r"[a-zA-Z0-9-]\s+\.\s+[a-zA-Z0-9-]")
_SCHEME_PREFIX_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_URL_MAX_LEN = 300
_EXACT_URL_KEYWORDS = frozenset({"bank", "pan"})
_SUBSTR_URL_KEYWORDS = (
    "kyc",
    "update",
    "verify",
    "login",
    "secure",
    "netbanking",
    "rekyc",
    "unblock",
    "reward",
    "refund",
    "challan",
    "aadhaar",
    "parivahan",
    "incometax",
    "epfo",
    "reactivate",
)


def _extract_sensitive_url_keywords(skeleton_host: str, path: str) -> list[str]:
    segments = [tok for tok in re.split(r"[^a-z0-9]+", f"{skeleton_host}{path}".lower()) if tok]
    hits: list[str] = []
    seg_set = set(segments)
    for kw in _SUBSTR_URL_KEYWORDS:
        if any(kw in seg for seg in segments):
            hits.append(kw)
    for kw in sorted(_EXACT_URL_KEYWORDS):
        matched_kw = kw in seg_set or (
            kw == "bank" and any("bank" in seg and seg != "netbanking" for seg in segments)
        )
        if matched_kw and kw not in hits:
            hits.append(kw)
    return hits


def _append_unofficial_url_evidence(
    evidences: list[TrustEvidence],
    decoded_host: str,
    skeleton_host: str,
    sld: str,
    path: str,
) -> None:
    evidences.append(
        _ev(
            "url.unofficial_link",
            "Link does not belong to an official institution domain",
            (
                f"Domain `{decoded_host}` is not `.bank.in`, `.gov.in`, "
                "or a registered official domain."
            ),
            0,
        )
    )
    if ".apk" in path.lower():
        evidences.append(
            TrustEvidence(
                rule_hint="ask.install",
                kind="url",
                title="Direct APK download link",
                detail=f"Unofficial URL `{decoded_host}{path[:40]}` points to an APK file.",
                weight_hint=45,
                source="trust",
                confidence=1.0,
            )
        )
        evidences.append(
            _ev(
                "channel.anomaly",
                "Channel anomaly: direct APK served from unverified domain",
                f"Unofficial URL `{decoded_host}` distributes an `.apk` installer.",
                25,
            )
        )
    if any(
        ev.rule_hint
        in {
            "url.ip_literal",
            "url.idn_homoglyph",
            "url.lookalike_gov_subdomain",
            "url.lookalike_subdomain",
            "url.typosquat",
            "url.shortener",
            "url.risky_tld",
        }
        for ev in evidences
    ) and not any(ev.rule_hint == "channel.anomaly" for ev in evidences):
        evidences.append(
            _ev(
                "channel.anomaly",
                "Link uses an unverified or lookalike domain channel",
                f"Unofficial URL `{decoded_host}` uses a high-risk or lookalike domain channel.",
                0,
            )
        )
    kw_hits = _extract_sensitive_url_keywords(skeleton_host, path)
    if not kw_hits:
        return
    is_hyphenated = "-" in sld
    if len(kw_hits) >= 2 or is_hyphenated:
        evidences.append(
            _ev(
                "url.sensitive_keywords",
                "Account or security keywords on unofficial domain",
                (
                    f"Domain/path `{decoded_host}{path[:40]}` uses security terms: "
                    f"{', '.join(kw_hits)}."
                ),
                30,
            )
        )
        evidences.append(
            _ev(
                "url.channel_anomaly",
                "Channel anomaly: sensitive action hosted on unverified domain",
                (
                    f"Unofficial{' hyphenated' if is_hyphenated else ''} domain `{decoded_host}` "
                    f"hosts {', '.join(kw_hits)} pages."
                ),
                25,
            )
        )
        evidences.append(
            _ev(
                "channel.anomaly",
                "Channel anomaly: sensitive action hosted on unverified domain",
                (
                    f"Unofficial{' hyphenated' if is_hyphenated else ''} domain `{decoded_host}` "
                    f"hosts {', '.join(kw_hits)} pages."
                ),
                0,
            )
        )
    else:
        evidences.append(
            _ev(
                "url.sensitive_keywords",
                "Security keyword in unofficial link",
                f"Unofficial URL `{decoded_host}` contains `{kw_hits[0]}`.",
                20,
            )
        )


def _damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if abs(la - lb) > 3:
        return 99
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + 1)
            dp[i][j] = best
    return dp[la][lb]


def _has_emoji_or_symbol(text: str) -> bool:
    return any(ord(ch) >= 0x1F000 or unicodedata.category(ch) == "So" for ch in text)


def _skeleton(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text)
    return nfkc.translate(_CONFUSABLE_TRANS).lower()


def _refang_url(raw_url: str) -> tuple[str, bool, bool]:
    defanged = bool(_DEFANG_TOKEN_RE.search(raw_url))
    spaced = bool(_SPACED_DOT_HOST_RE.search(raw_url))
    url = raw_url.strip()
    for token, rep in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":")):
        url = url.replace(token, rep)
    url = re.sub(r"^hxxp(s?)://", r"http\1://", url, flags=re.IGNORECASE)
    if spaced:
        head, sep, tail = url.partition("/")
        head = re.sub(r"\s*\.\s*", ".", head)
        url = f"{head}{sep}{tail}"
    return url, defanged, spaced


def _is_ip_literal(host: str) -> bool:
    candidate = host.strip("[]")
    if not candidate:
        return False
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        pass
    if candidate.isdigit():
        try:
            return 0 <= int(candidate) <= 0xFFFFFFFF
        except ValueError:
            return False
    return False


_RESERVED_TEST_TLDS = frozenset({"test", "example", "invalid", "localhost"})


def _split_domain_labels(host: str) -> tuple[str, str, str]:
    """Return (subdomain, sld, suffix) handling .bank.in, .gov.in, and reserved test TLDs."""
    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) >= 3 and labels[-2:] == ["bank", "in"]:
        return ".".join(labels[:-3]), labels[-3], "bank.in"
    if len(labels) >= 3 and labels[-2:] == ["gov", "in"]:
        return ".".join(labels[:-3]), labels[-3], "gov.in"
    if len(labels) >= 2 and labels[-1] in _RESERVED_TEST_TLDS:
        return ".".join(labels[:-2]), labels[-2], labels[-1]
    ext = _EXTRACTOR(host)
    if ext.suffix:
        return ext.subdomain, ext.domain, ext.suffix
    if len(labels) >= 2:
        return ".".join(labels[:-2]), labels[-2], labels[-1]
    return "", host, ""


def _ev(rule_hint: str, title: str, detail: str, weight: int) -> TrustEvidence:
    return TrustEvidence(
        rule_hint=rule_hint,
        kind="url",
        title=title,
        detail=detail,
        weight_hint=weight,
        source="trust",
        confidence=1.0,
    )


def analyze_url(
    raw_url: str,
    registry: BrandRegistry,
    *,
    defanged_hint: bool = False,
    spaced_hint: bool = False,
) -> tuple[str, list[TrustEvidence]]:
    """Normalize a candidate URL string and extract deterministic trust/lookalike signals."""
    if not raw_url or not isinstance(raw_url, str):
        return "", []

    evidences: list[TrustEvidence] = []
    cleaned, was_defanged, was_spaced = _refang_url(raw_url)
    if defanged_hint or was_defanged:
        evidences.append(_ev("url.defanged", "Defanged URL detected", cleaned[:160], 25))
    if spaced_hint or was_spaced:
        evidences.append(_ev("url.spaced_dots", "Spaced dots used in URL host", cleaned[:160], 25))

    if len(cleaned) > _URL_MAX_LEN:
        evidences.append(
            _ev(
                "url.very_long",
                "Unusually long URL",
                f"URL length is {len(cleaned)} characters (>{_URL_MAX_LEN}).",
                25,
            )
        )

    lower = cleaned.lower()
    if lower.startswith(("data:", "javascript:")):
        evidences.append(
            _ev(
                "url.dangerous_scheme",
                "Executable or embedded URL scheme",
                f"Blocked dangerous scheme `{lower.split(':', 1)[0]}:` (never opened).",
                55,
            )
        )
        return cleaned, evidences

    if lower.startswith("intent://"):
        evidences.append(
            _ev(
                "url.intent_scheme",
                "Android intent:// deep link",
                f"Intent scheme link `{cleaned[:140]}` can launch external apps.",
                40,
            )
        )
        return cleaned, evidences

    if lower.startswith("upi://"):
        evidences.append(
            _ev(
                "url.upi_intent",
                "UPI payment deep link",
                f"Direct UPI payment intent found (`{cleaned[:120]}`).",
                15,
            )
        )
        return cleaned, evidences

    to_parse = cleaned if _SCHEME_PREFIX_RE.match(cleaned) else f"https://{cleaned}"
    try:
        parsed = urlsplit(to_parse)
    except ValueError:
        return cleaned, evidences

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return cleaned, evidences

    raw_netloc = parsed.netloc
    raw_host_part = raw_netloc.rsplit("@", 1)[-1]
    if not raw_host_part.startswith("["):
        raw_host_only = raw_host_part.split(":", 1)[0]
    else:
        raw_host_only = raw_host_part.split("]", 1)[0] + "]"

    if _PERCENT_HOST_RE.search(raw_host_only):
        evidences.append(
            _ev(
                "url.percent_encoded_host",
                "Percent-encoded characters in host",
                f"Host `{raw_host_only}` contains percent-encoding.",
                30,
            )
        )

    if "@" in raw_netloc:
        evidences.append(
            _ev(
                "url.userinfo_at",
                "Credentials '@' trick in URL",
                f"URL authority `{raw_netloc[:120]}` contains `@` userinfo.",
                45,
            )
        )

    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None and port not in (80, 443):
        evidences.append(
            _ev(
                "url.unusual_port",
                "Non-standard port in URL",
                f"URL uses non-standard port `{port}`.",
                15,
            )
        )

    decoded_host = unquote(raw_host_only).strip().lower().rstrip(".")
    if not decoded_host:
        return to_parse, evidences

    normalized_url = f"{scheme}://{decoded_host}{f':{port}' if port else ''}{parsed.path}"
    if parsed.query:
        normalized_url += f"?{parsed.query}"

    if _is_ip_literal(decoded_host):
        evidences.append(
            _ev(
                "url.ip_literal",
                "Raw IP address host",
                f"Link points to IP address `{decoded_host}` instead of a domain name.",
                45,
            )
        )
        _append_unofficial_url_evidence(
            evidences, decoded_host, skeleton_host=decoded_host, sld="", path=parsed.path
        )
        return normalized_url, evidences

    idn_unicode = decoded_host
    if "xn--" in decoded_host:
        try:
            idn_unicode = decoded_host.encode("ascii").decode("idna")
        except UnicodeError:
            idn_unicode = decoded_host

    if _has_emoji_or_symbol(decoded_host) or _has_emoji_or_symbol(idn_unicode):
        evidences.append(
            _ev(
                "url.emoji_domain",
                "Emoji or symbol character in domain",
                f"Domain `{decoded_host}` contains emoji or non-standard symbols.",
                35,
            )
        )

    has_non_ascii_letters = any(
        ord(ch) > 127 and unicodedata.category(ch).startswith("L") for ch in idn_unicode
    )
    if "xn--" in decoded_host or has_non_ascii_letters:
        evidences.append(
            _ev(
                "url.idn_homoglyph",
                "Internationalized or homoglyph domain characters",
                (
                    f"Domain `{decoded_host}` uses non-ASCII or punycode characters "
                    "resembling Latin letters."
                ),
                55,
            )
        )

    skeleton_host = _skeleton(idn_unicode)
    subdomain, sld, suffix = _split_domain_labels(skeleton_host)
    registered_domain = f"{sld}.{suffix}" if sld and suffix else skeleton_host

    if (
        skeleton_host in registry.shorteners
        or registered_domain in registry.shorteners
        or f"{sld}.{suffix}" in registry.shorteners
    ):
        evidences.append(
            _ev(
                "url.shortener",
                "Shortened link hides destination",
                f"Domain `{skeleton_host}` is a URL shortener.",
                25,
            )
        )
        evidences.append(
            _ev(
                "channel.anomaly",
                "Shortened URL hides destination",
                f"Shortener domain `{skeleton_host}` obscures final destination.",
                0,
            )
        )

    if suffix and suffix in registry.risky_tlds:
        evidences.append(
            _ev(
                "url.risky_tld",
                "Higher-risk top-level domain",
                f"Domain `{skeleton_host}` uses `.{suffix}`.",
                25,
            )
        )
        evidences.append(
            _ev(
                "channel.anomaly",
                "Higher-risk top-level domain",
                f"Domain `{skeleton_host}` uses `.{suffix}`.",
                0,
            )
        )

    # Check genuine .bank.in / .gov.in / listed official domains when no homoglyph/userinfo tricks.
    is_official_indian = suffix in ("bank.in", "gov.in") and not has_non_ascii_letters
    subdomain_has_gov_spoof = "gov.in" in subdomain
    subdomain_has_bank_spoof = "bank.in" in subdomain

    if (
        skeleton_host in registry.all_official_domains
        or registered_domain in registry.all_official_domains
        or is_official_indian
    ) and not (subdomain_has_gov_spoof or subdomain_has_bank_spoof or "@" in raw_netloc):
        if suffix == "bank.in":
            hint = "trust.bank_in"
            title = "Official Indian bank domain (.bank.in)"
            detail = f"Host `{decoded_host}` matches reserved `.bank.in` hierarchy context."
        elif suffix == "gov.in":
            hint = "trust.gov_in"
            title = "Official Indian government domain (.gov.in)"
            detail = f"Host `{decoded_host}` matches reserved `.gov.in` hierarchy context."
        else:
            hint = "trust.official_domain"
            title = "Listed official domain"
            detail = f"Host `{decoded_host}` matches the registered official domain list."
        evidences.append(_ev(hint, title, detail, -15))
        return normalized_url, evidences

    if subdomain_has_gov_spoof:
        evidences.append(
            _ev(
                "url.lookalike_gov_subdomain",
                "Impersonates gov.in inside a subdomain",
                f"Host `{decoded_host}` puts `gov.in` in subdomain of `{registered_domain}`.",
                55,
            )
        )
        _append_unofficial_url_evidence(evidences, decoded_host, skeleton_host, sld, parsed.path)
        return normalized_url, evidences

    ignored_slds = {"google", "karnataka", "example", "test"}
    official_slds = {
        _split_domain_labels(dom)[1]
        for dom in registry.all_official_domains
        if _split_domain_labels(dom)[1] not in ignored_slds
    }
    brand_tokens = {
        alias for alias in registry.all_aliases if " " not in alias and len(alias) >= 5
    } | {sld_tok for sld_tok in official_slds if len(sld_tok) >= 5}
    short_brand_tokens = {
        alias for alias in registry.all_aliases if " " not in alias and len(alias) >= 3
    } | {sld_tok for sld_tok in official_slds if len(sld_tok) >= 3}

    sub_joined = subdomain.replace(".", "").replace("-", "")
    sub_parts = [p for p in re.split(r"[.-]+", subdomain) if p]
    if (
        subdomain_has_bank_spoof
        or any(tok in sub_joined for tok in brand_tokens)
        or any(part in short_brand_tokens for part in sub_parts)
    ):
        evidences.append(
            _ev(
                "url.lookalike_subdomain",
                "Known brand placed in subdomain",
                f"Host `{decoded_host}` puts a brand inside a subdomain of `{registered_domain}`.",
                55,
            )
        )
        _append_unofficial_url_evidence(evidences, decoded_host, skeleton_host, sld, parsed.path)
        return normalized_url, evidences

    # Check 0..2 edit typosquats or `<brand>-<word>` domains on non-official TLDs.
    sld_parts = [p for p in sld.split("-") if p]
    is_hyphen_brand = len(sld_parts) >= 2 and any(part in short_brand_tokens for part in sld_parts)
    min_dist = min((_damerau_levenshtein(sld, tok) for tok in brand_tokens), default=99)
    if is_hyphen_brand or (0 <= min_dist <= 2 and not has_non_ascii_letters):
        evidences.append(
            _ev(
                "url.typosquat",
                "Lookalike domain spelling",
                f"Domain `{decoded_host}` closely mimics a known brand domain.",
                55,
            )
        )

    _append_unofficial_url_evidence(evidences, decoded_host, skeleton_host, sld, parsed.path)
    return normalized_url, evidences
