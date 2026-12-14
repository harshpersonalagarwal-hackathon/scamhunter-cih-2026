import re
import unicodedata
from dataclasses import dataclass

ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060", "\u00ad")
_ZERO_WIDTH_TRANS = str.maketrans("", "", "".join(ZERO_WIDTH_CHARS))

_DEFANG_SCHEME_RE = re.compile(r"\bhxxp(s?)://", re.IGNORECASE)
_SPACED_DOT_URL_RE = re.compile(r"(?<![@\w])([a-zA-Z0-9-]+(?:\s*\.\s*[a-zA-Z0-9-]+)+(?:/[^\s]*)?)")
_SPLIT_LINE_URL_RE = re.compile(
    r"(https?://[^\s]+(?:[/.\-?&=_%]))\r?\n([A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)"
)
_SPECIAL_SCHEME_RE = re.compile(
    r"(?:data:[^\s<>\"']+|javascript:[^\s<>\"']+|intent://[^\s<>\"']+|upi://[^\s<>\"']+)",
    re.IGNORECASE,
)
_HTTP_URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
_SCHEMELESS_URL_RE = re.compile(
    r"(?<![@\w/])([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?::\d{2,5})?(?:/[^\s<>\"'()]*)?)"
)

_NON_URL_EXTENSIONS = frozenset({"apk", "png", "jpg", "jpeg", "webp", "heic", "pdf", "txt", "json"})
_MAX_ANALYZED_URLS = 10


@dataclass(frozen=True)
class ExtractedUrls:
    urls: list[str]
    skipped_urls: list[str]
    defanged_count: int
    spaced_count: int
    split_count: int


def decode_text_bytes(raw: bytes | str) -> str:
    if isinstance(raw, str):
        return raw
    return raw.decode("utf-8", errors="replace")


def strip_zero_width(text: str) -> str:
    return text.translate(_ZERO_WIDTH_TRANS)


def normalize_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", strip_zero_width(text)).strip()


def is_enough_text(text: str, has_urls: bool = False) -> bool:
    if has_urls:
        return True
    cleaned = strip_zero_width(text).strip()
    if not cleaned:
        return False
    alnum_count = sum(1 for ch in cleaned if unicodedata.category(ch).startswith(("L", "N")))
    words = [w for w in re.split(r"\s+", cleaned) if any(c.isalnum() for c in w)]
    return alnum_count >= 6 and (len(words) >= 2 or alnum_count >= 12)


def _refang_text(text: str) -> tuple[str, int]:
    count = 0
    updated = text
    for token, replacement in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":")):
        if token in updated:
            count += updated.count(token)
            updated = updated.replace(token, replacement)

    def _scheme_sub(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"http{match.group(1)}://"

    updated = _DEFANG_SCHEME_RE.sub(_scheme_sub, updated)
    return updated, count


def _join_split_urls(text: str) -> tuple[str, int]:
    count = 0
    prev = None
    cur = text
    while prev != cur:
        prev = cur

        def _join(match: re.Match[str]) -> str:
            nonlocal count
            count += 1
            return f"{match.group(1)}{match.group(2)}"

        cur = _SPLIT_LINE_URL_RE.sub(_join, cur)
    return cur, count


def _join_spaced_dots(text: str) -> tuple[str, int]:
    count = 0

    def _compact(match: re.Match[str]) -> str:
        nonlocal count
        candidate = match.group(1)
        if not re.search(r"\s+\.\s+", candidate):
            return candidate
        joined = re.sub(r"\s*\.\s*", ".", candidate)
        tld = joined.split("/")[0].split(".")[-1].lower()
        if not tld.isalpha() or len(tld) < 2 or tld in _NON_URL_EXTENSIONS:
            return candidate
        count += 1
        return joined

    return _SPACED_DOT_URL_RE.sub(_compact, text), count


def _clean_trailing_punct(url: str) -> str:
    return url.rstrip(".,;:!?\"'<>")


def extract_urls(text: str) -> ExtractedUrls:
    """Extract and normalize up to 10 URLs from raw text, flagging excess URLs."""
    cleaned = strip_zero_width(text)
    joined_splits, split_count = _join_split_urls(cleaned)
    refanged, defanged_count = _refang_text(joined_splits)
    despaced, spaced_count = _join_spaced_dots(refanged)

    seen: set[str] = set()
    ordered: list[str] = []

    def _add(candidate: str) -> None:
        item = _clean_trailing_punct(candidate)
        if not item:
            return
        key = item.lower()
        if key not in seen:
            seen.add(key)
            ordered.append(item)

    masked = despaced
    for match in _SPECIAL_SCHEME_RE.finditer(despaced):
        _add(match.group(0))
    masked = _SPECIAL_SCHEME_RE.sub(" ", masked)

    for match in _HTTP_URL_RE.finditer(masked):
        _add(match.group(0))
    masked = _HTTP_URL_RE.sub(" ", masked)

    for match in _SCHEMELESS_URL_RE.finditer(masked):
        candidate = match.group(1)
        host_part = candidate.split("/")[0].split(":")[0]
        parts = host_part.split(".")
        tld = parts[-1].lower()
        # Avoid false positives on abbreviations, decimal numbers, or plain filenames.
        if tld in _NON_URL_EXTENSIONS or not tld.isalpha() or len(tld) < 2:
            continue
        _add(candidate)

    return ExtractedUrls(
        urls=ordered[:_MAX_ANALYZED_URLS],
        skipped_urls=ordered[_MAX_ANALYZED_URLS:],
        defanged_count=defanged_count,
        spaced_count=spaced_count,
        split_count=split_count,
    )
