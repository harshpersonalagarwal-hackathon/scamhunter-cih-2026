import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

import yaml

ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060", "\u00ad")
_ZERO_WIDTH_TRANS = str.maketrans("", "", "".join(ZERO_WIDTH_CHARS))

_DEFANG_SCHEME_RE = re.compile(r"\bhxxp(s?)://", re.IGNORECASE)
_OCR_SCHEME_RE = re.compile(
    r"\b[hn][til1]{2}[po](s?)(?:://|;//|:[/]{1,2})(?=[a-zA-Z0-9-]+\.[a-zA-Z]{2,})",
    re.IGNORECASE,
)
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
    return alnum_count >= 18 and len(words) >= 4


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

    masked = _OCR_SCHEME_RE.sub(lambda m: f"http{m.group(1).lower()}://", despaced)
    for match in _SPECIAL_SCHEME_RE.finditer(masked):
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


_DEFAULT_SIGNALS_PATH = Path(__file__).resolve().parents[2] / "data" / "signals.yaml"

_TEXT_CONFUSABLE_MAP: dict[str, str] = {
    "а": "a",
    "А": "A",
    "е": "e",
    "Е": "E",
    "ё": "e",
    "Ё": "E",
    "о": "o",
    "О": "O",
    "р": "p",
    "Р": "P",
    "с": "c",
    "С": "C",
    "у": "y",
    "У": "Y",
    "х": "x",
    "Х": "X",
    "і": "i",
    "І": "I",
    "ї": "i",
    "Ї": "I",
    "ј": "j",
    "Ј": "J",
    "ѕ": "s",
    "Ѕ": "S",
    "к": "k",
    "К": "K",
    "м": "m",
    "М": "M",
    "н": "h",
    "Н": "H",
    "т": "t",
    "Т": "T",
    "в": "b",
    "В": "B",
    "α": "a",
    "ε": "e",
    "ι": "i",
    "ο": "o",
    "ρ": "p",
    "τ": "t",
    "υ": "u",
    "χ": "x",
    "ν": "v",
    "κ": "k",
    "०": "0",
    "१": "1",
    "२": "2",
    "३": "3",
    "४": "4",
    "५": "5",
    "६": "6",
    "७": "7",
    "८": "8",
    "९": "9",
    "\u00a0": " ",
}

_DOTTED_OBFUSCATION_RE = re.compile(r"(?<![a-z0-9])[a-z0@](?:\s*[.\-_]\s*[a-z01@]){2,}(?![a-z0-9])")
_SPACED_OBFUSCATION_RE = re.compile(r"(?<![a-z0-9])(?:[a-z0@]\s+){2,}[a-z01@](?![a-z0-9])")
_LEET_AT_TOKEN_RE = re.compile(r"(?<![a-z0-9.])([a-z]{1,3}@[a-z0-9@]*)(?![a-z0-9@]*\.[a-z]{2,})")
_KNOWN_UPI_DOMAINS = frozenset(
    {
        "okaxis",
        "okicici",
        "oksbi",
        "okhdfcbank",
        "paytm",
        "ybl",
        "ibl",
        "axl",
        "upi",
        "icici",
        "sbi",
        "hdfcbank",
        "axisbank",
        "barodampay",
        "fbl",
        "apl",
        "rapl",
        "pingpay",
        "idfcbank",
    }
)
_LEET_DIGIT_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"})
_REPEATED_CHAR_RE = re.compile(r"([a-z\u0900-\u0963\u0971-\u097f])\1{2,}")
_MATCH_TOKEN_RE = re.compile(r"[a-z0-9]+|[\u0900-\u0963\u0971-\u097f]+")
_SPELLING_CACHE: dict[Path, tuple[int, dict[str, str]]] = {}


@dataclass(frozen=True)
class NormalizedToken:
    text: str
    raw: str
    index: int
    start: int
    end: int


@dataclass(frozen=True)
class NormalizedText:
    normalized: str
    tokens: tuple[NormalizedToken, ...]


def load_spelling_map(path: Path | None = None) -> dict[str, str]:
    """Load canonical Hinglish/Marathi spelling substitutions from YAML."""
    resolved = (_DEFAULT_SIGNALS_PATH if path is None else path).resolve()
    if not resolved.exists():
        return {}
    mtime = resolved.stat().st_mtime_ns
    cached = _SPELLING_CACHE.get(resolved)
    if cached is not None and cached[0] == mtime:
        return cached[1]
    raw = yaml.safe_load(resolved.read_text(encoding="utf-8")) or {}
    mapping_raw = raw.get("spelling_map") or {}
    out = {
        str(k).strip().lower(): str(v).strip().lower()
        for k, v in mapping_raw.items()
        if str(k).strip() and str(v).strip()
    }
    _SPELLING_CACHE[resolved] = (mtime, out)
    return out


def _strip_latin_confusables_and_controls(text: str) -> str:
    nfc = unicodedata.normalize("NFC", strip_zero_width(text))
    parts: list[str] = []
    for ch in nfc:
        cat = unicodedata.category(ch)
        if cat.startswith("C"):
            if ch in ("\n", "\r", "\t"):
                parts.append(" ")
            continue
        mapped = _TEXT_CONFUSABLE_MAP.get(ch, ch)
        if "\u0900" <= mapped <= "\u097f":
            parts.append(mapped)
            continue
        decomposed = unicodedata.normalize("NFKD", mapped)
        for sub in decomposed:
            if unicodedata.category(sub) != "Mn":
                parts.append(sub)
    return "".join(parts)


def _undo_leetspeak(text: str) -> str:
    def _replace_at(match: re.Match[str]) -> str:
        tok = match.group(1)
        left, _, right = tok.partition("@")
        if len(left) >= 3 and right in _KNOWN_UPI_DOMAINS:
            return tok
        return tok.replace("@", "a")

    out = _LEET_AT_TOKEN_RE.sub(_replace_at, text)

    def _replace_mixed(match: re.Match[str]) -> str:
        tok = match.group(0)
        if not any(ch.isalpha() for ch in tok) or not any(ch.isdigit() for ch in tok):
            return tok
        if re.search(r"\d\d", tok):
            return tok
        if re.fullmatch(r"(?:1st|2nd|3rd|\d+th)", tok):
            return tok
        if re.fullmatch(r"[a-z]+\d+", tok):
            return tok
        return tok.translate(_LEET_DIGIT_MAP)

    return re.sub(r"[a-z0-9]+", _replace_mixed, out)


def _collapse_repeated_chars(token: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        ch = match.group(1)
        if ch in ("e", "o") and match.end() == len(token):
            return ch * 2
        return ch

    return _REPEATED_CHAR_RE.sub(_sub, token)


def normalize_for_matching(
    text: str,
    *,
    spelling_map: dict[str, str] | None = None,
) -> str:
    """Return normalized lowercase text for deterministic window matching (never stored)."""
    if not text:
        return ""
    s = _strip_latin_confusables_and_controls(text).lower()
    s = re.sub(r"(?<=\d),(?=\d)", "", s)
    s = re.sub(r"\ba/c\b", " account ", s)
    s = re.sub(r"\b(don|won|can|shouldn|couldn|wouldn|didn)['’]t\b", r"\1t", s)
    s = _DOTTED_OBFUSCATION_RE.sub(
        lambda m: (
            re.sub(r"[^a-z01@]", "", m.group(0))
            if sum(c.isalpha() for c in m.group(0)) >= 2
            else m.group(0)
        ),
        s,
    )
    s = _SPACED_OBFUSCATION_RE.sub(
        lambda m: (
            re.sub(r"\s+", "", m.group(0))
            if sum(c.isalpha() for c in m.group(0)) >= 2
            else m.group(0)
        ),
        s,
    )
    s = _undo_leetspeak(s)
    s = re.sub(r"\s+", " ", s).strip()
    s = re.sub(
        r"[a-z\u0900-\u0963\u0971-\u097f]+",
        lambda m: _collapse_repeated_chars(m.group(0)),
        s,
    )
    smap = load_spelling_map() if spelling_map is None else spelling_map
    if smap:
        s = re.sub(
            r"[a-z0-9\u0900-\u0963\u0971-\u097f]+",
            lambda m: smap.get(m.group(0), m.group(0)),
            s,
        )
    return s


def tokenize_for_matching(
    text: str,
    *,
    spelling_map: dict[str, str] | None = None,
) -> NormalizedText:
    """Normalize text and return positioned word tokens preserving Latin and Devanagari words."""
    norm = normalize_for_matching(text, spelling_map=spelling_map)
    tokens: list[NormalizedToken] = []
    for idx, match in enumerate(_MATCH_TOKEN_RE.finditer(norm)):
        tok_text = match.group(0)
        tokens.append(
            NormalizedToken(
                text=tok_text,
                raw=tok_text,
                index=idx,
                start=match.start(),
                end=match.end(),
            )
        )
    return NormalizedText(normalized=norm, tokens=tuple(tokens))


_OCR_CONFUSION_PAIRS: tuple[tuple[str, str], ...] = (
    ("rn", "m"),
    ("vv", "w"),
    ("0", "o"),
    ("1", "l"),
    ("1", "i"),
    ("5", "s"),
    ("|", "l"),
)


def ocr_confusable_variants(token: str) -> tuple[str, ...]:
    """Return bounded ASCII OCR-unconfused candidates (only used on OCR-derived text)."""
    if not token or not token.isascii() or len(token) < 3:
        return ()
    variants: list[str] = []
    seen: set[str] = {token}
    queue = [token]
    for src, dst in _OCR_CONFUSION_PAIRS:
        next_batch: list[str] = []
        for cur in queue:
            if src in cur:
                cand = cur.replace(src, dst)
                if cand not in seen:
                    seen.add(cand)
                    variants.append(cand)
                    next_batch.append(cand)
        queue.extend(next_batch[:4])
        if len(variants) >= 8:
            break
    return tuple(variants[:8])
