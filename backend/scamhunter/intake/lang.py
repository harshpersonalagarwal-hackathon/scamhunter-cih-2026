import re
from dataclasses import dataclass
from functools import lru_cache

from lingua import Language, LanguageDetector, LanguageDetectorBuilder

HINGLISH_WORDS = frozenset(
    {
        "bhai",
        "paisa",
        "paise",
        "karo",
        "milta",
        "bhejo",
        "aaj",
        "mein",
        "hai",
        "nahi",
        "kya",
        "dekho",
        "kamao",
        "aapka",
        "aapke",
        "turant",
        "jaldi",
        "khata",
        "abhi",
        "pe",
        "liye",
        "wala",
        "batao",
        "kholo",
        "rupaye",
        "nikalne",
        "pehle",
        "warna",
        "saare",
        "bhej",
        "denge",
        "gaya",
        "gayi",
        "lagao",
        "pao",
        "kisi",
        "mat",
        "batana",
        "hoga",
        "jayega",
        "band",
        "raha",
        "theek",
        "haan",
        "badhiya",
        "mil",
        "sakta",
        "sakti",
        "karke",
    }
)

MARATHI_MARKERS = frozenset(
    {
        "आहे",
        "नाही",
        "तुमचे",
        "आमच्या",
        "पाहा",
        "मिळतो",
        "किंवा",
        "साठी",
        "झाले",
        "होणार",
        "लगेच",
        "भरायचे",
        "प्रलंबित",
        "वाजता",
        "पाठवा",
        "बंद",
        "अनोळखी",
        "तुम्ही",
        "करा",
        "वर",
    }
)

_URL_STRIP_RE = re.compile(r"https?://\S+|upi://\S+")
_DEVANAGARI_RE = re.compile(r"[\u0900-\u097f]")
_LATIN_RE = re.compile(r"[A-Za-z]")
_WORD_RE = re.compile(r"[A-Za-z0-9\u0900-\u097f]+")


@dataclass(frozen=True)
class LanguageResult:
    detected_lang: str
    explanation_lang: str


@lru_cache(maxsize=1)
def _get_detector() -> LanguageDetector:
    return LanguageDetectorBuilder.from_languages(
        Language.ENGLISH,
        Language.HINDI,
        Language.MARATHI,
    ).build()


def _detect_devanagari_lang(text: str) -> str:
    tokens = set(_WORD_RE.findall(text))
    marathi_hits = len(tokens & MARATHI_MARKERS)
    if "ळ" in text or marathi_hits >= 2:
        return "mr"
    detected = _get_detector().detect_language_of(text)
    if detected == Language.MARATHI:
        return "mr"
    if marathi_hits == 1 and detected != Language.HINDI:
        return "mr"
    return "hi"


def detect_language(text: str, ui_lang: str = "en") -> LanguageResult:
    """Detect input language (en, hi, mr, hi-Latn) while preserving UI explanation language."""
    explanation_lang = ui_lang if ui_lang in ("en", "hi", "mr") else "en"
    stripped = _URL_STRIP_RE.sub(" ", text).strip()
    words = _WORD_RE.findall(stripped)

    if len(words) <= 3:
        return LanguageResult(detected_lang=explanation_lang, explanation_lang=explanation_lang)

    dev_chars = len(_DEVANAGARI_RE.findall(stripped))
    lat_chars = len(_LATIN_RE.findall(stripped))

    if dev_chars == 0 and lat_chars == 0:
        return LanguageResult(detected_lang=explanation_lang, explanation_lang=explanation_lang)

    if dev_chars >= lat_chars:
        return LanguageResult(
            detected_lang=_detect_devanagari_lang(stripped),
            explanation_lang=explanation_lang,
        )

    latin_words = [w.lower() for w in words if _LATIN_RE.search(w)]
    hinglish_hits = sum(1 for w in latin_words if w in HINGLISH_WORDS)
    if hinglish_hits >= 2:
        return LanguageResult(detected_lang="hi-Latn", explanation_lang=explanation_lang)

    detected = _get_detector().detect_language_of(stripped)
    if detected == Language.HINDI:
        return LanguageResult(detected_lang="hi", explanation_lang=explanation_lang)
    if detected == Language.MARATHI:
        return LanguageResult(detected_lang="mr", explanation_lang=explanation_lang)
    return LanguageResult(detected_lang="en", explanation_lang=explanation_lang)
