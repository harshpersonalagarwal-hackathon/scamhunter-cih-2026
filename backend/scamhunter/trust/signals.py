import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import yaml

from scamhunter.intake.text_norm import (
    NormalizedText,
    NormalizedToken,
    ocr_confusable_variants,
    tokenize_for_matching,
)
from scamhunter.trust.evidence import TrustEvidence

_DEFAULT_SIGNALS_PATH = Path(__file__).resolve().parents[2] / "data" / "signals.yaml"
_SENTENCE_BREAK_RE = re.compile(r"[.?!।\n;]+")
_NON_NEGATING_OBJECTS: frozenset[str] = frozenset(
    {"worry", "fear", "panic", "hesitate", "wait", "delay", "miss", "ignore"}
)
_OCR_FOUR_CHAR_STOPWORDS: frozenset[str] = frozenset(
    {
        "back",
        "band",
        "sent",
        "said",
        "like",
        "cell",
        "wall",
        "bill",
        "will",
        "well",
        "tell",
        "work",
        "word",
        "week",
        "good",
        "food",
        "look",
        "book",
        "make",
        "take",
        "wait",
        "want",
        "went",
        "home",
        "some",
        "come",
        "name",
        "same",
        "time",
        "line",
        "fine",
        "live",
        "give",
        "save",
        "have",
        "date",
        "late",
        "rate",
        "year",
        "near",
        "hear",
        "dear",
        "pack",
        "pick",
        "lock",
        "paid",
        "free",
        "note",
        "real",
        "bank",
        "hand",
        "land",
        "sand",
        "card",
        "hard",
        "part",
        "fast",
        "last",
        "cost",
        "most",
        "post",
        "gold",
        "sold",
        "cold",
        "told",
        "lend",
        "mend",
        "bend",
        "hall",
        "tall",
        "fall",
        "bond",
        "fund",
        "mind",
        "kind",
        "find",
        "wind",
    }
)
_NO_FUZZY_FOUR_CHAR_TARGETS: frozenset[str] = frozenset(
    {"band", "raat", "bhai", "beta", "naya", "ghar", "kisi", "par", "seva"}
)

DEFAULT_NEGATION_WORDS: frozenset[str] = frozenset(
    {
        "not",
        "dont",
        "don",
        "never",
        "no",
        "avoid",
        "mat",
        "nahi",
        "nahin",
        "na",
        "naa",
        "kabhi",
        "kadhi",
        "kadhihi",
        "न",
        "नका",
        "नको",
        "मत",
        "नहीं",
        "कभी",
        "कधीही",
        "कधीच",
        "टाळा",
    }
)


@dataclass(frozen=True)
class WindowSpec:
    a_terms: tuple[tuple[str, ...], ...]
    b_terms: tuple[tuple[str, ...], ...]
    max_gap: int
    ordered: bool = False
    same_sentence: bool = True
    not_near_terms: tuple[tuple[str, ...], ...] = ()
    not_near_gap: int = 3


@dataclass(frozen=True)
class SignalFamilyDef:
    id: str
    kind: str
    title: str
    weight: int
    negation_guard: bool
    keywords: tuple[tuple[str, ...], ...]
    windows: tuple[WindowSpec, ...]
    regexes: tuple[re.Pattern[str], ...]
    negation_words: frozenset[str]


@dataclass(frozen=True)
class SignalMatch:
    family_id: str
    kind: str
    title: str
    weight: int
    snippet: str
    token_start: int
    token_end: int


@dataclass(frozen=True)
class SignalsConfig:
    spelling_map: dict[str, str]
    negation_words: frozenset[str]
    families: tuple[SignalFamilyDef, ...]


_SIGNALS_CACHE: dict[Path, tuple[int, SignalsConfig]] = {}


def _compile_terms(
    raw_terms: object,
    spelling_map: dict[str, str],
) -> tuple[tuple[str, ...], ...]:
    if not isinstance(raw_terms, list):
        return ()
    out: list[tuple[str, ...]] = []
    seen: set[tuple[str, ...]] = set()
    for raw in raw_terms:
        toks = tuple(
            tok.text for tok in tokenize_for_matching(str(raw), spelling_map=spelling_map).tokens
        )
        if toks and toks not in seen:
            seen.add(toks)
            out.append(toks)
    return tuple(out)


def load_signals_config(path: Path | None = None) -> SignalsConfig:
    """Load spelling map, negation words, and Engine v2 signal families from YAML."""
    resolved = (_DEFAULT_SIGNALS_PATH if path is None else path).resolve()
    mtime = resolved.stat().st_mtime_ns
    cached = _SIGNALS_CACHE.get(resolved)
    if cached is not None and cached[0] == mtime:
        return cached[1]

    raw = yaml.safe_load(resolved.read_text(encoding="utf-8")) or {}
    spelling_raw = raw.get("spelling_map") or {}
    spelling_map = {
        str(k).strip().lower(): str(v).strip().lower()
        for k, v in spelling_raw.items()
        if str(k).strip() and str(v).strip()
    }

    extra_neg = raw.get("negation_words") or []
    neg_words = DEFAULT_NEGATION_WORDS | frozenset(
        tok.text
        for item in extra_neg
        for tok in tokenize_for_matching(str(item), spelling_map=spelling_map).tokens
    )

    families: list[SignalFamilyDef] = []
    for item in raw.get("families") or []:
        if not isinstance(item, dict):
            continue
        fam_id = str(item["id"]).strip()
        fam_kind = str(item.get("kind") or fam_id.split(".", 1)[0]).strip()
        title = str(item["title"]).strip()
        weight = int(item.get("weight", 25))
        neg_guard = bool(item.get("negation_guard", False))
        keywords = _compile_terms(item.get("keywords") or [], spelling_map)

        windows_list: list[WindowSpec] = []
        for w in item.get("windows") or []:
            if not isinstance(w, dict):
                continue
            a_terms = _compile_terms(w.get("a") or [], spelling_map)
            b_terms = _compile_terms(w.get("b") or [], spelling_map)
            if not a_terms or not b_terms:
                continue
            windows_list.append(
                WindowSpec(
                    a_terms=a_terms,
                    b_terms=b_terms,
                    max_gap=int(w.get("max_gap", 5)),
                    ordered=bool(w.get("ordered", False)),
                    same_sentence=bool(w.get("same_sentence", True)),
                    not_near_terms=_compile_terms(w.get("not_near") or [], spelling_map),
                    not_near_gap=int(w.get("not_near_gap", 3)),
                )
            )

        compiled_regexes = tuple(
            re.compile(str(pat), re.IGNORECASE)
            for pat in (item.get("regexes") or [])
            if str(pat).strip()
        )
        fam_neg = neg_words | frozenset(
            tok.text
            for item_n in (item.get("negation_words") or [])
            for tok in tokenize_for_matching(str(item_n), spelling_map=spelling_map).tokens
        )
        families.append(
            SignalFamilyDef(
                id=fam_id,
                kind=fam_kind,
                title=title,
                weight=weight,
                negation_guard=neg_guard,
                keywords=keywords,
                windows=tuple(windows_list),
                regexes=compiled_regexes,
                negation_words=fam_neg,
            )
        )

    cfg = SignalsConfig(
        spelling_map=spelling_map,
        negation_words=neg_words,
        families=tuple(families),
    )
    _SIGNALS_CACHE[resolved] = (mtime, cfg)
    return cfg


def _edit_distance_le_1(a: str, b: str) -> bool:
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1 or min(la, lb) < 4:
        return False
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2:
            i, j = diffs
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]
        return False
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    i = j = 0
    edits = 0
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            edits += 1
            if edits > 1:
                return False
            j += 1
    return True


def _build_token_index(
    norm_text: NormalizedText,
    *,
    ocr_mode: bool = False,
) -> tuple[dict[str, list[int]], tuple[int, ...]]:
    index: dict[str, list[int]] = defaultdict(list)
    sentence_ids: list[int] = []
    cur_sent = 0
    prev_end = 0
    norm = norm_text.normalized
    for tok in norm_text.tokens:
        if tok.index > 0 and _SENTENCE_BREAK_RE.search(norm[prev_end : tok.start]):
            cur_sent += 1
        sentence_ids.append(cur_sent)
        index[tok.text].append(tok.index)
        if ocr_mode:
            for variant in ocr_confusable_variants(tok.text):
                if tok.index not in index[variant]:
                    index[variant].append(tok.index)
        prev_end = tok.end
    return index, tuple(sentence_ids)


def _find_term_spans(
    tokens: tuple[NormalizedToken, ...],
    index: dict[str, list[int]],
    terms: tuple[tuple[str, ...], ...],
    *,
    ocr_mode: bool = False,
    allow_fuzzy: bool = True,
) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    n_toks = len(tokens)
    for term in terms:
        positions = index.get(term[0])
        tlen = len(term)
        if positions:
            if tlen == 1:
                for pos in positions:
                    spans.append((pos, pos + 1))
            else:
                for pos in positions:
                    if pos + tlen <= n_toks and all(
                        tokens[pos + offset].text == term[offset]
                        or (
                            ocr_mode
                            and term[offset] in ocr_confusable_variants(tokens[pos + offset].text)
                        )
                        for offset in range(1, tlen)
                    ):
                        spans.append((pos, pos + tlen))
            continue

        # Bounded edit-distance-1 fallback ONLY for single ASCII tokens of 4+ letters in OCR mode.
        target = term[0]
        if (
            ocr_mode
            and allow_fuzzy
            and tlen == 1
            and target.isascii()
            and target.isalpha()
            and len(target) >= 4
            and target not in _NO_FUZZY_FOUR_CHAR_TARGETS
        ):
            matched_pos: list[int] = []
            for tok in tokens:
                if not (tok.text.isascii() and len(tok.text) >= 4):
                    continue
                if len(target) == 4 and tok.text in _OCR_FOUR_CHAR_STOPWORDS:
                    continue
                if _edit_distance_le_1(tok.text, target):
                    matched_pos.append(tok.index)
                    continue
                for variant in ocr_confusable_variants(tok.text):
                    if _edit_distance_le_1(variant, target):
                        matched_pos.append(tok.index)
                        break
            for pos in matched_pos:
                spans.append((pos, pos + 1))
    return spans


def _is_span_negated(
    tokens: tuple[NormalizedToken, ...],
    sentence_ids: tuple[int, ...],
    span_start: int,
    span_end: int,
    neg_words: frozenset[str],
) -> bool:
    if not tokens:
        return False
    sent_start = sentence_ids[max(0, min(span_start, len(tokens) - 1))]
    sent_end = sentence_ids[max(0, min(span_end - 1, len(tokens) - 1))]
    lo = max(0, span_start - 4)
    for idx in range(lo, span_start):
        if sentence_ids[idx] == sent_start and tokens[idx].text in neg_words:
            next_tok = tokens[idx + 1].text if idx + 1 < len(tokens) else ""
            if next_tok not in _NON_NEGATING_OBJECTS:
                return True
    # Also check inside the span itself (e.g. "never ask ... otp" or "otp mat batao")
    for idx in range(span_start, min(span_end, len(tokens))):
        if tokens[idx].text in neg_words:
            return True
    hi = min(len(tokens), span_end + 3)
    for idx in range(span_end, hi):
        if sentence_ids[idx] == sent_end and tokens[idx].text in neg_words:
            return True
    return False


def _has_excluded_context(
    tokens: tuple[NormalizedToken, ...],
    index: dict[str, list[int]],
    sentence_ids: tuple[int, ...],
    span_start: int,
    span_end: int,
    spec: WindowSpec,
) -> bool:
    if not spec.not_near_terms:
        return False
    excl_spans = _find_term_spans(tokens, index, spec.not_near_terms, allow_fuzzy=False)
    for ex_start, ex_end in excl_spans:
        if spec.same_sentence and sentence_ids[ex_start] != sentence_ids[span_start]:
            continue
        if ex_end <= span_start:
            gap = span_start - ex_end
        elif span_end <= ex_start:
            gap = ex_start - span_end
        else:
            gap = 0
        if gap <= spec.not_near_gap:
            return True
    return False


def _char_span_to_token_span(
    tokens: tuple[NormalizedToken, ...],
    char_start: int,
    char_end: int,
) -> tuple[int, int]:
    tok_start: int | None = None
    tok_end = 0
    for tok in tokens:
        if tok.end > char_start and tok.start < char_end:
            if tok_start is None:
                tok_start = tok.index
            tok_end = tok.index + 1
    if tok_start is None:
        return 0, min(1, len(tokens))
    return tok_start, tok_end


def _evaluate_family(
    fam: SignalFamilyDef,
    norm_text: NormalizedText,
    index: dict[str, list[int]],
    sentence_ids: tuple[int, ...],
    *,
    ocr_mode: bool = False,
) -> list[SignalMatch]:
    tokens = norm_text.tokens
    if not tokens:
        return []

    matches: list[SignalMatch] = []

    for kw_start, kw_end in _find_term_spans(tokens, index, fam.keywords, ocr_mode=ocr_mode):
        if fam.negation_guard and _is_span_negated(
            tokens, sentence_ids, kw_start, kw_end, fam.negation_words
        ):
            continue
        snippet = " ".join(tok.text for tok in tokens[kw_start:kw_end])
        matches.append(
            SignalMatch(
                family_id=fam.id,
                kind=fam.kind,
                title=fam.title,
                weight=fam.weight,
                snippet=snippet,
                token_start=kw_start,
                token_end=kw_end,
            )
        )

    for win in fam.windows:
        a_spans = _find_term_spans(tokens, index, win.a_terms, ocr_mode=ocr_mode)
        if not a_spans:
            continue
        b_spans = _find_term_spans(tokens, index, win.b_terms, ocr_mode=ocr_mode)
        if not b_spans:
            continue
        for a_start, a_end in a_spans:
            for b_start, b_end in b_spans:
                # Require non-overlapping token spans.
                if not (a_end <= b_start or b_end <= a_start):
                    continue
                if win.ordered and b_start < a_end:
                    continue
                gap = (b_start - a_end) if a_end <= b_start else (a_start - b_end)
                if gap > win.max_gap:
                    continue
                if win.same_sentence and sentence_ids[a_start] != sentence_ids[b_start]:
                    continue
                span_start = min(a_start, b_start)
                span_end = max(a_end, b_end)
                if _has_excluded_context(tokens, index, sentence_ids, span_start, span_end, win):
                    continue
                if fam.negation_guard and _is_span_negated(
                    tokens, sentence_ids, span_start, span_end, fam.negation_words
                ):
                    continue
                snippet = " ".join(tok.text for tok in tokens[span_start:span_end])
                matches.append(
                    SignalMatch(
                        family_id=fam.id,
                        kind=fam.kind,
                        title=fam.title,
                        weight=fam.weight,
                        snippet=snippet,
                        token_start=span_start,
                        token_end=span_end,
                    )
                )

    for pattern in fam.regexes:
        for m in pattern.finditer(norm_text.normalized):
            tok_start, tok_end = _char_span_to_token_span(tokens, m.start(), m.end())
            if fam.negation_guard and _is_span_negated(
                tokens, sentence_ids, tok_start, tok_end, fam.negation_words
            ):
                continue
            snippet = m.group(0).strip()
            if snippet:
                matches.append(
                    SignalMatch(
                        family_id=fam.id,
                        kind=fam.kind,
                        title=fam.title,
                        weight=fam.weight,
                        snippet=snippet,
                        token_start=tok_start,
                        token_end=tok_end,
                    )
                )

    return matches


def analyze_signals(
    text: str,
    *,
    path: Path | None = None,
    config: SignalsConfig | None = None,
    ocr_mode: bool = False,
) -> list[TrustEvidence]:
    """Run Engine v2 token-window and negation-guarded signal matching over normalized text."""
    if not text or not text.strip():
        return []
    cfg = config if config is not None else load_signals_config(path=path)
    norm_text = tokenize_for_matching(text, spelling_map=cfg.spelling_map)
    if not norm_text.tokens:
        return []

    index, sentence_ids = _build_token_index(norm_text, ocr_mode=ocr_mode)
    evidences: list[TrustEvidence] = []
    for fam in cfg.families:
        hits = _evaluate_family(fam, norm_text, index, sentence_ids, ocr_mode=ocr_mode)
        if not hits:
            continue
        snippets: list[str] = []
        for hit in hits:
            if hit.snippet not in snippets:
                snippets.append(hit.snippet)
        evidences.append(
            TrustEvidence(
                rule_hint=fam.id,
                kind=fam.kind,
                title=fam.title,
                detail=f"Matched {fam.id} window/pattern: {', '.join(snippets[:3])}.",
                weight_hint=fam.weight,
                source="trust",
                confidence=0.95 if len(snippets) >= 2 else 0.85,
            )
        )
    return evidences
