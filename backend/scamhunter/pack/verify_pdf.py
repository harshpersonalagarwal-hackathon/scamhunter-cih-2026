"""Forensic content, metadata, and provenance verification for uploaded PDFs."""

from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlsplit

import pypdf

from scamhunter.trust.runner import run_trust_checks

_RAW_CASE_ID_RE = re.compile(rb"\bSH-(?:[0-9A-F]{8}|[A-Z0-9]+(?:-[A-Z0-9]+)+)\b", re.IGNORECASE)
_RAW_SHA256_RE = re.compile(rb"\b[0-9a-f]{64}\b", re.IGNORECASE)
_TEXT_CASE_ID_RE = re.compile(r"\bSH-(?:[0-9A-F]{8}|[A-Z0-9]+(?:-[A-Z0-9]+)+)\b", re.IGNORECASE)
_TEXT_SHA256_RE = re.compile(r"\b[0-9a-f]{64}\b", re.IGNORECASE)
_UPI_HANDLE_RE = re.compile(r"\b([A-Za-z0-9._-]+@[A-Za-z]{2,15})\b")
_ROW_AMOUNT_RE = re.compile(
    r"^\s*(\d+)\s+.+?\s(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s*$"
)
_TOTAL_LINE_RE = re.compile(
    r"^\s*Total\b(?:\s*\([^)]*\))?\s*(?:rs\.?|inr|₹)?\s*(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s*$",
    re.IGNORECASE,
)
_DMY_DATE_RE = re.compile(
    r"\b(\d{1,2})[-/](Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[-/](\d{4})\b",
    re.IGNORECASE,
)
_RECOVERY_FEE_RE = re.compile(
    r"(?:"
    r"(?:recovery|refund|clearance|unlock|release)\s+(?:processing\s+)?fee"
    r"|(?:recovery|refund)\s+officer\b.{0,80}\b(?:call|phone|verify|fee|rs\.?|inr|₹)"
    r"|\bfee\b.{0,45}\badjusted\s+at\s+(?:release|refund)"
    r")",
    re.IGNORECASE,
)
_URL_WARNING_HINTS = frozenset(
    {
        "url.typosquat",
        "url.homoglyph",
        "url.lookalike_subdomain",
        "url.shortener",
        "url.apk_download",
        "url.ip_literal",
        "url.userinfo",
        "url.suspicious_scheme",
    }
)


@dataclass(frozen=True)
class PdfInspectData:
    text: str
    producer: str
    creator: str
    author: str
    title: str
    subject: str
    creation_date: str
    mod_date: str
    uri_links: tuple[str, ...]
    case_ids: tuple[str, ...]
    sha256_claims: tuple[str, ...]


@dataclass(frozen=True)
class PdfForensicOutcome:
    claims_scamhunter: bool
    tampered: bool
    warnings: list[str] = field(default_factory=list)


def _norm_pdf_date(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    return digits[:14]


def _extract_uri_links(reader: pypdf.PdfReader) -> list[str]:
    uris: list[str] = []
    for page in reader.pages[:12]:
        annots = page.get("/Annots")
        if not annots:
            continue
        try:
            annot_list = annots.get_object()
        except Exception:
            continue
        if not isinstance(annot_list, list):
            continue
        for item in annot_list[:50]:
            try:
                obj = item.get_object()
                action = obj.get("/A")
                if action is None:
                    continue
                action_obj = action.get_object()
                uri = action_obj.get("/URI")
                if uri:
                    uris.append(str(uri))
            except Exception:
                continue
    return uris


def extract_pdf_inspect_data(content: bytes) -> PdfInspectData:
    """Extract text, metadata, URIs, Case IDs, and SHA-256 claims from uploaded PDF bytes."""
    case_ids = {
        m.decode("ascii", errors="ignore").upper() for m in _RAW_CASE_ID_RE.findall(content)
    }
    sha_claims = {
        m.decode("ascii", errors="ignore").lower() for m in _RAW_SHA256_RE.findall(content)
    }

    text_chunks: list[str] = []
    producer = creator = author = title = subject = creation_date = mod_date = ""
    uri_links: list[str] = []

    try:
        reader = pypdf.PdfReader(io.BytesIO(content))
        meta = reader.metadata or {}
        producer = str(meta.get("/Producer") or "").strip()
        creator = str(meta.get("/Creator") or "").strip()
        author = str(meta.get("/Author") or "").strip()
        title = str(meta.get("/Title") or "").strip()
        subject = str(meta.get("/Subject") or "").strip()
        creation_date = str(meta.get("/CreationDate") or "").strip()
        mod_date = str(meta.get("/ModDate") or "").strip()

        for page in reader.pages[:12]:
            page_text = page.extract_text() or ""
            if page_text:
                text_chunks.append(page_text)
        uri_links = _extract_uri_links(reader)
    except Exception:
        pass

    full_text = "\n".join(text_chunks)
    meta_blob = " ".join(part for part in (title, subject, author, creator) if part)
    for src in (full_text, meta_blob, "\n".join(uri_links)):
        if not src:
            continue
        for cid in _TEXT_CASE_ID_RE.findall(src):
            if any(ch.isdigit() for ch in cid):
                case_ids.add(cid.upper())
        for digest_hit in _TEXT_SHA256_RE.findall(src):
            sha_claims.add(digest_hit.lower())

    filtered_ids = sorted(cid for cid in case_ids if any(ch.isdigit() for ch in cid))[:8]
    return PdfInspectData(
        text=full_text,
        producer=producer,
        creator=creator,
        author=author,
        title=title,
        subject=subject,
        creation_date=creation_date,
        mod_date=mod_date,
        uri_links=tuple(dict.fromkeys(uri_links))[:20],
        case_ids=tuple(filtered_ids),
        sha256_claims=tuple(sorted(sha_claims))[:8],
    )


def _check_url_hazards(data: PdfInspectData) -> list[str]:
    scan_blob = "\n".join(part for part in (data.text, *data.uri_links) if part).strip()
    if not scan_blob:
        return []
    trust = run_trust_checks(scan_blob)
    warnings: list[str] = []
    seen_details: set[str] = set()
    flagged_hosts: set[str] = set()
    for ev in trust.evidence:
        if ev.rule_hint in _URL_WARNING_HINTS and ev.detail not in seen_details:
            seen_details.add(ev.detail)
            warnings.append(f"Suspicious or impersonated link inside PDF: {ev.detail}")
            for url in trust.urls_checked:
                host = (urlsplit(url).hostname or "").lower()
                if host and host in ev.detail:
                    flagged_hosts.add(host)
    for url in trust.urls_checked:
        host = (urlsplit(url).hostname or "").lower()
        if "cybercrime" in host and not host.endswith(".gov.in") and host not in flagged_hosts:
            flagged_hosts.add(host)
            warnings.append(
                f"Unofficial domain `{host}` mimics the 1930 / cybercrime.gov.in portal."
            )
    return warnings


_PSP_CANON_TRANS = str.maketrans({"i": "l", "1": "l", "0": "o"})


def _check_upi_homoglyphs(text: str) -> list[str]:
    by_canon: dict[str, set[str]] = {}
    for handle in _UPI_HANDLE_RE.findall(text):
        user, psp = handle.split("@", 1)
        canon = f"{user.lower()}@{psp.lower().translate(_PSP_CANON_TRANS)}"
        by_canon.setdefault(canon, set()).add(handle)
    warnings: list[str] = []
    for variants in by_canon.values():
        if len(variants) >= 2:
            joined = ", ".join(sorted(variants))
            warnings.append(
                f"Lookalike character mismatch in UPI handles ({joined}); verify exact PSP suffix."
            )
    return warnings


def _check_table_totals(text: str) -> list[str]:
    rows: list[tuple[int, float]] = []
    for line in text.splitlines():
        row_match = _ROW_AMOUNT_RE.match(line)
        if row_match:
            idx = int(row_match.group(1))
            amt = float(row_match.group(2).replace(",", ""))
            if idx == len(rows) + 1:
                rows.append((idx, amt))
            elif idx == 1:
                rows = [(1, amt)]
            continue
        tot_match = _TOTAL_LINE_RE.match(line)
        if tot_match and len(rows) >= 2:
            stated_total = float(tot_match.group(1).replace(",", ""))
            computed_sum = sum(val for _, val in rows)
            if abs(computed_sum - stated_total) >= 1.0:
                return [
                    f"Transaction table rows sum to Rs {computed_sum:,.0f}, "
                    f"contradicting stated Total Rs {stated_total:,.0f}."
                ]
            rows = []
    return []


def _check_invalid_dates(text: str) -> list[str]:
    warnings: list[str] = []
    for match in _DMY_DATE_RE.finditer(text):
        day_s, mon_s, year_s = match.groups()
        norm_mon = "Sep" if mon_s.lower() == "sept" else mon_s[:3].title()
        try:
            datetime.strptime(f"{int(day_s):02d}-{norm_mon}-{year_s}", "%d-%b-%Y")
        except ValueError:
            warnings.append(f"Impossible calendar date found in PDF: `{match.group(0)}`.")
    return warnings


def analyze_pdf_forensics(
    data: PdfInspectData,
    *,
    digest: str,
    server_known: bool,
) -> PdfForensicOutcome:
    """Detect metadata edits, unverified ScamHunter claims, fake links, and content anomalies."""
    id_blob = " ".join(
        (data.author, data.creator, data.title, data.subject, data.text[:2500])
    ).lower()
    claims_scamhunter = "scamhunter" in id_blob or (
        bool(data.case_ids) and bool(data.sha256_claims)
    )

    warnings: list[str] = []
    tampered = False

    if claims_scamhunter and data.producer and "reportlab" not in data.producer.lower():
        tampered = True
        warnings.append(
            f"PDF producer '{data.producer}' differs from ScamHunter's ReportLab builder "
            "(re-saved or edited with external software)."
        )

    c_norm = _norm_pdf_date(data.creation_date)
    m_norm = _norm_pdf_date(data.mod_date)
    if c_norm and m_norm and c_norm != m_norm:
        tampered = True
        warnings.append(
            f"PDF modification timestamp ({data.mod_date}) differs from creation timestamp "
            f"({data.creation_date})."
        )

    if claims_scamhunter and not server_known:
        if data.sha256_claims and digest.lower() not in data.sha256_claims:
            tampered = True
            warnings.append(
                f"Embedded SHA-256 ({data.sha256_claims[0][:16]}...) does not match file bytes "
                "or any complaint pack created on this server."
            )
        elif data.case_ids and not data.sha256_claims:
            warnings.append(
                f"References Case {data.case_ids[0]}, which was not generated on this server."
            )

    warnings.extend(_check_url_hazards(data))
    if _RECOVERY_FEE_RE.search(data.text):
        warnings.append(
            "PDF advises recovery-officer calls or a recovery processing fee "
            "(authentic 1930 / bank refunds never charge recovery fees)."
        )
    warnings.extend(_check_upi_homoglyphs(data.text))
    warnings.extend(_check_table_totals(data.text))
    warnings.extend(_check_invalid_dates(data.text))

    deduped = list(dict.fromkeys(warnings))
    return PdfForensicOutcome(
        claims_scamhunter=claims_scamhunter,
        tampered=tampered,
        warnings=deduped,
    )
