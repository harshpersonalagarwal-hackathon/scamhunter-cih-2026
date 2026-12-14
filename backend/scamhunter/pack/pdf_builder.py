from __future__ import annotations

import hashlib
import html
import io
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from PIL import Image, ImageOps
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    Image as RLImage,
)
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from scamhunter.agents.qr import format_inr_amount

_FONTS_DIR = Path(__file__).resolve().parents[2] / "data" / "fonts"
_IST_TZ_OFFSET = timedelta(hours=5, minutes=30)
_FONTS_REGISTERED = False

_LABELS: dict[str, dict[str, str]] = {
    "en": {
        "brand_header": "ScamHunter - Golden-Hour 1930 Cyber Fraud Incident Pack",
        "sub_header": "National Cybercrime Helpline: 1930  |  Portal: https://cybercrime.gov.in",
        "operator_title": "What to tell the 1930 operator immediately",
        "operator_script": (
            "I want to report a digital fraud / unauthorized payment. Case reference {case_id}. "
            "Amount lost: Rs {amount_formatted}. Transaction UTR: {utr}. Time: {incident_ist}. "
            "Bank/App: {bank_or_app}. Suspect ID: {suspect_identifier}."
        ),
        "portal_steps_title": "Follow-up steps on cybercrime.gov.in",
        "portal_step_1": (
            "1. Call 1930 right away with the 12-digit UTR and amount above to freeze funds."
        ),
        "portal_step_2": (
            "2. Open https://cybercrime.gov.in, choose Report Other Cyber Crime, "
            "and upload this PDF."
        ),
        "portal_step_3": (
            "3. Ask your bank branch to mark a dispute/lien on UTR {utr} "
            "and change mobile/UPI PINs."
        ),
        "summary_title": "Incident and Transaction Summary",
        "col_field": "Field",
        "col_value": "Recorded Detail",
        "lbl_case_id": "Incident Pack ID",
        "lbl_generated": "Generated (IST / UTC)",
        "lbl_amount": "Amount Disputed",
        "lbl_utr": "12-digit UTR / RRN",
        "lbl_incident_time": "Transaction Time",
        "lbl_bank_app": "Bank / Payment App",
        "lbl_suspect": "Suspect Number / UPI / URL",
        "lbl_verdict": "Automated Risk Triage",
        "lbl_description": "Incident Summary",
        "evidence_title": "Technical Evidence Summary (Masked)",
        "reasons_title": "Key Risk Reasons",
        "masked_title": "Redacted Message / Input Excerpt",
        "attachments_title": "Attached Screenshots ({count})",
        "footer_line": "Case {case_id} | {generated_utc} | Manifest SHA-256: {manifest_sha256}",
    },
    "hi": {
        "brand_header": "ScamHunter - गोल्डन-आवर 1930 साइबर धोखाधड़ी शिकायत पैक",
        "sub_header": "राष्ट्रीय साइबर हेल्पलाइन: 1930  |  पोर्टल: https://cybercrime.gov.in",
        "operator_title": "1930 ऑपरेटर को तुरंत क्या बताएं",
        "operator_script": (
            "मुझे अभी हुई साइबर धोखाधड़ी की रिपोर्ट दर्ज करनी है। केस आईडी {case_id}। "
            "राशि: Rs {amount_formatted}। 12 अंकों का UTR: {utr}। समय: {incident_ist}। "
            "बैंक/ऐप: {bank_or_app}। संदिग्ध पहचान: {suspect_identifier}।"
        ),
        "portal_steps_title": "cybercrime.gov.in पर अगले जरूरी कदम",
        "portal_step_1": (
            "1. तुरंत 1930 पर कॉल करके ऊपर लिखा 12-अंकीय UTR और राशि बताएं ताकि पैसा फ्रीज हो सके।"
        ),
        "portal_step_2": (
            "2. https://cybercrime.gov.in खोलें, Report Other Cyber Crime चुनें और यह पीडीएफ अपलोड करें।"
        ),
        "portal_step_3": ("3. बैंक शाखा में UTR {utr} पर विवाद दर्ज कराएं और अपना UPI पिन बदलें।"),
        "summary_title": "घटना और लेन-देन विवरण",
        "col_field": "विवरण",
        "col_value": "दर्ज जानकारी",
        "lbl_case_id": "शिकायत पैक आईडी",
        "lbl_generated": "तैयार समय (IST / UTC)",
        "lbl_amount": "विवादित राशि",
        "lbl_utr": "12-अंकीय UTR / RRN",
        "lbl_incident_time": "लेन-देन समय",
        "lbl_bank_app": "बैंक / पेमेंट ऐप",
        "lbl_suspect": "संदिग्ध नंबर / UPI / लिंक",
        "lbl_verdict": "स्वचालित जांच परिणाम",
        "lbl_description": "घटना विवरण",
        "evidence_title": "तकनीकी साक्ष्य सारांश (गोपनीय जानकारी छिपी है)",
        "reasons_title": "प्रमुख चेतावनी कारण",
        "masked_title": "मास्क किया गया संदेश अंश",
        "attachments_title": "संलग्न स्क्रीनशॉट ({count})",
        "footer_line": "Case {case_id} | {generated_utc} | Manifest SHA-256: {manifest_sha256}",
    },
    "mr": {
        "brand_header": "ScamHunter - गोल्डन-अवर 1930 सायबर फसवणूक तक्रार संच",
        "sub_header": "राष्ट्रीय सायबर हेल्पलाइन: 1930  |  पोर्टल: https://cybercrime.gov.in",
        "operator_title": "1930 ऑपरेटरला तात्काळ काय सांगावे",
        "operator_script": (
            "मला ऑनलाइन आर्थिक फसवणुकीची तक्रार नोंदवायची आहे। केस आयडी {case_id}। "
            "रक्कम: Rs {amount_formatted}। 12 अंकी UTR: {utr}। वेळ: {incident_ist}। "
            "बँक/अ‍ॅप: {bank_or_app}। संशयास्पद आयडी: {suspect_identifier}।"
        ),
        "portal_steps_title": "cybercrime.gov.in वर पुढील पावले",
        "portal_step_1": (
            "1. ताबडतोब 1930 वर कॉल करून वरील 12 अंकी UTR आणि रक्कम सांगा जेणेकरून पैसे गोठवता येतील."
        ),
        "portal_step_2": (
            "2. https://cybercrime.gov.in वर जाऊन Report Other Cyber Crime निवडा "
            "आणि ही पीडीएफ जोडा."
        ),
        "portal_step_3": ("3. बँकेत UTR {utr} बद्दल तक्रार नोंदवा आणि आपला UPI पिन बदला."),
        "summary_title": "घटना आणि व्यवहार तपशील",
        "col_field": "तपशील",
        "col_value": "नोंदवलेली माहिती",
        "lbl_case_id": "तक्रार संच आयडी",
        "lbl_generated": "निर्मिती वेळ (IST / UTC)",
        "lbl_amount": "तक्रारीतील रक्कम",
        "lbl_utr": "12 अंकी UTR / RRN",
        "lbl_incident_time": "व्यवहाराची वेळ",
        "lbl_bank_app": "बँक / पेमेंट अ‍ॅप",
        "lbl_suspect": "संशयास्पद क्रमांक / UPI / लिंक",
        "lbl_verdict": "स्वयंचलित तपासणी निष्कर्ष",
        "lbl_description": "घटनेचा सारांश",
        "evidence_title": "तांत्रिक पुरावे सारांश (गोपनीय तपशील झाकलेला)",
        "reasons_title": "प्रमुख चेतावणी कारणे",
        "masked_title": "मास्क केलेला संदेश भाग",
        "attachments_title": "जोडलेले स्क्रीनशॉट ({count})",
        "footer_line": "Case {case_id} | {generated_utc} | Manifest SHA-256: {manifest_sha256}",
    },
}


@dataclass(frozen=True)
class PackAttachment:
    filename: str
    content_bytes: bytes


@dataclass(frozen=True)
class PackBuildInput:
    check_id: str
    amount_inr: float
    utr: str
    incident_time: datetime
    bank_or_app: str
    suspect_identifier: str
    description: str
    language: str
    verdict: str
    score: int
    summary: str
    masked_text: str | None = None
    reasons: Sequence[str] = field(default_factory=tuple)
    evidence_rows: Sequence[tuple[str, str, str]] = field(default_factory=tuple)
    attachments: Sequence[PackAttachment] = field(default_factory=tuple)
    generated_at: datetime | None = None


@dataclass(frozen=True)
class PackBuildOutput:
    case_id: str
    manifest_sha256: str
    pdf_sha256: str
    pdf_bytes: bytes
    complaint_text: str
    generated_at: datetime


def _ensure_fonts_registered() -> None:
    global _FONTS_REGISTERED
    if _FONTS_REGISTERED:
        return
    font_map = {
        "NotoSans": _FONTS_DIR / "NotoSans-Regular.ttf",
        "NotoSans-Bold": _FONTS_DIR / "NotoSans-Bold.ttf",
        "NotoDeva": _FONTS_DIR / "NotoSansDevanagari-Regular.ttf",
        "NotoDeva-Bold": _FONTS_DIR / "NotoSansDevanagari-Bold.ttf",
    }
    for name, path in font_map.items():
        if name not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(name, str(path)))
    _FONTS_REGISTERED = True


def _format_utc_and_ist(dt: datetime) -> tuple[str, str]:
    utc_dt = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    utc_dt = utc_dt.replace(microsecond=0)
    ist_dt = utc_dt + _IST_TZ_OFFSET
    return utc_dt.strftime("%Y-%m-%d %H:%M:%S UTC"), ist_dt.strftime("%Y-%m-%d %H:%M:%S IST")


def _contains_devanagari(text: str) -> bool:
    return any("\u0900" <= ch <= "\u097f" for ch in text)


def _markup_text(text: str, *, prefer_deva: bool = False, bold: bool = False) -> str:
    escaped = html.escape(text or "", quote=False)
    use_deva = prefer_deva or _contains_devanagari(text)
    if not use_deva:
        return escaped
    latin_font = "NotoSans-Bold" if bold else "NotoSans"
    return re.sub(
        r"([A-Za-z0-9@._:/?#&=%+(),\[\]-]+(?:\s+[A-Za-z0-9@._:/?#&=%+(),\[\]-]+)*)",
        rf'<font name="{latin_font}">\1</font>',
        escaped,
    )


def _normalize_screenshot_for_pdf(raw_bytes: bytes) -> bytes:
    """Downscale screenshot so up to 10 attachments stay well under 5 MB deterministically."""
    with Image.open(io.BytesIO(raw_bytes)) as opened:
        img = ImageOps.exif_transpose(opened).convert("RGB")
    if max(img.width, img.height) > 680:
        img.thumbnail((680, 680), Image.Resampling.LANCZOS)
    out = io.BytesIO()
    img.save(out, format="JPEG", quality=70, optimize=False)
    return out.getvalue()


def compute_manifest_sha256(manifest: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest for pack integrity verification."""
    canonical = json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_complaint_text(data: PackBuildInput, *, case_id: str, manifest_sha256: str) -> str:
    """Render ready-to-copy 1930 / cybercrime.gov.in complaint summary text."""
    lang = data.language if data.language in _LABELS else "en"
    t = _LABELS[lang]
    _, inc_ist = _format_utc_and_ist(data.incident_time)
    amount_formatted = format_inr_amount(data.amount_inr)
    script = t["operator_script"].format(
        case_id=case_id,
        amount_formatted=amount_formatted,
        utr=data.utr,
        incident_ist=inc_ist,
        bank_or_app=data.bank_or_app,
        suspect_identifier=data.suspect_identifier,
    )
    reasons_block = "\n".join(f"- {r}" for r in list(data.reasons)[:6]) or "- N/A"
    return (
        f"{script}\n\n"
        f"{t['lbl_verdict']}: {data.verdict} ({data.score}/100)\n"
        f"{t['lbl_description']}: {data.description}\n"
        f"{t['reasons_title']}:\n{reasons_block}\n"
        f"Manifest SHA-256: {manifest_sha256}"
    )


def build_pack_pdf(data: PackBuildInput) -> PackBuildOutput:
    """Build deterministic ReportLab complaint PDF in en/hi/mr with embedded Noto fonts."""
    _ensure_fonts_registered()

    lang = data.language if data.language in _LABELS else "en"
    t = _LABELS[lang]
    prefer_deva = lang in ("hi", "mr")

    now_utc = (data.generated_at or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    gen_utc_str, gen_ist_str = _format_utc_and_ist(now_utc)
    inc_utc_str, inc_ist_str = _format_utc_and_ist(data.incident_time)
    amount_formatted = format_inr_amount(data.amount_inr)

    normalized_shots: list[tuple[str, bytes, str]] = []
    for att in list(data.attachments)[:10]:
        norm_bytes = _normalize_screenshot_for_pdf(att.content_bytes)
        shot_sha = hashlib.sha256(norm_bytes).hexdigest()
        normalized_shots.append((att.filename, norm_bytes, shot_sha))

    base_manifest: dict[str, Any] = {
        "check_id": data.check_id,
        "amount_inr": round(float(data.amount_inr), 2),
        "utr": data.utr,
        "incident_time": inc_utc_str,
        "bank_or_app": data.bank_or_app.strip(),
        "suspect_identifier": data.suspect_identifier.strip(),
        "description": data.description.strip(),
        "language": lang,
        "verdict": data.verdict,
        "score": int(data.score),
        "masked_text": data.masked_text or "",
        "reasons": list(data.reasons),
        "evidence_rows": [list(row) for row in data.evidence_rows],
        "attachment_sha256s": [row[2] for row in normalized_shots],
        "generated_at": gen_utc_str,
    }
    base_digest = compute_manifest_sha256(base_manifest)
    case_id = f"SH-{base_digest[:8].upper()}"
    manifest_payload = {"case_id": case_id, **base_manifest}
    manifest_sha256 = compute_manifest_sha256(manifest_payload)

    base_font = "NotoDeva" if prefer_deva else "NotoSans"
    bold_font = "NotoDeva-Bold" if prefer_deva else "NotoSans-Bold"

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "PackTitle",
        parent=styles["Normal"],
        fontName=bold_font,
        fontSize=14,
        leading=19,
        textColor=colors.white,
    )
    sub_style = ParagraphStyle(
        "PackSub",
        parent=styles["Normal"],
        fontName=base_font,
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#e2f1ec"),
    )
    heading_style = ParagraphStyle(
        "PackHeading",
        parent=styles["Normal"],
        fontName=bold_font,
        fontSize=11,
        leading=15,
        textColor=colors.HexColor("#0f4c3a"),
        spaceBefore=6,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "PackBody",
        parent=styles["Normal"],
        fontName=base_font,
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1f2933"),
    )
    cell_bold_style = ParagraphStyle(
        "PackCellBold",
        parent=body_style,
        fontName=bold_font,
        fontSize=9,
        leading=12.5,
    )
    mono_style = ParagraphStyle(
        "PackMono",
        parent=styles["Normal"],
        fontName="NotoSans",
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#334155"),
    )

    def _p(text: str, style: ParagraphStyle = body_style, *, bold: bool = False) -> Paragraph:
        use_deva = prefer_deva or _contains_devanagari(text)
        active_style = style
        if use_deva and style.fontName in ("NotoSans", "NotoSans-Bold"):
            active_style = ParagraphStyle(
                f"Deva_{id(style)}_{bold}",
                parent=style,
                fontName="NotoDeva-Bold" if bold else "NotoDeva",
            )
        return Paragraph(_markup_text(text, prefer_deva=use_deva, bold=bold), active_style)

    story: list[Any] = []

    banner = Table(
        [
            [_p(t["brand_header"], title_style, bold=True)],
            [_p(t["sub_header"], sub_style)],
        ],
        colWidths=[176 * mm],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f4c3a")),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (0, 0), 9),
                ("BOTTOMPADDING", (0, 1), (0, 1), 9),
            ]
        )
    )
    story.extend([banner, Spacer(1, 5 * mm)])

    op_script = t["operator_script"].format(
        case_id=case_id,
        amount_formatted=amount_formatted,
        utr=data.utr,
        incident_ist=inc_ist_str,
        bank_or_app=data.bank_or_app,
        suspect_identifier=data.suspect_identifier,
    )
    action_box = Table(
        [
            [_p(t["operator_title"], heading_style, bold=True)],
            [_p(op_script, body_style)],
            [_p(t["portal_steps_title"], cell_bold_style, bold=True)],
            [_p(t["portal_step_1"].format(utr=data.utr), body_style)],
            [_p(t["portal_step_2"], body_style)],
            [_p(t["portal_step_3"].format(utr=data.utr), body_style)],
        ],
        colWidths=[176 * mm],
    )
    action_box.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fff8eb")),
                ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#c2410c")),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.extend([action_box, Spacer(1, 5 * mm)])

    story.append(_p(t["summary_title"], heading_style, bold=True))
    summary_rows: list[list[Any]] = [
        [
            _p(t["col_field"], cell_bold_style, bold=True),
            _p(t["col_value"], cell_bold_style, bold=True),
        ],
        [_p(t["lbl_case_id"]), _p(case_id, bold=True)],
        [_p(t["lbl_generated"]), _p(f"{gen_ist_str} ({gen_utc_str})")],
        [_p(t["lbl_amount"]), _p(f"INR {amount_formatted}", bold=True)],
        [_p(t["lbl_utr"]), _p(data.utr, mono_style)],
        [_p(t["lbl_incident_time"]), _p(f"{inc_ist_str} ({inc_utc_str})")],
        [_p(t["lbl_bank_app"]), _p(data.bank_or_app)],
        [_p(t["lbl_suspect"]), _p(data.suspect_identifier)],
        [_p(t["lbl_verdict"]), _p(f"{data.verdict} (score {data.score}/100)")],
        [_p(t["lbl_description"]), _p(data.description)],
    ]
    summary_table = Table(summary_rows, colWidths=[52 * mm, 124 * mm])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e7f3ef")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.extend([summary_table, Spacer(1, 4 * mm)])

    if data.reasons:
        story.append(_p(t["reasons_title"], heading_style, bold=True))
        for reason in data.reasons:
            story.append(_p(f"- {reason}", body_style))
        story.append(Spacer(1, 3 * mm))

    if data.evidence_rows:
        story.append(_p(t["evidence_title"], heading_style, bold=True))
        ev_rows: list[list[Any]] = [
            [
                _p("Source", cell_bold_style, bold=True),
                _p("Finding", cell_bold_style, bold=True),
                _p("Detail", cell_bold_style, bold=True),
            ]
        ]
        for src, title, detail in list(data.evidence_rows)[:12]:
            ev_rows.append([_p(src, mono_style), _p(title), _p(detail, mono_style)])
        ev_table = Table(ev_rows, colWidths=[24 * mm, 58 * mm, 94 * mm])
        ev_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                ]
            )
        )
        story.extend([ev_table, Spacer(1, 4 * mm)])

    if data.masked_text:
        story.append(_p(t["masked_title"], heading_style, bold=True))
        story.append(_p(data.masked_text[:1200], mono_style))
        story.append(Spacer(1, 4 * mm))

    if normalized_shots:
        story.append(
            _p(t["attachments_title"].format(count=len(normalized_shots)), heading_style, bold=True)
        )
        for fname, jpg_bytes, shot_sha in normalized_shots:
            story.append(_p(f"{fname} (SHA-256: {shot_sha[:16]}...)", mono_style))
            with Image.open(io.BytesIO(jpg_bytes)) as im:
                iw, ih = im.size
            max_w = 120 * mm
            scale = min(1.0, max_w / max(1, iw))
            story.append(RLImage(io.BytesIO(jpg_bytes), width=iw * scale, height=ih * scale))
            story.append(Spacer(1, 3 * mm))

    footer_str = t["footer_line"].format(
        case_id=case_id,
        generated_utc=gen_utc_str,
        manifest_sha256=manifest_sha256,
    )

    def _draw_page_chrome(pdf_canvas: Any, doc: Any) -> None:
        pdf_canvas.saveState()
        pdf_canvas.setCreator("ScamHunter 1930 Pack Builder")
        pdf_canvas.setAuthor("ScamHunter")
        pdf_canvas.setTitle(f"ScamHunter Complaint Pack {case_id}")
        pdf_canvas.setSubject(f"{case_id}:{manifest_sha256}")
        pdf_canvas.setFont("NotoSans", 7.5)
        pdf_canvas.setFillColor(colors.HexColor("#475569"))
        pdf_canvas.drawString(17 * mm, 12 * mm, footer_str)
        pdf_canvas.drawRightString(A4[0] - 17 * mm, 12 * mm, f"Page {doc.page}")
        pdf_canvas.restoreState()

    pdf_buf = io.BytesIO()
    doc = SimpleDocTemplate(
        pdf_buf,
        pagesize=A4,
        leftMargin=17 * mm,
        rightMargin=17 * mm,
        topMargin=15 * mm,
        bottomMargin=20 * mm,
        invariant=1,
    )
    doc.build(story, onFirstPage=_draw_page_chrome, onLaterPages=_draw_page_chrome)
    pdf_bytes = pdf_buf.getvalue()
    pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
    complaint_text = build_complaint_text(data, case_id=case_id, manifest_sha256=manifest_sha256)

    return PackBuildOutput(
        case_id=case_id,
        manifest_sha256=manifest_sha256,
        pdf_sha256=pdf_sha,
        pdf_bytes=pdf_bytes,
        complaint_text=complaint_text,
        generated_at=now_utc,
    )
