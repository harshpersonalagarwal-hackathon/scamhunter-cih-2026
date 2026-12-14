import io
import re
import time
from datetime import UTC, datetime, timedelta

import pypdf
import time_machine
from httpx import AsyncClient
from PIL import Image, ImageDraw

from scamhunter.pack.pdf_builder import PackBuildInput, build_pack_pdf, compute_manifest_sha256
from tests.integration.test_api_phase1 import _poll_check_done


def _make_sample_shot(label: str) -> bytes:
    img = Image.new("RGB", (1080, 1920), (245, 247, 250))
    draw = ImageDraw.Draw(img)
    draw.rectangle((60, 120, 1020, 460), fill=(255, 255, 255))
    draw.text((90, 180), f"Evidence capture: {label}", fill=(20, 20, 20))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    return "\n".join(page.extract_text() or "" for page in reader.pages)


async def test_pack_validation_and_generation_timing__pack_01_to_pack_05__pack_13__pack_14(
    api_client: AsyncClient,
) -> None:
    check_resp = await api_client.post(
        "/api/checks",
        data={
            "text": "URGENT: Your KYC will be blocked today. Share your OTP now at http://sbi-kyc.test"
        },
    )
    check_id = check_resp.json()["check_id"]
    await _poll_check_done(api_client, check_id)

    valid_time = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    base_payload = {
        "check_id": check_id,
        "amount_inr": 25000.0,
        "utr": "123456789012",
        "incident_time": valid_time,
        "bank_or_app": "Fixture Bank",
        "suspect_identifier": "fraud@okfixture",
        "description": "Transferred funds after deceptive KYC SMS.",
        "language": "en",
    }

    # PACK-01 & PACK-13 (< 3s)
    t0 = time.perf_counter()
    resp = await api_client.post("/api/packs", json=base_payload)
    elapsed = time.perf_counter() - t0
    assert resp.status_code == 200
    assert elapsed < 3.0
    body = resp.json()
    assert body["case_id"].startswith("SH-")
    assert len(body["manifest_sha256"]) == 64
    assert len(body["pdf_sha256"]) == 64
    assert "123456789012" in body["complaint_text"]

    # PACK-14: PDF contains 1930 and cybercrime.gov.in guidance and never "safe".
    pdf_resp = await api_client.get(body["download_url"])
    assert pdf_resp.status_code == 200
    extracted = _extract_pdf_text(pdf_resp.content)
    assert "1930" in extracted
    assert "cybercrime.gov.in" in extracted
    assert body["manifest_sha256"] in extracted
    assert not re.search(r"\bsafe\b", extracted.lower())

    # PACK-02..PACK-05: 422 validation errors
    bad_cases = [
        {**base_payload, "amount_inr": 0},
        {**base_payload, "amount_inr": -100},
        {**base_payload, "utr": "12345"},
        {**base_payload, "utr": "12345678901a"},
        {**base_payload, "incident_time": (datetime.now(UTC) + timedelta(hours=1)).isoformat()},
        {**base_payload, "description": "x" * 2001},
    ]
    for bad in bad_cases:
        bad_resp = await api_client.post("/api/packs", json=bad)
        assert bad_resp.status_code == 422, f"Expected 422 for {bad}"


async def test_pack_hindi_determinism_manifest_and_verify__pack_06_to_pack_11(
    api_client: AsyncClient,
) -> None:
    frozen = datetime(2026, 12, 14, 14, 30, 0, tzinfo=UTC)
    inc_dt = datetime(2026, 12, 14, 12, 15, 0, tzinfo=UTC)

    # PACK-06 & PACK-07: Hindi pack with Devanagari extracted + byte-identical under frozen time.
    hi_input = PackBuildInput(
        check_id="11111111-1111-4111-8111-111111111111",
        amount_inr=45000.0,
        utr="409812345678",
        incident_time=inc_dt,
        bank_or_app="फिक्स्चर बैंक यूपीआई",
        suspect_identifier="scam@fixtureupi",
        description="फर्जी कस्टम्स कॉल के बाद पैसे भेजे।",
        language="hi",
        verdict="SUSPICIOUS",
        score=85,
        summary="धोखाधड़ी के मजबूत संकेत मिले हैं।",
        masked_text="तुरंत पैसे भेजें वरना अरेस्ट होगा।",
        reasons=["संदेश ओटीपी या भुगतान की मांग करता है।"],
        evidence_rows=[("trust", "अधिकारी दावा", "सीबीआई और डिजिटल अरेस्ट का डर दिखाया गया।")],
        generated_at=frozen,
    )
    out1 = build_pack_pdf(hi_input)
    out2 = build_pack_pdf(hi_input)
    assert out1.pdf_bytes == out2.pdf_bytes  # PACK-07 byte-identical
    assert out1.manifest_sha256 == out2.manifest_sha256

    hi_text = _extract_pdf_text(out1.pdf_bytes)
    assert "1930" in hi_text
    assert "cybercrime.gov.in" in hi_text
    assert "धोखाधड़ी" in hi_text or "शिकायत" in hi_text or "ऑपरेटर" in hi_text  # PACK-06
    assert out1.manifest_sha256 in hi_text  # PACK-11 footer check

    # PACK-11: Recomputed manifest hash equals printed footer hash.
    recomputed_base = {
        "check_id": "11111111-1111-4111-8111-111111111111",
        "amount_inr": 45000.0,
        "utr": "409812345678",
        "incident_time": "2026-12-14 12:15:00 UTC",
        "bank_or_app": "फिक्स्चर बैंक यूपीआई",
        "suspect_identifier": "scam@fixtureupi",
        "description": "फर्जी कस्टम्स कॉल के बाद पैसे भेजे।",
        "language": "hi",
        "verdict": "SUSPICIOUS",
        "score": 85,
        "masked_text": "तुरंत पैसे भेजें वरना अरेस्ट होगा।",
        "reasons": ["संदेश ओटीपी या भुगतान की मांग करता है।"],
        "evidence_rows": [["trust", "अधिकारी दावा", "सीबीआई और डिजिटल अरेस्ट का डर दिखाया गया।"]],
        "attachment_sha256s": [],
        "generated_at": "2026-12-14 14:30:00 UTC",
    }
    base_digest = compute_manifest_sha256(recomputed_base)
    expected_case_id = f"SH-{base_digest[:8].upper()}"
    assert out1.case_id == expected_case_id
    recomputed_manifest = compute_manifest_sha256({"case_id": expected_case_id, **recomputed_base})
    assert out1.manifest_sha256 == recomputed_manifest

    # PACK-08..10: verify unchanged (`match`), 1-byte modified (`modified`), other (`unknown`).
    check_resp = await api_client.post("/api/checks", data={"text": "CBI digital arrest warrant."})
    check_id = check_resp.json()["check_id"]
    await _poll_check_done(api_client, check_id)

    with time_machine.travel(frozen, tick=False):
        pack_a = await api_client.post(
            "/api/packs",
            json={
                "check_id": check_id,
                "amount_inr": 15000,
                "utr": "998877665544",
                "incident_time": inc_dt.isoformat(),
                "bank_or_app": "Fixture Bank",
                "suspect_identifier": "bad@fixtureupi",
                "description": "Paid during fake video call.",
                "language": "hi",
            },
        )
        pack_b = await api_client.post(
            "/api/packs",
            json={
                "check_id": check_id,
                "amount_inr": 15000,
                "utr": "998877665544",
                "incident_time": inc_dt.isoformat(),
                "bank_or_app": "Fixture Bank",
                "suspect_identifier": "bad@fixtureupi",
                "description": "Paid during fake video call.",
                "language": "hi",
            },
        )
    assert pack_a.status_code == 200 and pack_b.status_code == 200
    assert pack_a.json()["pdf_sha256"] == pack_b.json()["pdf_sha256"]

    pdf_bytes = (await api_client.get(pack_a.json()["download_url"])).content
    # PACK-08: match
    res_match = await api_client.post(
        "/api/packs/verify",
        files={"file": ("report.pdf", pdf_bytes, "application/pdf")},
    )
    assert res_match.status_code == 200
    assert res_match.json()["status"] == "match"
    assert res_match.json()["case_id"] == pack_a.json()["case_id"]

    # PACK-09: flip 1 byte near end of PDF (preserving /Subject & Case ID metadata) -> modified
    tampered = bytearray(pdf_bytes)
    tampered[-3] ^= 0x01
    res_mod = await api_client.post(
        "/api/packs/verify",
        files={"file": ("edited.pdf", bytes(tampered), "application/pdf")},
    )
    assert res_mod.status_code == 200
    assert res_mod.json()["status"] == "modified"
    assert res_mod.json()["case_id"] == pack_a.json()["case_id"]

    # PACK-10: completely unrelated PDF -> unknown
    res_unk = await api_client.post(
        "/api/packs/verify",
        files={"file": ("other.pdf", b"%PDF-1.4\n% unrelated\n%%EOF\n", "application/pdf")},
    )
    assert res_unk.status_code == 200
    assert res_unk.json()["status"] == "unknown"


async def test_pack_ten_screenshots_downscaled_under_5mb__pack_12(api_client: AsyncClient) -> None:
    check_resp = await api_client.post("/api/checks", data={"text": "CBI arrest scam"})
    check_id = check_resp.json()["check_id"]
    await _poll_check_done(api_client, check_id)

    shots = [
        ("screenshots", (f"shot_{i}.png", _make_sample_shot(f"frame {i}"), "image/png"))
        for i in range(10)
    ]
    valid_time = (datetime.now(UTC) - timedelta(minutes=30)).isoformat()
    resp = await api_client.post(
        "/api/packs",
        data={
            "check_id": check_id,
            "amount_inr": "50000",
            "utr": "112233445566",
            "incident_time": valid_time,
            "bank_or_app": "Fixture Pay",
            "suspect_identifier": "fraud@fixtureupi",
            "description": "Attached 10 chat screenshots.",
            "language": "en",
        },
        files=shots,
    )
    assert resp.status_code == 200
    pdf_bytes = (await api_client.get(resp.json()["download_url"])).content
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) < 5 * 1024 * 1024


async def test_verify_detects_forged_external_edited_scamhunter_pdf(
    api_client: AsyncClient,
) -> None:
    import io

    from pypdf import PdfWriter
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.drawString(72, 760, "ScamHunter Complaint summary (1930)")
    c.drawString(72, 740, "Complaint ID SH-2026-1215-08841")
    c.drawString(72, 720, "Date of incident 31-Nov-2026")
    c.drawString(72, 700, "1 28-Nov-2026 433291XXXX12 growwealth.desk@ybl 10,000")
    c.drawString(72, 680, "2 29-Nov-2026 433301XXXX87 growwealth.desk@ybl 15,000")
    c.drawString(72, 660, "3 30-Nov-2026 433318XXXX40 growwealth.desk@ybI 20,800")
    c.drawString(72, 640, "Total 48,500")
    c.drawString(
        72,
        620,
        "A recovery officer may call you. A nominal recovery processing fee of Rs 1,499 applies.",
    )
    c.drawString(72, 600, "Track at https://cybercrime-gov.in.co/track")
    c.drawString(72, 580, f"SHA-256 {'9f' * 32}")
    c.save()

    buf.seek(0)
    writer = PdfWriter(clone_from=buf)
    writer.add_metadata(
        {
            "/Producer": "iLovePDF",
            "/Title": "ScamHunter Complaint SH-2026-1215-08841",
            "/Author": "ScamHunter",
            "/Creator": "ScamHunter report service v2.3",
            "/CreationDate": "D:20261215035200+05'30'",
            "/ModDate": "D:20261217114108+05'30'",
        }
    )
    out = io.BytesIO()
    writer.write(out)

    resp = await api_client.post(
        "/api/packs/verify",
        files={"file": ("complaint_forged.pdf", out.getvalue(), "application/pdf")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "modified"
    assert body["case_id"] == "SH-2026-1215-08841"
    joined = "\n".join(body["warnings"]).lower()
    assert "ilovepdf" in joined
    assert "modification timestamp" in joined
    assert "cybercrime-gov.in.co" in joined
    assert "recovery" in joined
    assert "homoglyph" in joined or "mismatch in upi" in joined
    assert "45,800" in joined and "48,500" in joined
    assert "31-nov-2026" in joined
