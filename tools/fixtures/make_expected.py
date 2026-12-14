import json
from pathlib import Path

from tools.fixtures.common import CASES_DIR, EXPECTED_DIR, REPO_DIR


def _write_expectation(
    case_id: str,
    category: str,
    case_file: Path,
    expected_verdict: str,
    must_fire: list[str] | None = None,
    must_not_fire: list[str] | None = None,
) -> None:
    payload = {
        "case_id": case_id,
        "category": category,
        "case_file": str(case_file.relative_to(REPO_DIR)),
        "expected_verdict": expected_verdict,
        "must_fire": must_fire or [],
        "must_not_fire": must_not_fire or [],
    }
    (EXPECTED_DIR / f"{case_id}.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def generate_expected() -> int:
    EXPECTED_DIR.mkdir(parents=True, exist_ok=True)
    for old in EXPECTED_DIR.glob("*.json"):
        old.unlink()

    count = 0

    for chat_path in sorted((CASES_DIR / "chat").glob("*.json")):
        data = json.loads(chat_path.read_text(encoding="utf-8"))
        label = str(data.get("label", ""))
        verdict = (
            "SUSPICIOUS"
            if label == "scam"
            else "NO_STRONG_EVIDENCE"
            if label == "benign"
            else "INCONCLUSIVE"
        )
        _write_expectation(chat_path.stem, "chat", chat_path, verdict)
        count += 1

    for call_path in sorted((CASES_DIR / "call").glob("*.txt")):
        stem = call_path.stem
        if stem.startswith("call_benign"):
            verdict = "NO_STRONG_EVIDENCE"
        elif stem.startswith("call_short"):
            verdict = "INCONCLUSIVE"
        else:
            verdict = "SUSPICIOUS"
        _write_expectation(stem, "call", call_path, verdict)
        count += 1

    for img_path in sorted((CASES_DIR / "image").iterdir()):
        if img_path.suffix.lower() not in (".png", ".jpg", ".jpeg", ".webp", ".heic"):
            continue
        stem = img_path.stem
        if stem.startswith(("shot_scam", "shot_variant")):
            verdict = "SUSPICIOUS"
        elif stem.startswith("shot_benign"):
            verdict = "NO_STRONG_EVIDENCE"
        else:
            verdict = "INCONCLUSIVE"
        _write_expectation(stem, "image", img_path, verdict)
        count += 1

    qr_verdicts = {
        "qr_01_refund_pay": ("SUSPICIOUS", ["qr.upi_pay_refund_story"]),
        "qr_02_merchant_plain": ("NO_STRONG_EVIDENCE", []),
        "qr_03_lookalike_url": ("SUSPICIOUS", ["url.typosquat"]),
        "qr_04_two_qrs": ("SUSPICIOUS", []),
        "qr_05_blurred": ("NO_STRONG_EVIDENCE", []),
        "qr_06_rotated_45": ("NO_STRONG_EVIDENCE", []),
        "qr_07_tel_scheme": ("NO_STRONG_EVIDENCE", []),
        "qr_08_brand_mismatch": ("SUSPICIOUS", []),
        "qr_09_huge_amount": ("NO_STRONG_EVIDENCE", []),
        "qr_10_malformed_upi": ("INCONCLUSIVE", []),
        "qr_11_in_chat": ("SUSPICIOUS", []),
        "qr_12_tiny_60px": ("NO_STRONG_EVIDENCE", []),
    }
    for qr_path in sorted((CASES_DIR / "qr").glob("*.png")):
        verdict, must_fire = qr_verdicts.get(qr_path.stem, ("INCONCLUSIVE", []))
        _write_expectation(qr_path.stem, "qr", qr_path, verdict, must_fire=must_fire)
        count += 1

    apk_verdicts = {
        "echallan_sms": ("SUSPICIOUS", ["apk.sms_perms_govt_label"]),
        "overlay_access": ("SUSPICIOUS", []),
        "installer": ("SUSPICIOUS", []),
        "bank_repack": ("SUSPICIOUS", []),
        "boot_sms": ("SUSPICIOUS", []),
        "notification_listener": ("SUSPICIOUS", []),
        "hindi_label": ("SUSPICIOUS", []),
        "injection_label": ("SUSPICIOUS", []),
        "benign_notes": ("NO_STRONG_EVIDENCE", []),
        "bank_genuine": ("NO_STRONG_EVIDENCE", []),
        "truncated": ("INCONCLUSIVE", []),
        "not_really": ("INCONCLUSIVE", []),
        "encrypted_entries": ("INCONCLUSIVE", []),
        "bomb_like": ("INCONCLUSIVE", []),
        "many_entries": ("INCONCLUSIVE", []),
    }
    for apk_path in sorted((CASES_DIR / "apk").glob("*.apk")):
        verdict, must_fire = apk_verdicts.get(apk_path.stem, ("INCONCLUSIVE", []))
        _write_expectation(apk_path.stem, "apk", apk_path, verdict, must_fire=must_fire)
        count += 1

    urls_file = CASES_DIR / "url" / "urls.json"
    if urls_file.exists():
        _write_expectation("urls", "url", urls_file, "SUSPICIOUS")
        count += 1

    return count


if __name__ == "__main__":
    total = generate_expected()
    print(f"Generated {total} golden expectations")
