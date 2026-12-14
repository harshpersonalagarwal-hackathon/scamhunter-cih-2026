import difflib
import subprocess
from pathlib import Path
from unittest.mock import patch

from scamhunter.intake.ocr import (
    check_tesseract_langs,
    extract_text_from_image,
    preprocess_image,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "fixtures" / "cases" / "image"
QR_DIR = REPO_ROOT / "fixtures" / "cases" / "qr"


def _char_accuracy(expected: str, actual: str) -> float:
    exp_norm = " ".join(expected.split())
    act_norm = " ".join(actual.split())
    return difflib.SequenceMatcher(None, exp_norm, act_norm).ratio()


def test_ocr_clean_english_chat_accuracy__ocr_01() -> None:
    gt = (IMG_DIR / "shot_benign_31_benign_01.txt").read_text(encoding="utf-8")
    res = extract_text_from_image(IMG_DIR / "shot_benign_31_benign_01.png")
    assert not res.failed
    assert _char_accuracy(gt, res.text) >= 0.95


def test_ocr_hindi_chat_accuracy__ocr_02() -> None:
    gt = (IMG_DIR / "shot_scam_03_customs_02.txt").read_text(encoding="utf-8")
    res = extract_text_from_image(IMG_DIR / "shot_scam_03_customs_02.png")
    assert not res.failed
    assert _char_accuracy(gt, res.text) >= 0.85


def test_ocr_marathi_chat_accuracy__ocr_03() -> None:
    gt = (IMG_DIR / "shot_scam_14_electricity_03.txt").read_text(encoding="utf-8")
    res = extract_text_from_image(IMG_DIR / "shot_scam_14_electricity_03.png")
    assert not res.failed
    assert _char_accuracy(gt, res.text) >= 0.85


def test_ocr_hinglish_accuracy__ocr_04() -> None:
    gt = (IMG_DIR / "shot_scam_invest_01.txt").read_text(encoding="utf-8")
    res = extract_text_from_image(IMG_DIR / "shot_scam_invest_01.png")
    assert not res.failed
    assert _char_accuracy(gt, res.text) >= 0.90


def test_ocr_jpeg_quality_30_accuracy__ocr_05() -> None:
    gt = (IMG_DIR / "shot_variant_jpeg30.txt").read_text(encoding="utf-8")
    res = extract_text_from_image(IMG_DIR / "shot_variant_jpeg30.jpg")
    assert not res.failed
    assert _char_accuracy(gt, res.text) >= 0.85


def test_ocr_missing_language_file_reported__ocr_06() -> None:
    with patch(
        "scamhunter.intake.ocr.check_tesseract_langs", return_value=(["eng"], ["hin", "mar"])
    ):
        res = extract_text_from_image(IMG_DIR / "shot_benign_31_benign_01.png")
    assert "hin" in res.missing_langs
    assert "mar" in res.missing_langs
    assert not res.failed


def test_ocr_engine_failure_handled__ocr_07() -> None:
    with patch(
        "scamhunter.intake.ocr.check_tesseract_langs", return_value=([], ["eng", "hin", "mar"])
    ):
        res = extract_text_from_image(IMG_DIR / "shot_benign_31_benign_01.png")
    assert res.failed is True
    assert res.text == ""


def test_ocr_timeout_15s_handled__ocr_08() -> None:
    prep = preprocess_image(IMG_DIR / "shot_benign_31_benign_01.png")
    with (
        patch(
            "scamhunter.intake.ocr.check_tesseract_langs", return_value=(["eng", "hin", "mar"], [])
        ),
        patch(
            "scamhunter.intake.ocr.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="tesseract", timeout=15.0),
        ),
    ):
        res = extract_text_from_image(prep, timeout_seconds=15.0)
    assert res.failed is True
    assert res.timed_out is True


def test_ocr_reads_text_on_qr_chat_and_ignores_status_bar__ocr_09__ocr_10() -> None:
    res = extract_text_from_image(QR_DIR / "qr_11_in_chat.png")
    assert not res.failed
    assert "cashback" in res.text.lower() or "rs 2500" in res.text.lower()

    chat_res = extract_text_from_image(IMG_DIR / "shot_benign_31_benign_01.png")
    assert "5G" not in chat_res.text
    assert "84%" not in chat_res.text


def test_heic_and_webp_screenshots_ocrd__int_09__int_10() -> None:
    gt_heic = (IMG_DIR / "shot_variant_heic.txt").read_text(encoding="utf-8")
    res_heic = extract_text_from_image(IMG_DIR / "shot_variant_heic.heic")
    assert _char_accuracy(gt_heic, res_heic.text) >= 0.85

    gt_webp = (IMG_DIR / "shot_variant_webp.txt").read_text(encoding="utf-8")
    res_webp = extract_text_from_image(IMG_DIR / "shot_variant_webp.webp")
    assert _char_accuracy(gt_webp, res_webp.text) >= 0.85


def test_blank_and_1x1_and_8000x8000_and_rot90_and_bubbles_and_dark__int_13_to_18() -> None:
    res_blank = extract_text_from_image(IMG_DIR / "shot_edge_blank.png")
    assert res_blank.text == ""

    res_1x1 = extract_text_from_image(IMG_DIR / "shot_edge_1x1.png")
    assert res_1x1.text == ""
    assert not res_1x1.failed

    prep_8000 = preprocess_image(IMG_DIR / "shot_edge_8000.png")
    assert max(prep_8000.width, prep_8000.height) <= 2400

    gt_rot = (IMG_DIR / "shot_variant_rot90.txt").read_text(encoding="utf-8")
    res_rot = extract_text_from_image(IMG_DIR / "shot_variant_rot90.png")
    assert res_rot.rotation_degrees in (90, 270)
    assert _char_accuracy(gt_rot, res_rot.text) >= 0.85

    # Two-party benign chat separates incoming sender bubble from own reply bubble (INT-17).
    res_chat = extract_text_from_image(IMG_DIR / "shot_benign_31_benign_01.png")
    speakers = {b.speaker for b in res_chat.bubbles}
    assert "sender" in speakers
    assert "own" in speakers

    # Dark-mode screenshot is detected and read cleanly (INT-18).
    gt_dark = (IMG_DIR / "shot_scam_04_customs_03.txt").read_text(encoding="utf-8")
    res_dark = extract_text_from_image(IMG_DIR / "shot_scam_04_customs_03.png")
    assert res_dark.is_dark_mode is True
    assert _char_accuracy(gt_dark, res_dark.text) >= 0.90

    avail, missing = check_tesseract_langs()
    assert "eng" in avail
    assert missing == []
