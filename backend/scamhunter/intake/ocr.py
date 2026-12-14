import io
import os
import re
import shutil
import subprocess
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageOps, ImageStat
from pillow_heif import register_heif_opener

from scamhunter.logging import get_logger

register_heif_opener()

log = get_logger(__name__)

_REQUIRED_LANGS = ("eng", "hin", "mar")
_MIN_SHORT_SIDE = 1500
_MAX_OCR_DIM = 1800
_MAX_DOWNSCALE_DIM = 2400
_MAX_UPSCALED_LONG_DIM = 3400
_MIN_READABLE_DIM = 16
_LOW_CONFIDENCE_THRESHOLD = 55.0


def _tesseract_env() -> dict[str, str]:
    env = os.environ.copy()
    env.setdefault("OMP_THREAD_LIMIT", "1")
    return env


_STATUS_BAR_TOKEN_RE = re.compile(r"^(?:\d{1,2}:\d{2}|[345]G|LTE|\d{1,3}%)$", re.IGNORECASE)
_TIMESTAMP_ONLY_RE = re.compile(r"^\d{1,2}:\d{2}(?:\s*(?:AM|PM))?$", re.IGNORECASE)
_DATE_DIVIDER_RE = re.compile(
    r"^(?:today|yesterday|today'?s messages|unread|आज|कल|आजचे\s+संदेश)$",
    re.IGNORECASE,
)
_READ_RECEIPT_ONLY_RE = re.compile(
    r"^(?:[✓✔☑]{1,2}|vv|read|delivered|seen|sent)$",
    re.IGNORECASE,
)
_TRAILING_RECEIPT_RE = re.compile(
    r"(?:\s+\d{1,2}:\d{2}(?:\s*(?:AM|PM))?)?(?:\s*(?:[✓✔☑]{1,2}|vv))+$",
    re.IGNORECASE,
)
_ROTATE_RE = re.compile(r"Rotate:\s*(\d+)")
_CONF_RE = re.compile(r"Orientation confidence:\s*([0-9.]+)")


@dataclass(frozen=True)
class ChatBubble:
    speaker: str  # "sender" | "own"
    text: str
    confidence: float = 100.0


@dataclass(frozen=True)
class PreprocessedImage:
    width: int
    height: int
    too_small: bool
    is_dark_mode: bool
    rotation_degrees: int
    ocr_png_bytes: bytes
    raw_png_bytes: bytes


@dataclass(frozen=True)
class OcrResult:
    text: str
    sender_text: str
    bubbles: list[ChatBubble] = field(default_factory=list)
    mean_confidence: float = 0.0
    line_confidences: list[float] = field(default_factory=list)
    psm_used: int = 6
    low_confidence: bool = False
    engine: str = "tesseract"
    rotation_degrees: int = 0
    is_dark_mode: bool = False
    missing_langs: list[str] = field(default_factory=list)
    timed_out: bool = False
    failed: bool = False
    error: str | None = None


def check_tesseract_langs(
    required: tuple[str, ...] = _REQUIRED_LANGS,
) -> tuple[list[str], list[str]]:
    """Return (available_langs, missing_required_langs) from installed Tesseract binary."""
    if shutil.which("tesseract") is None:
        return [], list(required)
    try:
        proc = subprocess.run(
            ["tesseract", "--list-langs"],
            capture_output=True,
            timeout=5.0,
            check=False,
            env=_tesseract_env(),
        )
    except (subprocess.TimeoutExpired, OSError):
        return [], list(required)

    raw = proc.stdout.decode("utf-8", errors="replace")
    available = [
        line.strip()
        for line in raw.splitlines()[1:]
        if line.strip() and not line.strip().startswith("List of")
    ]
    missing = [lang for lang in required if lang not in available]
    return available, missing


def _detect_osd_rotation(png_bytes: bytes) -> int:
    try:
        proc = subprocess.run(
            ["tesseract", "stdin", "stdout", "--psm", "0"],
            input=png_bytes,
            capture_output=True,
            timeout=5.0,
            check=False,
            env=_tesseract_env(),
        )
    except (subprocess.TimeoutExpired, OSError):
        return 0
    if proc.returncode != 0:
        return 0
    out = proc.stdout.decode("utf-8", errors="replace")
    rot_match = _ROTATE_RE.search(out)
    conf_match = _CONF_RE.search(out)
    if not rot_match:
        return 0
    degrees = int(rot_match.group(1))
    conf = float(conf_match.group(1)) if conf_match else 0.0
    if degrees in (90, 180, 270) and conf >= 1.5:
        return degrees
    return 0


def _to_png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _mask_verified_qr_regions(gray_png_bytes: bytes) -> bytes:
    """White-out verified QR code polygons before OCR so grid modules do not emit noise text."""
    arr = np.frombuffer(gray_png_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_GRAYSCALE)
    if img is None or img.size == 0:
        return gray_png_bytes
    detector = cv2.QRCodeDetector()
    ok, infos, points, _ = detector.detectAndDecodeMulti(img)
    if not ok or points is None or infos is None:
        return gray_png_bytes
    h, w = img.shape[:2]
    masked = False
    for idx, decoded in enumerate(infos):
        if not decoded or not decoded.strip() or idx >= len(points):
            continue
        pts = points[idx]
        xs = [float(pt[0]) for pt in pts]
        ys = [float(pt[1]) for pt in pts]
        pad = 24
        x1 = max(0, int(min(xs)) - pad)
        y1 = max(0, int(min(ys)) - pad)
        x2 = min(w, int(max(xs)) + pad)
        y2 = min(h, int(max(ys)) + pad)
        cv2.rectangle(img, (x1, y1), (x2, y2), color=255, thickness=-1)
        masked = True
    if not masked:
        return gray_png_bytes
    ok_enc, buf = cv2.imencode(".png", img)
    return buf.tobytes() if ok_enc else gray_png_bytes


def _projection_variance(fg_bitmap: np.ndarray, angle: float) -> float:
    if angle == 0.0:
        rotated = fg_bitmap
    else:
        sh, sw = fg_bitmap.shape[:2]
        mat = cv2.getRotationMatrix2D((sw / 2.0, sh / 2.0), angle, 1.0)
        rotated = cv2.warpAffine(fg_bitmap, mat, (sw, sh), flags=cv2.INTER_NEAREST, borderValue=0)
    proj = rotated.sum(axis=1, dtype=np.float64)
    return float(np.var(proj))


def _deskew_gray(gray_arr: np.ndarray) -> np.ndarray:
    """Correct real page tilt (1.2-10 deg) via projection variance without skewing flat shots."""
    h, w = gray_arr.shape[:2]
    scale = min(1.0, 560.0 / max(h, w))
    small_w = max(1, int(round(w * scale)))
    small_h = max(1, int(round(h * scale)))
    small = cv2.resize(gray_arr, (small_w, small_h), interpolation=cv2.INTER_AREA)
    _, fg = cv2.threshold(small, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    fg_px = int(np.count_nonzero(fg))
    if fg_px < 40 or fg_px > int(fg.size * 0.6):
        return gray_arr

    zero_score = _projection_variance(fg, 0.0)
    if zero_score <= 0.0:
        return gray_arr

    coarse_angles = (-8.0, -6.0, -5.0, -4.0, -3.0, -2.0, -1.5, 1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0)
    best_angle = 0.0
    best_score = zero_score
    for candidate in coarse_angles:
        score = _projection_variance(fg, candidate)
        if score > best_score:
            best_score = score
            best_angle = candidate

    # Require a decisive horizontal-line sharpness gain over 0 deg so flat UI shots never warp.
    if abs(best_angle) < 1.2 or best_score <= zero_score * 1.15:
        return gray_arr

    for delta in (-0.8, -0.4, 0.4, 0.8):
        refined = best_angle + delta
        if 1.2 <= abs(refined) <= 10.0:
            score = _projection_variance(fg, refined)
            if score > best_score:
                best_score = score
                best_angle = refined

    mat = cv2.getRotationMatrix2D((w / 2.0, h / 2.0), best_angle, 1.0)
    return cv2.warpAffine(
        gray_arr,
        mat,
        (w, h),
        flags=cv2.INTER_CUBIC,
        borderMode=cv2.BORDER_REPLICATE,
    )


def _normalize_ocr_dimensions(img: Image.Image) -> Image.Image:
    short = min(img.width, img.height)
    long = max(img.width, img.height)
    if short < _MIN_SHORT_SIDE:
        scale = min(_MIN_SHORT_SIDE / short, _MAX_UPSCALED_LONG_DIM / long)
        if scale > 1.0:
            return img.resize(
                (max(1, round(img.width * scale)), max(1, round(img.height * scale))),
                Image.Resampling.LANCZOS,
            )
        return img
    if long > _MAX_DOWNSCALE_DIM:
        resized = img.copy()
        resized.thumbnail((_MAX_OCR_DIM, _MAX_OCR_DIM), Image.Resampling.LANCZOS)
        return resized
    return img


def preprocess_image(source: bytes | Path) -> PreprocessedImage:
    """Decode PNG/JPEG/WebP/HEIC, normalize size (>=1500px short side), rotate, deskew, invert."""
    raw = source.read_bytes() if isinstance(source, Path) else source
    with Image.open(io.BytesIO(raw)) as opened:
        img = ImageOps.exif_transpose(opened).convert("RGB")

    if min(img.width, img.height) < _MIN_READABLE_DIM:
        png = _to_png_bytes(img)
        return PreprocessedImage(
            width=img.width,
            height=img.height,
            too_small=True,
            is_dark_mode=False,
            rotation_degrees=0,
            ocr_png_bytes=png,
            raw_png_bytes=png,
        )

    if max(img.width, img.height) > _MAX_DOWNSCALE_DIM:
        img.thumbnail((_MAX_OCR_DIM, _MAX_OCR_DIM), Image.Resampling.LANCZOS)

    applied_rot = 0
    # Probe OSD upfront on landscape/square images before upscaling to keep CPU cost low.
    if img.width >= img.height and shutil.which("tesseract") is not None:
        gray_probe = img.convert("L")
        if ImageStat.Stat(gray_probe).mean[0] < 105:
            gray_probe = ImageOps.invert(gray_probe)
        rot = _detect_osd_rotation(_to_png_bytes(gray_probe))
        if rot in (90, 180, 270):
            img = img.rotate(-rot, expand=True)
            applied_rot = rot

    img = _normalize_ocr_dimensions(img)
    raw_png = _to_png_bytes(img)

    gray = img.convert("L")
    luma = ImageStat.Stat(gray).mean[0]
    is_dark = luma < 105
    gray_arr = np.asarray(gray, dtype=np.uint8)
    if is_dark:
        inverted = 255 - gray_arr
        p10, p95 = np.percentile(inverted, (10, 95))
        if (p95 - p10) < 90:
            gray_arr = cv2.adaptiveThreshold(
                inverted,
                255,
                cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                cv2.THRESH_BINARY,
                35,
                11,
            )
        else:
            # Preserve smooth anti-aliased glyphs on high-contrast dark UI screenshots.
            gray_arr = inverted
    gray_arr = _deskew_gray(gray_arr)
    gray_out = Image.fromarray(gray_arr, mode="L")

    return PreprocessedImage(
        width=img.width,
        height=img.height,
        too_small=False,
        is_dark_mode=is_dark,
        rotation_degrees=applied_rot,
        ocr_png_bytes=_to_png_bytes(gray_out),
        raw_png_bytes=raw_png,
    )


def _parse_tsv_bubbles(
    tsv: str,
    img_w: int,
    img_h: int,
) -> tuple[str, str, list[ChatBubble], float, int]:
    grouped: dict[tuple[int, int, int], list[tuple[int, int, int, int, str, float | None]]] = {}
    min_line_px = int(img_h * 0.007) if img_h >= 1000 else 0
    top_bar_px = int(img_h * 0.032) if img_h >= 1000 else 0
    header_bar_px = int(img_h * 0.062) if img_h >= 1000 else 0
    saw_status_bar = False

    for row in tsv.splitlines()[1:]:
        cols = row.split("\t")
        if len(cols) < 12:
            continue
        word = cols[11].strip()
        if not word:
            continue
        try:
            left = int(cols[6])
            top = int(cols[7])
            width = int(cols[8])
            height = int(cols[9])
            block_num = int(cols[2])
            par_num = int(cols[3])
            line_num = int(cols[4])
        except ValueError:
            continue
        try:
            conf_val = float(cols[10])
            word_conf: float | None = conf_val if conf_val >= 0 else None
        except ValueError:
            word_conf = None

        if height <= 3:
            continue
        if top < top_bar_px and _STATUS_BAR_TOKEN_RE.match(word):
            saw_status_bar = True
            continue

        grouped.setdefault((block_num, par_num, line_num), []).append(
            (left, left + width, top, height, word, word_conf)
        )

    parsed_lines: list[tuple[int, int, int, int, str, float]] = []
    for key in sorted(grouped):
        words = grouped[key]
        line_top = min(w[2] for w in words)
        line_max_h = max(w[3] for w in words)
        if line_max_h < min_line_px:
            continue
        if saw_status_bar and line_top < header_bar_px and len(words) <= 3:
            continue
        line_text = " ".join(w[4] for w in words).strip()
        line_text = _TRAILING_RECEIPT_RE.sub("", line_text).strip()
        if (
            not line_text
            or _TIMESTAMP_ONLY_RE.match(line_text)
            or _DATE_DIVIDER_RE.match(line_text)
            or _READ_RECEIPT_ONLY_RE.match(line_text)
        ):
            continue
        confs = [w[5] for w in words if w[5] is not None]
        line_conf = round(sum(confs) / len(confs), 1) if confs else 0.0
        min_x = min(w[0] for w in words)
        max_x = max(w[1] for w in words)
        parsed_lines.append((line_top, line_max_h, min_x, max_x, line_text, line_conf))

    bubbles: list[ChatBubble] = []
    all_lines: list[str] = []
    sender_lines: list[str] = []
    kept_confs: list[float] = []

    for idx, (line_top, line_max_h, min_x, max_x, line_text, line_conf) in enumerate(parsed_lines):
        # Skip small muted speaker labels rendered above each bubble body when immediately
        # followed by a taller message line aligned to the same bubble margin.
        if idx + 1 < len(parsed_lines) and len(line_text.split()) <= 2 and len(line_text) <= 24:
            next_top, next_h, next_min_x, _, _, _ = parsed_lines[idx + 1]
            v_gap = next_top - line_top
            if (
                0 < v_gap <= max(60, int(img_h * 0.03))
                and abs(min_x - next_min_x) <= 14
                and line_max_h <= next_h * 0.80
                and not line_text.endswith(("?", "!", "."))
            ):
                continue
        center_x = (min_x + max_x) / 2.0
        speaker = (
            "own" if (img_w > 0 and min_x > img_w * 0.14 and center_x > img_w * 0.54) else "sender"
        )
        all_lines.append(line_text)
        if speaker == "sender":
            sender_lines.append(line_text)
        kept_confs.append(line_conf)
        bubbles.append(ChatBubble(speaker=speaker, text=line_text, confidence=line_conf))

    full_text = "\n".join(all_lines)
    alnum_count = sum(1 for ch in full_text if unicodedata.category(ch).startswith(("L", "N")))
    if alnum_count < 3:
        return "", "", [], 0.0, 0
    mean_conf = round(sum(kept_confs) / len(kept_confs), 1) if kept_confs else 0.0
    sender_out = "\n".join(sender_lines) if sender_lines else full_text
    return full_text, sender_out, bubbles, mean_conf, alnum_count


def extract_text_from_image(
    source: bytes | Path | PreprocessedImage,
    *,
    requested_langs: tuple[str, ...] = _REQUIRED_LANGS,
    timeout_seconds: float = 15.0,
) -> OcrResult:
    """Run local Tesseract OCR (--psm 6 then --psm 4) with preprocessing and per-line confidence."""
    prep = source if isinstance(source, PreprocessedImage) else preprocess_image(source)
    if prep.too_small:
        return OcrResult(
            text="",
            sender_text="",
            rotation_degrees=prep.rotation_degrees,
            is_dark_mode=prep.is_dark_mode,
        )

    available, missing = check_tesseract_langs(requested_langs)
    active = [lang for lang in requested_langs if lang in available]
    if not active:
        return OcrResult(
            text="",
            sender_text="",
            rotation_degrees=prep.rotation_degrees,
            is_dark_mode=prep.is_dark_mode,
            missing_langs=missing,
            failed=True,
            error=f"Missing OCR language data: {', '.join(missing) or 'tesseract unavailable'}",
        )

    lang_arg = "+".join(active)
    ocr_input = _mask_verified_qr_regions(prep.ocr_png_bytes)

    def _run_psm(
        psm: int, budget: float
    ) -> tuple[subprocess.CompletedProcess[bytes] | None, bool, str | None]:
        try:
            proc = subprocess.run(
                ["tesseract", "stdin", "stdout", "-l", lang_arg, "--psm", str(psm), "tsv"],
                input=ocr_input,
                capture_output=True,
                timeout=budget,
                check=False,
                env=_tesseract_env(),
            )
            return proc, False, None
        except subprocess.TimeoutExpired:
            return None, True, "OCR timed out before finishing"
        except OSError as exc:
            return None, False, str(exc)

    started = time.monotonic()
    proc6, timed_out6, err6 = _run_psm(6, timeout_seconds)
    if timed_out6 or proc6 is None:
        if timed_out6:
            log.warning("ocr.timeout", timeout_seconds=timeout_seconds)
        else:
            log.warning("ocr.engine_failed", error=err6)
        return OcrResult(
            text="",
            sender_text="",
            rotation_degrees=prep.rotation_degrees,
            is_dark_mode=prep.is_dark_mode,
            missing_langs=missing,
            timed_out=timed_out6,
            failed=True,
            error=err6,
        )

    if proc6.returncode != 0:
        err = proc6.stderr.decode("utf-8", errors="replace").strip()
        log.warning("ocr.nonzero_exit", code=proc6.returncode, error=err[:200])
        return OcrResult(
            text="",
            sender_text="",
            rotation_degrees=prep.rotation_degrees,
            is_dark_mode=prep.is_dark_mode,
            missing_langs=missing,
            failed=True,
            error=err[:200] or "Tesseract OCR failed",
        )

    tsv6 = proc6.stdout.decode("utf-8", errors="replace")
    parsed6 = _parse_tsv_bubbles(tsv6, prep.width, prep.height)
    best_psm = 6
    best_parsed = parsed6

    elapsed = time.monotonic() - started
    remaining = timeout_seconds - elapsed
    if remaining > 1.0 and elapsed < timeout_seconds * 0.7:
        proc4, timed_out4, _ = _run_psm(4, remaining)
        if not timed_out4 and proc4 is not None and proc4.returncode == 0:
            tsv4 = proc4.stdout.decode("utf-8", errors="replace")
            parsed4 = _parse_tsv_bubbles(tsv4, prep.width, prep.height)
            min_keep_alnum = max(8, int(parsed6[4] * 0.75))
            if parsed4[0] and parsed4[4] >= min_keep_alnum and parsed4[3] > parsed6[3]:
                best_psm = 4
                best_parsed = parsed4

    full_text, sender_text, bubbles, mean_conf, _ = best_parsed
    line_confs = [b.confidence for b in bubbles]
    low_conf = bool(full_text) and len(bubbles) >= 1 and mean_conf < _LOW_CONFIDENCE_THRESHOLD
    return OcrResult(
        text=full_text,
        sender_text=sender_text,
        bubbles=bubbles,
        mean_confidence=mean_conf,
        line_confidences=line_confs,
        psm_used=best_psm,
        low_confidence=low_conf,
        engine="tesseract",
        rotation_degrees=prep.rotation_degrees,
        is_dark_mode=prep.is_dark_mode,
        missing_langs=missing,
    )
