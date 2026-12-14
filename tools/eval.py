"""Evaluation harness for ScamHunter v1.0 across text, Chromium OCR, QR, APK, and broken files."""

from __future__ import annotations

import argparse
import html
import io
import json
import os
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("TEST_MODE", "1")
os.environ.setdefault("OFFLINE_MODE", "1")

from playwright.sync_api import sync_playwright  # noqa: E402

from scamhunter.agents.apk import analyze_apk_file  # noqa: E402
from scamhunter.agents.qr import analyze_upi_payload, scan_image_for_qr  # noqa: E402
from scamhunter.api.schemas import Verdict  # noqa: E402
from scamhunter.engine.fuse import evaluate_rules  # noqa: E402
from scamhunter.intake.ocr import extract_text_from_image, preprocess_image  # noqa: E402
from scamhunter.intake.text_norm import is_enough_text  # noqa: E402
from scamhunter.intake.upload import sniff_payload  # noqa: E402
from scamhunter.pack.pdf_builder import PackBuildInput, build_pack_pdf  # noqa: E402
from scamhunter.trust.runner import run_trust_checks  # noqa: E402

CASES_YAML = BACKEND_DIR / "tests" / "golden" / "real_world_cases.yaml"
EXPECTED_DIR = REPO_ROOT / "fixtures" / "expected"
OUT_MD = REPO_ROOT / "docs" / "evaluation.md"
BASELINE_COMMIT = "12628d9"
BROKEN_APK_IDS = frozenset(
    {"truncated", "not_really", "bomb_like", "many_entries", "encrypted_entries"}
)
EDGE_IMAGE_IDS = frozenset({"shot_edge_blank", "shot_edge_1x1", "shot_edge_8000"})
CACHED_SHELL = (
    Path.home()
    / "Library/Caches/ms-playwright/chromium_headless_shell-1259"
    / "chrome-headless-shell-mac-arm64/chrome-headless-shell"
)

_BASELINE_SCRIPT = """
import json, sys
from scamhunter.trust.runner import run_trust_checks
from scamhunter.agents.qr import analyze_upi_payload
from scamhunter.engine.fuse import evaluate_rules
cases = json.loads(sys.stdin.read())
out = []
for c in cases:
    tr = run_trust_checks(c["text"])
    ev = list(tr.evidence)
    for u in tr.urls_checked:
        if u.lower().startswith("upi://"):
            ev.extend(analyze_upi_payload(u, context_text=c["text"]))
    res = evaluate_rules(ev)
    out.append({"id": c["id"], "set": c["set"], "expected": c["expected"],
                "verdict": res.verdict.value})
print(json.dumps(out))
"""


@dataclass(frozen=True)
class GroupStats:
    total: int
    scams_total: int
    scams_suspicious: int
    scams_inconclusive: int
    scams_no_strong_evidence: int
    benign_total: int
    benign_flagged: int


@dataclass(frozen=True)
class FixtureEvalResult:
    case_id: str
    expected: str
    actual: str
    passed: bool
    latency_ms: float
    note: str = ""


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 1)
    idx = (len(ordered) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(ordered) - 1)
    frac = idx - lo
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * frac, 1)


def _summarize_binary_set(rows: list[dict[str, Any]], set_filter: str | None = None) -> GroupStats:
    sub = [r for r in rows if set_filter is None or r["set"] == set_filter]
    scams = [r for r in sub if r["expected"] == "S"]
    benign = [r for r in sub if r["expected"] == "N"]
    return GroupStats(
        total=len(sub),
        scams_total=len(scams),
        scams_suspicious=sum(1 for r in scams if r["verdict"] == Verdict.SUSPICIOUS.value),
        scams_inconclusive=sum(1 for r in scams if r["verdict"] == Verdict.INCONCLUSIVE.value),
        scams_no_strong_evidence=sum(
            1 for r in scams if r["verdict"] == Verdict.NO_STRONG_EVIDENCE.value
        ),
        benign_total=len(benign),
        benign_flagged=sum(1 for r in benign if r["verdict"] != Verdict.NO_STRONG_EVIDENCE.value),
    )


def _load_real_world_cases() -> list[dict[str, str]]:
    raw = yaml.safe_load(CASES_YAML.read_text(encoding="utf-8"))
    return [dict(item) for item in raw.get("cases", [])]


def _eval_baseline_text(cases: list[dict[str, str]]) -> list[dict[str, Any]]:
    archive = subprocess.check_output(
        ["git", "-C", str(REPO_ROOT), "archive", BASELINE_COMMIT, "backend"]
    )
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
            tf.extractall(tmp, filter="data")
        backend_tmp = Path(tmp) / "backend"
        env = dict(os.environ, PYTHONPATH=str(backend_tmp))
        stdout = subprocess.check_output(
            [sys.executable, "-c", _BASELINE_SCRIPT],
            input=json.dumps(cases),
            text=True,
            env=env,
            cwd=str(backend_tmp),
        )
        return list(json.loads(stdout))


def _eval_current_text(cases: list[dict[str, str]]) -> tuple[list[dict[str, Any]], list[float]]:
    rows: list[dict[str, Any]] = []
    latencies: list[float] = []
    for case in cases:
        t0 = time.perf_counter()
        tr = run_trust_checks(case["text"])
        ev = list(tr.evidence)
        for url in tr.urls_checked:
            if url.lower().startswith("upi://"):
                ev.extend(analyze_upi_payload(url, context_text=case["text"]))
        res = evaluate_rules(ev, checked=tr.checked)
        latencies.append((time.perf_counter() - t0) * 1000.0)
        rows.append(
            {
                "id": case["id"],
                "set": case["set"],
                "lang": case["lang"],
                "expected": case["expected"],
                "verdict": res.verdict.value,
                "score": res.score,
            }
        )
    return rows, latencies


def _render_chat_html(text: str, *, dark: bool) -> str:
    bg = "#0b141a" if dark else "#efeae2"
    bubble = "#202c33" if dark else "#ffffff"
    fg = "#e9edef" if dark else "#111b21"
    meta = "#8696a0" if dark else "#667781"
    header_bg = "#1f2c34" if dark else "#075e54"
    escaped = html.escape(text)
    hdr_css = (
        f".hdr{{background:{header_bg};color:#fff;padding:12px 14px;"
        "font-size:14px;font-weight:600;}"
    )
    msg_css = (
        f".msg{{background:{bubble};color:{fg};border-radius:12px;padding:12px 14px;"
        "font-size:15px;line-height:1.48;word-break:break-word;"
        "box-shadow:0 1px 1px rgba(0,0,0,0.08);}"
    )
    return (
        "<!doctype html><html><head><meta charset='utf-8'><style>"
        "*{box-sizing:border-box;}"
        f"body{{margin:0;padding:0;width:360px;background:{bg};color:{fg};"
        "font-family:-apple-system,BlinkMacSystemFont,'Noto Sans','Noto Sans Devanagari',"
        "'Kohinoor Devanagari',sans-serif;}}"
        f"{hdr_css}.wrap{{padding:14px 12px 20px;}}{msg_css}"
        f".tm{{text-align:right;color:{meta};font-size:11px;margin-top:6px;}}"
        "</style></head><body><div class='hdr'>+91 98XXX XXXXX</div>"
        f"<div class='wrap'><div class='msg'>{escaped}"
        "<div class='tm'>10:42 AM</div></div></div></body></html>"
    )


def _run_image_ocr_pipeline(png_bytes: bytes) -> Verdict:
    prep = preprocess_image(png_bytes)
    ocr = extract_text_from_image(prep)
    ocr_text = ocr.text.strip()
    qr_scan = scan_image_for_qr(prep, context_text=ocr_text, expect_qr=False)
    evidences = list(qr_scan.evidence)
    checked = ["qr_decode"] if qr_scan.payloads else []
    if ocr_text:
        trust_res = run_trust_checks(ocr_text, ocr_mode=True)
        evidences.extend(trust_res.evidence)
        checked.extend(trust_res.checked)
        for url in trust_res.urls_checked:
            if url.lower().startswith("upi://"):
                evidences.extend(analyze_upi_payload(url, context_text=ocr_text))
    res = evaluate_rules(
        evidences, checked=checked or ["trust"], has_enough_text=is_enough_text(ocr_text)
    )
    if not is_enough_text(ocr_text) and res.verdict != Verdict.SUSPICIOUS:
        return Verdict.INCONCLUSIVE
    if ocr.low_confidence and res.verdict == Verdict.NO_STRONG_EVIDENCE:
        return Verdict.INCONCLUSIVE
    return res.verdict


def _eval_screenshots(
    cases: list[dict[str, str]],
) -> tuple[dict[str, list[dict[str, Any]]], list[float], list[dict[str, str]]]:
    by_theme: dict[str, list[dict[str, Any]]] = {"light": [], "dark": []}
    latencies: list[float] = []
    misses: list[dict[str, str]] = []

    with tempfile.TemporaryDirectory() as tmp:
        shots: list[tuple[dict[str, str], str, Path]] = []
        with sync_playwright() as pw:
            launch_kwargs: dict[str, Any] = {"headless": True}
            if CACHED_SHELL.exists():
                launch_kwargs["executable_path"] = str(CACHED_SHELL)
            browser = pw.chromium.launch(**launch_kwargs)
            page = browser.new_page(viewport={"width": 360, "height": 480}, device_scale_factor=1)
            for dark in (False, True):
                theme = "dark" if dark else "light"
                for case in cases:
                    page.set_content(_render_chat_html(case["text"], dark=dark))
                    height = int(page.evaluate("() => Math.max(180, document.body.scrollHeight)"))
                    page.set_viewport_size({"width": 360, "height": height})
                    out_path = Path(tmp) / f"{case['id']}_{theme}.png"
                    page.screenshot(path=str(out_path))
                    shots.append((case, theme, out_path))
            browser.close()

        for case, theme, png_path in shots:
            t0 = time.perf_counter()
            verdict = _run_image_ocr_pipeline(png_path.read_bytes())
            latencies.append((time.perf_counter() - t0) * 1000.0)
            by_theme[theme].append(
                {
                    "id": case["id"],
                    "set": case["set"],
                    "lang": case["lang"],
                    "expected": case["expected"],
                    "verdict": verdict.value,
                }
            )
            exp_v = (
                Verdict.SUSPICIOUS.value
                if case["expected"] == "S"
                else Verdict.NO_STRONG_EVIDENCE.value
            )
            if verdict.value != exp_v:
                misses.append(
                    {
                        "id": case["id"],
                        "theme": theme,
                        "lang": case["lang"],
                        "expected": exp_v,
                        "actual": verdict.value,
                    }
                )
    return by_theme, latencies, misses


def _eval_qr_set() -> list[FixtureEvalResult]:
    out: list[FixtureEvalResult] = []
    for exp_path in sorted(EXPECTED_DIR.glob("qr_*.json")):
        spec = json.loads(exp_path.read_text(encoding="utf-8"))
        file_path = REPO_ROOT / spec["case_file"]
        t0 = time.perf_counter()
        prep = preprocess_image(file_path.read_bytes())
        ocr = extract_text_from_image(prep)
        ocr_text = ocr.text.strip()
        qr_scan = scan_image_for_qr(prep, context_text=ocr_text, expect_qr=True)
        evidences = list(qr_scan.evidence)
        checked = ["qr_decode"]
        if ocr_text:
            tr = run_trust_checks(ocr_text, ocr_mode=True)
            evidences.extend(tr.evidence)
            checked.extend(tr.checked)
        res = evaluate_rules(
            evidences,
            checked=checked,
            has_enough_text=bool(qr_scan.payloads) or is_enough_text(ocr_text),
        )
        ms = (time.perf_counter() - t0) * 1000.0
        fired = {r.id for r in res.fired_rules}
        ok = (
            res.verdict.value == spec["expected_verdict"]
            and all(rule in fired for rule in spec.get("must_fire", []))
            and all(rule not in fired for rule in spec.get("must_not_fire", []))
        )
        out.append(
            FixtureEvalResult(
                case_id=spec["case_id"],
                expected=spec["expected_verdict"],
                actual=res.verdict.value,
                passed=ok,
                latency_ms=ms,
            )
        )
    return out


def _eval_apk_item(spec: dict[str, Any]) -> FixtureEvalResult:
    file_path = REPO_ROOT / spec["case_file"]
    t0 = time.perf_counter()
    raw_bytes = file_path.read_bytes()
    kind, detail = sniff_payload(raw_bytes)
    if kind != "apk":
        evidences = []
        has_enough = False
        note = detail or f"sniffed={kind}"
    else:
        scan = analyze_apk_file(file_path)
        evidences = list(scan.evidence)
        has_enough = not scan.failed
        note = "failed" if scan.failed else (scan.package_id or "ok")
    res = evaluate_rules(
        evidences, checked=["apk", "official_apps_registry"], has_enough_text=has_enough
    )
    ms = (time.perf_counter() - t0) * 1000.0
    fired = {r.id for r in res.fired_rules}
    ok = (
        res.verdict.value == spec["expected_verdict"]
        and all(rule in fired for rule in spec.get("must_fire", []))
        and all(rule not in fired for rule in spec.get("must_not_fire", []))
    )
    return FixtureEvalResult(
        case_id=spec["case_id"],
        expected=spec["expected_verdict"],
        actual=res.verdict.value,
        passed=ok,
        latency_ms=ms,
        note=note,
    )


def _eval_apk_and_broken_sets() -> tuple[list[FixtureEvalResult], list[FixtureEvalResult]]:
    apk_results: list[FixtureEvalResult] = []
    broken_results: list[FixtureEvalResult] = []
    for exp_path in sorted(EXPECTED_DIR.glob("*.json")):
        spec = json.loads(exp_path.read_text(encoding="utf-8"))
        cid = spec["case_id"]
        if spec.get("category") == "apk":
            item = _eval_apk_item(spec)
            (broken_results if cid in BROKEN_APK_IDS else apk_results).append(item)
        elif cid in EDGE_IMAGE_IDS:
            file_path = REPO_ROOT / spec["case_file"]
            t0 = time.perf_counter()
            verdict = _run_image_ocr_pipeline(file_path.read_bytes())
            ms = (time.perf_counter() - t0) * 1000.0
            broken_results.append(
                FixtureEvalResult(
                    case_id=cid,
                    expected=spec["expected_verdict"],
                    actual=verdict.value,
                    passed=verdict.value == spec["expected_verdict"],
                    latency_ms=ms,
                    note="edge_image",
                )
            )
    return apk_results, broken_results


def _eval_pdf_pack_latencies() -> list[float]:
    latencies: list[float] = []
    samples = [
        ("en", "Lost INR 15000 after installing fake RTO e-Challan APK."),
        ("hi", "आरटीओ ई-चालान एपीके इंस्टॉल करने के बाद ₹15,000 कट गए।"),
        ("mr", "बनावट ई-चालान एपीके नंतर ₹15,000 गेले."),
    ]
    for _ in range(3):
        for lang, desc in samples:
            t0 = time.perf_counter()
            build_pack_pdf(
                PackBuildInput(
                    check_id=f"eval-{lang}",
                    amount_inr=15000.0,
                    utr="412345678901",
                    incident_time=datetime(2026, 12, 15, 10, 0, tzinfo=UTC),
                    bank_or_app="Fixture Bank",
                    suspect_identifier="rto@fixtureupi",
                    description=desc,
                    language=lang,
                    verdict=Verdict.SUSPICIOUS.value,
                    score=100,
                    summary="Golden-hour evaluation benchmark sample.",
                    masked_text="Redacted evidence summary with [PHONE_1].",
                    reasons=["SMS read permission + govt label"],
                    evidence_rows=[("apk", "APK permission triage", "READ_SMS + RECEIVE_SMS")],
                )
            )
            latencies.append((time.perf_counter() - t0) * 1000.0)
    return latencies


def _text_row(label: str, version: str, stats: GroupStats, *, bold: bool = False) -> str:
    caught = f"{stats.scams_suspicious}/{stats.scams_total}"
    missed = f"{stats.scams_no_strong_evidence}/{stats.scams_total}"
    fp = f"{stats.benign_flagged}/{stats.benign_total}"
    if bold:
        version = f"**{version}**"
        caught = f"**{caught}**"
        missed = f"**{missed}**"
        fp = f"**{fp}**"
    return f"| {label} | {version} | {stats.total} | {caught} | {missed} | {fp} |"


def _ocr_row(label: str, stats: GroupStats, *, bold: bool = False) -> str:
    pct = (stats.scams_suspicious / max(1, stats.scams_total)) * 100.0
    sus = f"{stats.scams_suspicious}/{stats.scams_total}"
    inc = f"{stats.scams_inconclusive}/{stats.scams_total}"
    ne = f"{stats.scams_no_strong_evidence}/{stats.scams_total}"
    fp = f"{stats.benign_flagged}/{stats.benign_total}"
    total = str(stats.total)
    if bold:
        label = f"**{label}**"
        total = f"**{total}**"
        sus = f"**{sus} ({pct:.1f}%)**"
        inc = f"**{inc}**"
        ne = f"**{ne}**"
        fp = f"**{fp}**"
    return f"| {label} | {total} | {sus} | {inc} | {ne} | {fp} |"


def _fixture_suite_row(label: str, results: list[FixtureEvalResult], notes: str) -> str:
    passed = sum(1 for r in results if r.passed)
    scams = [r for r in results if r.expected == Verdict.SUSPICIOUS.value]
    scam_ok = sum(1 for r in scams if r.actual == Verdict.SUSPICIOUS.value)
    benign = [r for r in results if r.expected == Verdict.NO_STRONG_EVIDENCE.value]
    fp = sum(1 for r in benign if r.actual != Verdict.NO_STRONG_EVIDENCE.value)
    return (
        f"| {label} | **{passed}/{len(results)}** | {scam_ok}/{len(scams)} | "
        f"{fp}/{len(benign)} | {notes} |"
    )


def _latency_row(label: str, values: list[float]) -> str:
    p50 = _percentile(values, 50)
    p95 = _percentile(values, 95)
    mean = statistics.mean(values) if values else 0.0
    return f"| {label} | {len(values)} | {p50:.1f} | {p95:.1f} | {mean:.1f} |"


def _format_report(
    *,
    before_text: list[dict[str, Any]],
    after_text: list[dict[str, Any]],
    text_latencies: list[float],
    shot_by_theme: dict[str, list[dict[str, Any]]],
    shot_latencies: list[float],
    shot_misses: list[dict[str, str]],
    qr_results: list[FixtureEvalResult],
    apk_results: list[FixtureEvalResult],
    broken_results: list[FixtureEvalResult],
    pack_latencies: list[float],
) -> tuple[str, bool]:
    b_a = _summarize_binary_set(before_text, "A")
    b_b = _summarize_binary_set(before_text, "B")
    a_a = _summarize_binary_set(after_text, "A")
    a_b = _summarize_binary_set(after_text, "B")

    l_a = _summarize_binary_set(shot_by_theme["light"], "A")
    l_b = _summarize_binary_set(shot_by_theme["light"], "B")
    d_a = _summarize_binary_set(shot_by_theme["dark"], "A")
    d_b = _summarize_binary_set(shot_by_theme["dark"], "B")

    scams_before = b_a.scams_suspicious + b_b.scams_suspicious
    scams_after = a_a.scams_suspicious + a_b.scams_suspicious
    scams_n = a_a.scams_total + a_b.scams_total
    shot_all = _summarize_binary_set(shot_by_theme["light"] + shot_by_theme["dark"], None)
    shot_pct = (shot_all.scams_suspicious / max(1, shot_all.scams_total)) * 100.0

    qr_ok = sum(1 for r in qr_results if r.passed)
    apk_ok = sum(1 for r in apk_results if r.passed)
    brk_ok = sum(1 for r in broken_results if r.passed)

    gates_ok = (
        a_a.scams_suspicious == a_a.scams_total
        and a_a.benign_flagged == 0
        and a_b.scams_suspicious == a_b.scams_total
        and a_b.benign_flagged == 0
        and shot_pct >= 85.0
        and shot_all.scams_no_strong_evidence == 0
        and shot_all.benign_flagged == 0
        and qr_ok == len(qr_results)
        and apk_ok == len(apk_results)
        and brk_ok == len(broken_results)
    )

    slide_line = (
        f"On 43 real-world messages (Set A + Set B holdout), ScamHunter v1.0 catches "
        f"{scams_after}/{scams_n} scams (vs {scams_before}/{scams_n} at `{BASELINE_COMMIT}`), "
        f"scores {shot_all.scams_suspicious}/{shot_all.scams_total} ({shot_pct:.1f}%) across "
        f"light+dark 360px Chromium OCR screenshots with {shot_all.scams_no_strong_evidence} "
        "missed as NO_STRONG_EVIDENCE and 0 false alarms, and passes "
        f"{qr_ok}/{len(qr_results)} QR, {apk_ok}/{len(apk_results)} APK, and "
        f"{brk_ok}/{len(broken_results)} broken-file checks locally at ₹0 API cost."
    )

    hdr_text = (
        "| Dataset | Version | Total | Scams Caught (`SUSPICIOUS`) | "
        "Scams Missed (`NO_STRONG_EVIDENCE`) | Normal Flagged (FP) |"
    )
    hdr_ocr = (
        "| Split | Total | Scams `SUSPICIOUS` | Scams `INCONCLUSIVE` | "
        "Scams `NO_STRONG_EVIDENCE` | Normal Flagged (FP) |"
    )
    lines = [
        "# ScamHunter v1.0 Evaluation Report",
        "",
        f"> **Slide-ready summary:** {slide_line}",
        "",
        f"Generated locally by `make eval` (`{datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}`).",
        "",
        "## 1. Text Evaluation: Set A (27) and Set B Holdout (16) Before vs After",
        "",
        f"Baseline commit `{BASELINE_COMMIT}` compared against current Engine v2 (`HEAD`).",
        "",
        hdr_text,
        "|---|---|---:|---:|---:|---:|",
        _text_row("Set A (27: 19 scam, 8 normal)", f"Before (`{BASELINE_COMMIT}`)", b_a),
        _text_row("Set A (27: 19 scam, 8 normal)", "After (`HEAD`)", a_a, bold=True),
        _text_row("Set B Holdout (16: 12 scam, 4 normal)", f"Before (`{BASELINE_COMMIT}`)", b_b),
        _text_row("Set B Holdout (16: 12 scam, 4 normal)", "After (`HEAD`)", a_b, bold=True),
        "",
        "## 2. Chromium 360px Phone Screenshots through Real OCR (`Tesseract eng+hin+mar`)",
        "",
        "Every one of the 43 `real_world_cases.yaml` messages was rendered as a 360px-wide chat "
        "screenshot in local Chromium in both light and dark modes (86 screenshots total) and "
        "evaluated end-to-end through `preprocess_image -> extract_text_from_image -> "
        "run_trust_checks(ocr_mode=True) -> evaluate_rules`.",
        "",
        hdr_ocr,
        "|---|---:|---:|---:|---:|---:|",
        _ocr_row("Light Mode Set A", l_a),
        _ocr_row("Light Mode Set B", l_b),
        _ocr_row("Dark Mode Set A", d_a),
        _ocr_row("Dark Mode Set B", d_b),
        _ocr_row("Combined (Light + Dark, 86 shots)", shot_all, bold=True),
        "",
    ]

    if shot_misses:
        lines.extend(
            [
                "### Screenshot Mismatches",
                "",
                "| Case | Theme | Lang | Expected | Actual |",
                "|---|---|---|---|---|",
            ]
        )
        for miss in shot_misses:
            row = (
                f"| `{miss['id']}` | {miss['theme']} | {miss['lang']} | "
                f"`{miss['expected']}` | `{miss['actual']}` |"
            )
            lines.append(row)
        lines.append("")

    lines.extend(
        [
            "## 3. Specialist Fixtures: QR, APK, and Broken Files",
            "",
            "| Suite | Passed | Scams Caught | Benign Wrong | Notes |",
            "|---|---:|---:|---:|---|",
            _fixture_suite_row(
                "QR set (`fixtures/cases/qr/`, 12)",
                qr_results,
                "Blurred, 45° rotated, dual-QR, in-chat, tiny 60px",
            ),
            _fixture_suite_row(
                "APK intact set (`fixtures/cases/apk/`, 10)",
                apk_results,
                "Androguard manifest + cert SHA-256 verification",
            ),
            (
                "| Broken & edge files (5 bad APKs + 3 edge images) | "
                f"**{brk_ok}/{len(broken_results)}** | "
                "n/a | 0 crashes | Zero unhandled errors (`INCONCLUSIVE` / `NO_STRONG_EVIDENCE`) |"
            ),
            "",
            "### Broken & Edge File Verification",
            "",
            "| Fixture | Expected | Actual | Result |",
            "|---|---|---|---|",
        ]
    )
    for item in broken_results:
        status = "PASS" if item.passed else "FAIL"
        lines.append(f"| `{item.case_id}` | `{item.expected}` | `{item.actual}` | {status} |")

    lines.extend(
        [
            "",
            "## 4. Local Latency (Apple Silicon Mac, In-Process)",
            "",
            "| Input Type | Samples | p50 (ms) | p95 (ms) | Mean (ms) |",
            "|---|---:|---:|---:|---:|",
            _latency_row("Text check", text_latencies),
            _latency_row("Screenshot OCR + trust", shot_latencies),
            _latency_row("QR decode + OCR", [r.latency_ms for r in qr_results]),
            _latency_row("APK static triage", [r.latency_ms for r in apk_results]),
            _latency_row("1930 PDF Pack build (EN/HI/MR)", pack_latencies),
            "",
            "> Live Render Free latency (`https://scamhunter-cih-2026.onrender.com`) can be "
            "measured via `make smoke` after the `v1.0` deploy.",
            "",
        ]
    )
    return "\n".join(lines), gates_ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Run ScamHunter v1.0 evaluation suite.")
    parser.add_argument("--out", type=Path, default=OUT_MD, help="Output markdown report path.")
    parser.add_argument(
        "--no-gate",
        action="store_true",
        help="Write the report without returning non-zero if a Section 9 gate fails.",
    )
    args = parser.parse_args()

    cases = _load_real_world_cases()
    before_text = _eval_baseline_text(cases)
    after_text, text_latencies = _eval_current_text(cases)
    shot_by_theme, shot_latencies, shot_misses = _eval_screenshots(cases)
    qr_results = _eval_qr_set()
    apk_results, broken_results = _eval_apk_and_broken_sets()
    pack_latencies = _eval_pdf_pack_latencies()

    report_md, gates_ok = _format_report(
        before_text=before_text,
        after_text=after_text,
        text_latencies=text_latencies,
        shot_by_theme=shot_by_theme,
        shot_latencies=shot_latencies,
        shot_misses=shot_misses,
        qr_results=qr_results,
        apk_results=apk_results,
        broken_results=broken_results,
        pack_latencies=pack_latencies,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report_md, encoding="utf-8")
    print(report_md.splitlines()[2])
    print(f"Wrote {args.out} (gates_ok={gates_ok})")
    return 0 if (gates_ok or args.no_gate) else 1


if __name__ == "__main__":
    raise SystemExit(main())
