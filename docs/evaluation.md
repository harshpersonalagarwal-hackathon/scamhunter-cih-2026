# ScamHunter v1.0 Evaluation Report

> **Slide-ready summary:** On 43 real-world messages (Set A + Set B holdout), ScamHunter v1.0 catches 31/31 scams (vs 16/31 at `12628d9`), scores 62/62 (100.0%) across light+dark 360px Chromium OCR screenshots with 0 missed as NO_STRONG_EVIDENCE and 0 false alarms, and passes 12/12 QR, 10/10 APK, and 8/8 broken-file checks locally at ₹0 API cost.

Generated locally by `make eval` (`2026-12-14 22:15 UTC`).

## 1. Text Evaluation: Set A (27) and Set B Holdout (16) Before vs After

Baseline commit `12628d9` compared against current Engine v2 (`HEAD`).

| Dataset | Version | Total | Scams Caught (`SUSPICIOUS`) | Scams Missed (`NO_STRONG_EVIDENCE`) | Normal Flagged (FP) |
|---|---|---:|---:|---:|---:|
| Set A (27: 19 scam, 8 normal) | Before (`12628d9`) | 27 | 11/19 | 8/19 | 0/8 |
| Set A (27: 19 scam, 8 normal) | **After (`HEAD`)** | 27 | **19/19** | **0/19** | **0/8** |
| Set B Holdout (16: 12 scam, 4 normal) | Before (`12628d9`) | 16 | 5/12 | 7/12 | 0/4 |
| Set B Holdout (16: 12 scam, 4 normal) | **After (`HEAD`)** | 16 | **12/12** | **0/12** | **0/4** |

## 2. Chromium 360px Phone Screenshots through Real OCR (`Tesseract eng+hin+mar`)

Every one of the 43 `real_world_cases.yaml` messages was rendered as a 360px-wide chat screenshot in local Chromium in both light and dark modes (86 screenshots total) and evaluated end-to-end through `preprocess_image -> extract_text_from_image -> run_trust_checks(ocr_mode=True) -> evaluate_rules`.

| Split | Total | Scams `SUSPICIOUS` | Scams `INCONCLUSIVE` | Scams `NO_STRONG_EVIDENCE` | Normal Flagged (FP) |
|---|---:|---:|---:|---:|---:|
| Light Mode Set A | 27 | 19/19 | 0/19 | 0/19 | 0/8 |
| Light Mode Set B | 16 | 12/12 | 0/12 | 0/12 | 0/4 |
| Dark Mode Set A | 27 | 19/19 | 0/19 | 0/19 | 0/8 |
| Dark Mode Set B | 16 | 12/12 | 0/12 | 0/12 | 0/4 |
| **Combined (Light + Dark, 86 shots)** | **86** | **62/62 (100.0%)** | **0/62** | **0/62** | **0/24** |

## 3. Specialist Fixtures: QR, APK, and Broken Files

| Suite | Passed | Scams Caught | Benign Wrong | Notes |
|---|---:|---:|---:|---|
| QR set (`fixtures/cases/qr/`, 12) | **12/12** | 5/5 | 0/6 | Blurred, 45° rotated, dual-QR, in-chat, tiny 60px |
| APK intact set (`fixtures/cases/apk/`, 10) | **10/10** | 8/8 | 0/2 | Androguard manifest + cert SHA-256 verification |
| Broken & edge files (5 bad APKs + 3 edge images) | **8/8** | n/a | 0 crashes | Zero unhandled errors (`INCONCLUSIVE` / `NO_STRONG_EVIDENCE`) |

### Broken & Edge File Verification

| Fixture | Expected | Actual | Result |
|---|---|---|---|
| `bomb_like` | `INCONCLUSIVE` | `INCONCLUSIVE` | PASS |
| `encrypted_entries` | `INCONCLUSIVE` | `INCONCLUSIVE` | PASS |
| `many_entries` | `INCONCLUSIVE` | `INCONCLUSIVE` | PASS |
| `not_really` | `INCONCLUSIVE` | `INCONCLUSIVE` | PASS |
| `shot_edge_1x1` | `INCONCLUSIVE` | `INCONCLUSIVE` | PASS |
| `shot_edge_8000` | `INCONCLUSIVE` | `INCONCLUSIVE` | PASS |
| `shot_edge_blank` | `INCONCLUSIVE` | `INCONCLUSIVE` | PASS |
| `truncated` | `INCONCLUSIVE` | `INCONCLUSIVE` | PASS |

## 4. Local Latency (Apple Silicon Mac, In-Process)

| Input Type | Samples | p50 (ms) | p95 (ms) | Mean (ms) |
|---|---:|---:|---:|---:|
| Text check | 43 | 0.7 | 1.4 | 3.7 |
| Screenshot OCR + trust | 86 | 3109.1 | 4945.6 | 3350.3 |
| QR decode + OCR | 12 | 525.7 | 981.0 | 607.0 |
| APK static triage | 10 | 2.8 | 80.5 | 17.4 |
| 1930 PDF Pack build (EN/HI/MR) | 9 | 15.5 | 40.3 | 18.6 |

> Live Render Free latency (`https://scamhunter-cih-2026.onrender.com`) can be measured via `make smoke` after the `v1.0` deploy.
