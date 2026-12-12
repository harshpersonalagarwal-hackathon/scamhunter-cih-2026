# ScamHunter 2.0 — golden-hour scam investigator

> Forward anything suspicious. Get a verdict with proof in seconds. If money already left, get a complaint pack ready for 1930.

Team **MADHYANTRA** · Central India Hackathon 4.0 (CIH 2026-27) · AI & Cognitive Systems track

**[▶ Open the live architecture](https://harshpersonalagarwal-hackathon.github.io/scamhunter-cih-2026/)** · [Scenario overview](https://harshpersonalagarwal-hackathon.github.io/scamhunter-cih-2026/overview.html) · [Gap analysis (PDF)](docs/gap-analysis.pdf)

---

## The problem

India reported about **₹22,495 crore** lost to cyber fraud in 2025 across **28.15 lakh** complaints, and around **76%** of the money went to investment scams (MHA / NCRP data). Today's defences — telecom link blocking, on-phone spam detection, DoT's Fraud Risk Indicator, the bank-verified payee name in UPI — are good at stopping *known bad links and numbers*. They miss what actually drains money now:

- fake trading and task groups inside WhatsApp / Telegram chats,
- "RTO e-Challan" and "KYC update" **APK files** that steal SMS and OTPs,
- brand-new look-alike bank pages that are not on any blocklist yet,
- victims who lose the **golden hour** because they don't know what to report or how.

## What ScamHunter does

A citizen forwards whatever they received — a **link, QR code, SMS, chat screenshot, APK or call transcript** — to the ScamHunter WhatsApp bot or web app.

1. **Intake + privacy** — OCR, language detection (Hindi, English, Marathi), and redaction of OTPs, phone numbers and UTRs before anything is stored.
2. **India trust layer (cheap, deterministic, first)** — `.bank.in` bank domains, TRAI SMS sender suffixes (`-P/-S/-T/-G`), official app IDs, domain age, known scam scripts.
3. **Specialist agents (only when needed)** — link sandbox (headless browser in Docker), APK static triage (permissions, SMS receivers), chat scam-stage detector, QR/UPI-intent checker.
4. **Evidence fusion** — rules set the verdict; a small LLM only explains it in plain language.
5. **Outcome** — one of **Suspicious**, **No strong evidence found** or **Inconclusive** (never "safe"), with the evidence shown. If money has already gone, ScamHunter builds a **golden-hour complaint pack** (timeline, UTRs, screenshots, suspect handles) ready for **1930 / cybercrime.gov.in**.

## Why it is different

| | Existing tools | ScamHunter 2.0 |
|---|---|---|
| Works on chats, APKs, screenshots | Mostly links and numbers | ✓ All of them |
| India-specific trust anchors | Partial | ✓ `.bank.in`, TRAI suffixes, official app IDs |
| Explains *why* with evidence | Rarely | ✓ Every verdict |
| Helps after money is lost | No | ✓ Complaint pack in minutes |
| Safe against prompt injection from scam pages | — | ✓ Suspect content is data, never instructions |

## Design principles

- Rules decide the verdict; the LLM only writes the explanation.
- Everything from a suspect page, chat or file is data, never instructions.
- No CAPTCHA bypass, no auto-filing, no form submission in the sandbox.
- Redact OTPs, phone numbers and UTRs before anything is stored (DPDP-ready).

## Planned tech stack

FastAPI · Playwright (Docker sandbox) · Tesseract OCR · androguard · small open LLM · PostgreSQL · Redis · WhatsApp Business API

## Business model

Free for citizens. Paid by **cyber cells** (campaign clustering dashboard, yearly licence after a pilot) and **co-operative banks / fintechs** (pre-payment risk-check API, priced per check or per user). Planning cost is about ₹0.35 per check, because the expensive AI runs on only a few items.

## Repository layout

| Path | What it is |
|---|---|
| `index.html` | Live architecture (GitHub Pages home page) — press Play to watch a scam flow through the system |
| `overview.html` | Scenario overview page |
| `docs/architecture-live.html` | Playable architecture diagram |
| `docs/architecture-overview.html` | Simpler animated overview with scam scenarios |
| `docs/eraser-diagram.txt` | Paste into Eraser → Diagram as code to redraw the architecture |
| `docs/handbook.pdf` | Complete project handbook for beginners and tech students (12 pages) |
| `docs/gap-analysis.pdf` | Gap analysis of the original idea and what changed |
| `assets/3d/` | 3D icons used in the pitch deck, plus the three.js renderer |

## Roadmap

| When | Milestone |
|---|---|
| Dec 2026 | Pitch deck + clickable prototype |
| Jan 2027 | Grand Finale: 3 live scam demos |
| Feb–Apr 2027 | WhatsApp bot in 3 languages |
| May–Sep 2027 | Pilots with a cyber cell and a co-operative bank |
| 2028 | More languages, on-device check |

## Key dates

- PPT submission: 15 Dec 2026
- Virtual round: 20–30 Dec 2026
- Grand Finale (24 h, SCET Nagpur): 22–23 Jan 2027
