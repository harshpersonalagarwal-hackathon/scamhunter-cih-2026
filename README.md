# ScamHunter 2.0 — golden-hour scam investigator

Team **MADHYANTRA** · Central India Hackathon 4.0 (CIH 2026-27) · AI & Cognitive Systems track

A citizen forwards anything suspicious they received (link, QR, SMS, chat screenshot, APK or call transcript). ScamHunter runs cheap, deterministic India-specific trust checks first, sends the item only to the specialist agent it needs, and returns an evidence-backed verdict: **Suspicious**, **No strong evidence found** or **Inconclusive** (never "safe"). If money has already left, it builds a complaint pack the citizen can file on 1930 / cybercrime.gov.in.

## Design principles

- Rules decide the verdict; the LLM only writes the explanation.
- Everything from a suspect page, chat or file is data, never instructions.
- No CAPTCHA bypass, no auto-filing, no form submission in the sandbox.
- Redact OTPs, phone numbers and UTRs before anything is stored.

## Live pages

- Live architecture: https://harshpersonalagarwal-hackathon.github.io/scamhunter-cih-2026/
- Scenario overview: https://harshpersonalagarwal-hackathon.github.io/scamhunter-cih-2026/overview.html

## Repository layout

| Path | What it is |
|---|---|
| `index.html` | Live architecture (GitHub Pages home page) |
| `overview.html` | Scenario overview page |
| `docs/architecture-live.html` | Playable architecture diagram (open in a browser, press Play) |
| `docs/architecture-overview.html` | Simpler animated overview with scam scenarios |
| `docs/eraser-diagram.txt` | Paste into Eraser → Diagram as code to redraw the architecture |
| `docs/gap-analysis.pdf` | Gap analysis of the original idea and what changed |

## Key dates

- PPT submission: 15 Dec 2026
- Virtual round: 20–30 Dec 2026
- Grand Finale (24 h, SCET Nagpur): 22–23 Jan 2027
