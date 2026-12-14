# ScamHunter 3-Minute Demo Script (Team MADHYANTRA - CIH 4.0)

**Setup before stepping on stage:**
- Run `make demo` locally (works offline with Wi-Fi off on SQLite + inline worker) OR keep live links open in Chrome at 125% zoom (`https://harshpersonalagarwal-hackathon.github.io/scamhunter-cih-2026/app/`).
- Have English tab open, and prepare `/verify` in a second tab or use the on-page navigation.

---

## 0:00 - 0:30 | Hook: The Golden Hour Problem
- "In India, victims of UPI, KYC, Digital Arrest, and fake e-Challan scams have **under 60 minutes** - the golden hour - to freeze lost funds via helpline **1930** before money moves out of mule accounts."
- "Victims panic because SMS headers look official, fake APKs steal OTPs quietly, and banks ask for an exact 12-digit UTR and evidence timeline when calling 1930."
- "This is **ScamHunter** by Team MADHYANTRA."

## 0:30 - 1:15 | Demo 1: Urgent KYC Block SMS (Detection Engine v2 + Privacy Masking)
- Click **KYC block SMS** (`case a27`: bank KYC/PAN block + unofficial URL `http://example-bank-kyc-update.in`).
- Point out live timeline: *"Input received -> India trust checks -> Rules engine -> Explanation."*
- Show verdict **SUSPICIOUS**, score, plain-language reasons, and the **Masked input stored** panel (OTPs, numbers, Aadhaar, PAN, UPI IDs are redacted before storage).

## 1:15 - 2:00 | Demo 2: RTO e-Challan APK (Static Triage, Plain Permissions & Hindi)
- Switch top language toggle to **हिंदी** and click **आरटीओ ई-चालान एपीके** (RTO e-Challan APK).
- Explain: *"We inspect AndroidManifest and signing certificates statically using Androguard with zip-bomb and 20s caps. Zero execution, zero cloud sandbox risk."*
- Point out the plain-English permission finding (**"Can read your SMS, including OTPs"**), the **64-character mono SHA-256 certificate digest**, and the hard rule connecting the government impersonation label + SMS powers.

## 2:00 - 2:45 | Demo 3: Golden-Hour 1930 Complaint Pack + Tamper Verification
- Click **"क्या आप पैसे भेज चुके हैं? अभी गोल्डन ऑवर चल रहा है।"** -> **"1930 शिकायत पैक बनाएं"**.
- Fill in Rs 15,000, 12-digit UTR `412345678901`, SBI, suspect ID, and generate the PDF.
- Show the **Hindi Noto PDF** with 1930 operator script, `cybercrime.gov.in` steps, and SHA-256 manifest hash printed in the footer.
- Open **पीडीएफ जांचें (`/verify`)**, upload the downloaded PDF -> green **`match`** badge proving byte-for-byte integrity (change 1 byte -> turns red **`modified`**).

## 2:45 - 3:00 | Honest Engineering Close
- Mention real OCR (Tesseract `eng+hin+mar`, dark-mode adaptive thresholding, QR masking) and multi-QR UPI receive-trap detection tested across **Set A, holdout Set B, Chromium light/dark screenshots, APK & QR fixtures**.
- Invite judges to scan a suspicious message or verify a PDF live.
