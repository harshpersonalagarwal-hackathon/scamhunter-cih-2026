export const EN_TRANSLATIONS = {
  app_name: "ScamHunter",
  tagline: "Golden-hour scam check for India",
  nav_home: "Check",
  nav_about: "How it works",
  theme_toggle_light: "Switch to light mode",
  theme_toggle_dark: "Switch to dark mode",
  lang_label: "Language",
  footer_helpline: "Call 1930 for cyber fraud",
  footer_privacy: "OTPs, phone numbers, Aadhaar, PAN and UPI IDs are masked before storage.",

  home_title: "Check a suspicious message, link, QR code or APK",
  home_subtitle:
    "Paste an SMS, WhatsApp forward, call transcript or web link. We check Indian trust signals in seconds.",
  paste_label: "Paste message or link",
  paste_placeholder:
    "Paste suspicious SMS, chat text, call notes, or a link such as hxxps://example[.]com",
  link_detected: "Link detected",
  char_count: "{{count}} / {{max}} chars",
  check_now: "Check now",
  checking_submitting: "Starting check...",
  empty_input_error: "Add text or a link first",
  over_limit_error: "Message exceeds 20,000 characters",

  try_sample_label: "Try a sample",
  demo_digital_arrest: "Digital arrest script",
  demo_fake_kyc_link: "Fake KYC link",
  demo_echallan_apk: "e-Challan SMS alert",
  demo_digital_arrest_desc: "Hindi CBI warrant intimidation script",
  demo_fake_kyc_desc: "Urgent bank KYC notice with lookalike link",
  demo_echallan_desc: "RTO e-Challan SMS using wrong -P header",

  waking_title: "Waking up server",
  waking_body:
    "The free server takes a few seconds after idle sleep. Your check will run automatically.",

  checking_heading: "Checking your message",
  checking_subheading: "Live steps update below as checks complete.",
  step_received: "Input received",
  step_ocr: "Reading image text",
  step_trust: "India trust checks",
  step_apk: "APK manifest checks",
  step_rules: "Rules engine verdict",
  step_explain: "Preparing explanation",
  step_done: "Done",
  step_failed: "Step could not finish",
  fallback_polling_note: "Live stream paused; checking status automatically.",

  verdict_suspicious_title: "Warning signs found",
  verdict_clear_title: "No strong scam signs found",
  verdict_inconclusive_title: "Could not finish checking",
  verdict_score_label: "Signal score: {{score}} / 100",
  verdict_cached_badge: "Cached recent check",

  next_steps_heading: "What to do next",
  reasons_heading: "Why we flagged this",
  checked_heading: "What we checked",
  evidence_heading: "Detailed evidence",
  evidence_show_details: "Show detail",
  evidence_hide_details: "Hide detail",
  masked_preview_heading: "Masked input stored",
  check_another: "Check another message",

  golden_hour_title: "Did you already share money or an OTP?",
  golden_hour_body:
    "Call India Cyber Crime Helpline 1930 right away and file an incident at cybercrime.gov.in within the first golden hour to freeze funds.",
  golden_hour_call_cta: "Call 1930 now",
  golden_hour_portal_cta: "Open cybercrime.gov.in",

  error_server_down_title: "Server is not reachable",
  error_server_down_body: "Check your connection or wait a moment while the server wakes up.",
  error_413_title: "Input is too large",
  error_415_title: "File type not supported",
  error_429_title: "Too many checks right now",
  error_429_body: "Please wait a minute before running another check.",
  error_503_title: "Database temporarily unavailable",
  error_not_found_title: "Check not found",
  error_retry: "Try again",
  error_back_home: "Back to home",

  about_title: "How ScamHunter checks suspicious messages",
  about_step_1_title: "1. Privacy masking first",
  about_step_1_body:
    "OTPs, Indian mobile numbers, Aadhaar, PAN, card digits, emails and UPI IDs are masked before saving.",
  about_step_2_title: "2. India trust verification",
  about_step_2_body:
    "Checks TRAI SMS header suffixes (-G, -T, -P, -S), RBI .bank.in and .gov.in hierarchy, lookalikes and scam lures.",
  about_step_3_title: "3. Clear rules decide verdicts",
  about_step_3_body:
    "Deterministic rules compute SUSPICIOUS, NO_STRONG_EVIDENCE or INCONCLUSIVE so prompt injection cannot override facts.",
  about_step_4_title: "4. Golden-hour response",
  about_step_4_body:
    "Every warning gives immediate steps for 1930 and cybercrime.gov.in so victims can act fast.",
  about_pitch_link: "View architecture and project docs",
} as const;
