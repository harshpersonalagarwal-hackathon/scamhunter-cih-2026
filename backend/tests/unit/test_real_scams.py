from scamhunter.api.schemas import Verdict
from scamhunter.engine.fuse import evaluate_rules
from scamhunter.intake.redact import redact_text
from scamhunter.trust.brands import load_registry
from scamhunter.trust.runner import run_trust_checks


def _eval_cloud(raw_text: str) -> tuple[Verdict, int, list[str]]:
    reg = load_registry(include_test=False)
    masked, _ = redact_text(raw_text)
    tr = run_trust_checks(masked, registry=reg)
    res = evaluate_rules(tr.evidence, checked=tr.checked)
    return res.verdict, res.score, [r.id for r in res.fired_rules]


def test_real_indian_scam_messages_flagged_in_cloud_mode() -> None:
    scams = [
        (
            "SBI KYC + bit.ly",
            "Dear customer your SBI YONO account will be suspended today. "
            "Update PAN & KYC now at https://bit.ly/3xyz99",
        ),
        (
            "HDFC lookalike .com",
            "Urgent: Your HDFC Bank account is blocked today. "
            "Verify KYC at http://hdfcbank-kyc-update.com/login",
        ),
        (
            "India Post customs",
            "India Post: Your parcel is held due to incomplete address. "
            "Update details within 24 hrs at http://indiapost-track.top",
        ),
        (
            "Part-time job WhatsApp",
            "Work from home part time job earn Rs 3000-8000 daily! "
            "Message our HR on WhatsApp or Telegram https://t.me/hr_task99",
        ),
        (
            "Electricity cutoff + mobile number",
            "Dear consumer your electricity power will be disconnected tonight at 9.30 PM "
            "due to unpaid bill. Call +91 9876543210",
        ),
        (
            "Lottery / KBC / Prize",
            "Congratulations! Your mobile number won Rs 25,00,000 in KBC lucky draw. "
            "Claim prize via WhatsApp.",
        ),
        (
            "Paytm cashback trap",
            "Congratulations! You received Rs 2500 cashback in Paytm. "
            "Enter UPI PIN on https://paytm-reward-claim.in to receive.",
        ),
        (
            "Fake TRAI / Police threat",
            "Notice from TRAI: Your SIM card will be blocked in 2 hours due to "
            "illegal activity. Press 9 to speak to Mumbai Police.",
        ),
        (
            "SBI hyphenated lookalike without shortener",
            "Verify KYC for your SBI account at https://sbi-kyc-portal.com/login",
        ),
    ]
    for label, text in scams:
        verdict, score, rules = _eval_cloud(text)
        assert verdict == Verdict.SUSPICIOUS, f"{label} scored {score} with {rules}"


def test_benign_indian_bank_and_personal_messages_not_false_positive() -> None:
    benign = [
        (
            "Genuine SBI transactional OTP",
            "JD-SBIBNK-T: 482913 is your OTP for State Bank of India login. "
            "Do not share it with anyone. Official site https://onlinesbi.sbi",
        ),
        (
            "Genuine HDFC official notice",
            "VM-HDFCBK-S: Your HDFC Bank statement is ready at https://hdfcbank.com",
        ),
        (
            "Personal dinner/call text",
            "Hey, reached home? Call me at +91 9876543210 once you reach.",
        ),
        (
            "Office invoice reminder",
            "Hi Riya, attached last month office catering invoice. Clear whenever possible.",
        ),
    ]
    for label, text in benign:
        verdict, score, rules = _eval_cloud(text)
        assert verdict == Verdict.NO_STRONG_EVIDENCE, f"{label} false positive {score}: {rules}"
