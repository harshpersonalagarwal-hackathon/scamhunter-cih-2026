import json
import time
from pathlib import Path
from unittest.mock import patch

from hypothesis import given, settings
from hypothesis import strategies as st

from scamhunter.trust.brands import load_registry
from scamhunter.trust.runner import run_trust_checks
from scamhunter.trust.trai import parse_trai_header
from scamhunter.trust.url_checks import analyze_url

REPO_ROOT = Path(__file__).resolve().parents[3]


def _hints(text: str) -> set[str]:
    res = run_trust_checks(text)
    return {ev.rule_hint for ev in res.evidence}


def test_official_bank_in_gives_positive_trust__tr_01() -> None:
    hints = _hints("Visit https://fixturebank.bank.in/security")
    assert "trust.bank_in" in hints


def test_lookalike_bank_in_subdomain_flags_strong_signal__tr_02() -> None:
    hints = _hints("Login at https://fixturebank.bank.in.login-verify.example/auth")
    assert "url.lookalike_subdomain" in hints
    assert "trust.bank_in" not in hints


def test_govt_claim_with_g_suffix_gives_positive_trust__tr_03() -> None:
    hints = _hints("VM-FXGOVT-G: Verify official notice at https://fxgovt.gov.in")
    assert "trust.trai_govt" in hints
    assert "trai.govt_wrong_suffix" not in hints


def test_govt_claim_with_p_suffix_flags_signal__tr_04() -> None:
    hints = _hints("VM-FXGOVT-P: Pending RTO e-Challan fine Rs 1500. Pay now.")
    assert "trai.govt_wrong_suffix" in hints


def test_bank_claim_from_10_digit_mobile_flags_signal__tr_05() -> None:
    hints = _hints("9000000002: Your bank KYC is pending and account will be blocked.")
    assert "trai.mobile_bank_sender" in hints


def test_promotional_header_asking_kyc_flags_signal__tr_06() -> None:
    hints = _hints("AD-KAVACH-P: Your bank KYC expires today, update immediately.")
    assert "trai.promotional_kyc" in hints


def test_transactional_otp_without_link_has_no_negative_signal__tr_07() -> None:
    hints = _hints("AD-UNTYFX-T: 482913 is your OTP for login. Do not share it with anyone.")
    assert hints == set()


def test_malformed_trai_header_handled_without_crash__tr_08() -> None:
    parsed = parse_trai_header("XX- Your alert notice")
    assert parsed is not None
    assert parsed.kind == "unknown"


def test_lowercase_trai_header_parsed__tr_09() -> None:
    parsed = parse_trai_header("vm-fxbank-s: Alert for account activity")
    assert parsed is not None
    assert parsed.circle == "VM"
    assert parsed.sender_id == "FXBANK"
    assert parsed.suffix == "S"
    assert parsed.kind == "service"


def test_header_without_suffix_produces_weak_signal__tr_10() -> None:
    parsed = parse_trai_header("VM-FXBANK: Statement generated")
    assert parsed is not None
    assert parsed.suffix is None
    assert parsed.kind == "none"
    assert "trai.no_suffix" in _hints("VM-FXBANK: Your bank statement is ready")


def test_digital_arrest_phrases_hindi__tr_19() -> None:
    hints = _hints("मैं सीबीआई साइबर सेल से बोल रहा हूँ, आप डिजिटल अरेस्ट में हैं।")
    assert "claim.authority" in hints
    assert "threat.consequence" in hints


def test_investment_group_phrases_english__tr_20() -> None:
    hints = _hints("Join VIP stock tips for daily guaranteed profit with payout proof")
    assert "lure.too_good" in hints


def test_kyc_expiry_phrases_marathi__tr_21() -> None:
    hints = _hints("तुमचे केवायसी आज बंद होणार आहे. खाते वाचवण्यासाठी लगेच अपडेट करा.")
    assert "claim.bank_wallet" in hints
    assert "threat.consequence" in hints


def test_electricity_disconnection_threat__tr_22() -> None:
    hints = _hints("Your electricity connection will be disconnected tonight 9:30 PM.")
    assert "claim.utility_telecom" in hints
    assert "threat.consequence" in hints


def test_parcel_customs_fee_phrase__tr_23() -> None:
    hints = _hints("Customs Alert: parcel is stuck at airport customs, pay clearance fee.")
    assert "claim.courier" in hints
    assert "ask.pay" in hints


def test_part_time_task_scam_phrase__tr_24() -> None:
    hints = _hints("Part-time task: like 3 videos and earn Rs 1500 daily, complete prepaid task.")
    assert "lure.too_good" in hints


def test_benign_family_chat_mentioning_bank_no_phrase_evidence__tr_25() -> None:
    hints = _hints("Did you visit the bank branch today? Yes, Fixture Bank is closed on Saturday.")
    assert hints == set()


def test_genuine_bank_otp_on_t_header_no_strong_signal__tr_26() -> None:
    msg = (
        "AD-UNTYFX-T: 410137 is your OTP for Unity Fixture Bank login. "
        "Do not share it with anyone. Visit https://unityfixture.bank.in."
    )
    res = run_trust_checks(msg)
    negatives = [ev for ev in res.evidence if ev.weight_hint > 0]
    assert negatives == []


def test_trust_layer_p95_under_50ms__tr_27() -> None:
    chat_files = sorted((REPO_ROOT / "fixtures" / "cases" / "chat").glob("*.json"))
    samples: list[str] = []
    for path in chat_files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        joined = "\n".join(m.get("text", "") for m in payload.get("messages", []))
        if joined.strip():
            samples.append(joined)
    assert len(samples) >= 50
    _ = run_trust_checks(samples[0])  # warm registry & caches
    durations_ms: list[float] = []
    for text in samples:
        t0 = time.perf_counter()
        run_trust_checks(text)
        durations_ms.append((time.perf_counter() - t0) * 1000.0)
    durations_ms.sort()
    p95 = durations_ms[int(0.95 * len(durations_ms))]
    assert p95 < 50.0, f"p95 trust runtime was {p95:.2f} ms"


def test_brand_registry_hot_reload_without_restart__tr_28(tmp_path: Path) -> None:
    brands_file = tmp_path / "brands.yaml"
    brands_file.write_text(
        """
brands:
  - name: "Alpha Bank"
    aliases: ["alphabank"]
    official_domains: ["alphabank.bank.in"]
    sender_ids: ["ALPHAB"]
    kind: "bank"
shorteners: []
risky_tlds: ["xyz"]
""",
        encoding="utf-8",
    )
    reg1 = load_registry(path=brands_file)
    assert "alphabank" in reg1.all_aliases

    time.sleep(0.02)
    brands_file.write_text(
        """
brands:
  - name: "Alpha Bank"
    aliases: ["alphabank"]
    official_domains: ["alphabank.bank.in"]
    sender_ids: ["ALPHAB"]
    kind: "bank"
  - name: "Beta Bank"
    aliases: ["betabank"]
    official_domains: ["betabank.bank.in"]
    sender_ids: ["BETABK"]
    kind: "bank"
shorteners: []
risky_tlds: ["xyz"]
""",
        encoding="utf-8",
    )
    reg2 = load_registry(path=brands_file)
    assert "betabank" in reg2.all_aliases


def test_bad_brand_entry_skipped_with_warning__tr_30(tmp_path: Path) -> None:
    brands_file = tmp_path / "bad_brands.yaml"
    brands_file.write_text(
        """
brands:
  - "not-a-mapping"
  - name: ""
    aliases: ["broken"]
  - name: "Valid Fixture"
    aliases: ["validfixture"]
    official_domains: ["validfixture.bank.in"]
    sender_ids: ["VALDFX"]
    kind: "bank"
risky_tlds: ["xyz"]
""",
        encoding="utf-8",
    )
    reg = load_registry(path=brands_file)
    assert len(reg.brands) == 1
    assert reg.brands[0].name == "Valid Fixture"


def test_url_punycode_and_cyrillic_homoglyph__url_01_02() -> None:
    reg = load_registry()
    _, ev_puny = analyze_url("https://xn--fxturebank-u4a.example/login", reg)
    _, ev_cyr = analyze_url("https://fixtureb\u0430nk.example/kyc", reg)
    assert any(e.rule_hint == "url.idn_homoglyph" for e in ev_puny)
    assert any(e.rule_hint == "url.idn_homoglyph" for e in ev_cyr)


def test_url_typosquat_vs_3_edits__url_03_04() -> None:
    reg = load_registry()
    _, ev_1 = analyze_url("https://fixturbank.example/login", reg)
    _, ev_far = analyze_url("https://communityportal.example/news", reg)
    _, ev_3 = analyze_url("https://fxxturebxxx.example/home", reg)
    assert any(e.rule_hint == "url.typosquat" for e in ev_1)
    assert not any(e.rule_hint == "url.typosquat" for e in ev_far)
    assert not any(e.rule_hint == "url.typosquat" for e in ev_3)


def test_url_subdomain_ip_at_long_shortener_schemes__url_05_to_13() -> None:
    reg = load_registry()
    assert any(
        e.rule_hint == "url.lookalike_subdomain"
        for e in analyze_url("https://fixturebank.evil.example/kyc", reg)[1]
    )
    assert any(
        e.rule_hint == "url.ip_literal" for e in analyze_url("http://203.0.113.7/login", reg)[1]
    )
    assert any(
        e.rule_hint == "url.userinfo_at"
        for e in analyze_url("http://user@example.test/login", reg)[1]
    )
    assert any(
        e.rule_hint == "url.very_long"
        for e in analyze_url("https://example.test/verify?t=" + "a" * 300, reg)[1]
    )
    assert any(
        e.rule_hint == "url.shortener" for e in analyze_url("https://fxurl.test/abc", reg)[1]
    )
    assert any(
        e.rule_hint == "url.dangerous_scheme"
        for e in analyze_url("data:text/html,<h1>Hi</h1>", reg)[1]
    )
    assert any(
        e.rule_hint == "url.dangerous_scheme" for e in analyze_url("javascript:alert(1)", reg)[1]
    )
    assert any(
        e.rule_hint == "url.intent_scheme" for e in analyze_url("intent://pay#Intent;end", reg)[1]
    )
    assert any(
        e.rule_hint == "url.upi_intent"
        for e in analyze_url("upi://pay?pa=refund@fixtureupi&am=1500", reg)[1]
    )


def test_url_normalization_ports_gov_in_emoji_percent__url_14_to_24() -> None:
    reg = load_registry()
    norm_no_scheme, _ = analyze_url("example.test/kyc", reg)
    assert norm_no_scheme == "https://example.test/kyc"

    norm_upper, ev_upper = analyze_url("https://FIXTUREBANK.BANK.IN/help", reg)
    assert norm_upper == "https://fixturebank.bank.in/help"
    assert any(e.rule_hint == "trust.bank_in" for e in ev_upper)

    norm_dot, ev_dot = analyze_url("https://fixturebank.bank.in./tips", reg)
    assert norm_dot == "https://fixturebank.bank.in/tips"
    assert any(e.rule_hint == "trust.bank_in" for e in ev_dot)

    norm_port, ev_port = analyze_url("https://example.test:8080/login", reg)
    assert ":8080" in norm_port
    assert any(e.rule_hint == "url.unusual_port" for e in ev_port)

    _, ev_gov = analyze_url("https://fxgovt.gov.in/notice", reg)
    assert any(e.rule_hint == "trust.gov_in" for e in ev_gov)
    assert "safe" not in " ".join(e.title.lower() + e.detail.lower() for e in ev_gov)

    _, ev_gov_sub = analyze_url("https://gov.in.example.xyz/claim", reg)
    assert any(e.rule_hint == "url.lookalike_gov_subdomain" for e in ev_gov_sub)
    assert any(e.rule_hint == "url.risky_tld" for e in ev_gov_sub)

    _, ev_emoji = analyze_url("https://💰.example/prize", reg)
    assert any(e.rule_hint == "url.emoji_domain" for e in ev_emoji)

    _, ev_pct = analyze_url("https://fixture%62ank.example/login", reg)
    assert any(e.rule_hint == "url.percent_encoded_host" for e in ev_pct)
    assert any(e.rule_hint == "url.typosquat" for e in ev_pct)

    res_dup = run_trust_checks(" ".join(["https://fixturbank.example/login"] * 5))
    assert len(res_dup.urls_checked) == 1
    assert sum(1 for ev in res_dup.evidence if ev.rule_hint == "url.typosquat") == 1


def test_tldextract_never_calls_network__url_20() -> None:
    reg = load_registry()
    with patch("urllib.request.urlopen", side_effect=AssertionError("network call forbidden")):
        _, evs = analyze_url("https://fixturbank.example/kyc", reg)
    assert any(e.rule_hint == "url.typosquat" for e in evs)


@settings(max_examples=10000, deadline=None)
@given(raw=st.text())
def test_url_parser_never_raises__url_21(raw: str) -> None:
    reg = load_registry()
    norm, evs = analyze_url(raw, reg)
    assert isinstance(norm, str)
    assert isinstance(evs, list)


def test_official_domain_label_bug_fixed_and_apk_url_flagged() -> None:
    reg = load_registry(include_test=False)
    _, ev_mahadiscom = analyze_url("https://www.mahadiscom.in", reg)
    assert any(e.rule_hint == "trust.official_domain" for e in ev_mahadiscom)
    assert not any(e.rule_hint == "trust.gov_in" for e in ev_mahadiscom)
    assert all(".gov.in" not in e.title.lower() for e in ev_mahadiscom)

    _, ev_apk = analyze_url("https://rto-portal.top/files/echallan.apk", reg)
    apk_hints = {e.rule_hint for e in ev_apk}
    assert "ask.install" in apk_hints
    assert "channel.anomaly" in apk_hints

    _, ev_tax = analyze_url("https://incometax-parivahan-refund.in/claim", reg)
    tax_hints = {e.rule_hint for e in ev_tax}
    assert "url.sensitive_keywords" in tax_hints
    assert "channel.anomaly" in tax_hints
