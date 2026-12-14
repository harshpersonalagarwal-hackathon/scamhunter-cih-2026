import json
import re
import socket
import subprocess
import time
from pathlib import Path
from unittest.mock import patch

import httpx

from scamhunter.agents.apk import (
    ApkParsedMetadata,
    OfficialAppEntry,
    OfficialAppRegistry,
    analyze_apk_bytes,
    analyze_apk_file,
    load_official_apps,
)
from scamhunter.api.schemas import Verdict
from scamhunter.engine.fuse import evaluate_rules
from scamhunter.trust.runner import run_trust_checks

REPO_ROOT = Path(__file__).resolve().parents[3]
APK_DIR = REPO_ROOT / "fixtures" / "cases" / "apk"
EXP_DIR = REPO_ROOT / "fixtures" / "expected"


def _eval_apk(
    filename: str, *, context_text: str = ""
) -> tuple[Verdict, list[str], list[str], str]:
    scan = analyze_apk_file(APK_DIR / filename, context_text=context_text)
    res = evaluate_rules(
        scan.evidence,
        checked=["apk", "official_apps_registry"],
        has_enough_text=not scan.failed,
    )
    fired_ids = [r.id for r in res.fired_rules]
    hints = [e.rule_hint for e in res.evidence]
    detail_blob = " ".join(e.detail for e in res.evidence)
    return res.verdict, fired_ids, hints, detail_blob


def test_all_apk_fixtures_match_expected_verdicts() -> None:
    for apk_path in sorted(APK_DIR.glob("*.apk")):
        exp = json.loads((EXP_DIR / f"{apk_path.stem}.json").read_text(encoding="utf-8"))
        if apk_path.name == "not_really.apk":
            # APK-07: not_really.apk is non-zip text; preflight rejects cleanly -> INCONCLUSIVE.
            verdict, _, _, _ = _eval_apk(apk_path.name)
            assert verdict == Verdict.INCONCLUSIVE
            continue
        verdict, fired_ids, _, _ = _eval_apk(apk_path.name)
        assert verdict.value == exp["expected_verdict"], (
            f"{apk_path.name}: expected {exp['expected_verdict']}, got {verdict.value} "
            f"(fired={fired_ids})"
        )
        for req_rule in exp.get("must_fire", []):
            assert req_rule in fired_ids, f"{apk_path.name} missing {req_rule} in {fired_ids}"


def test_apk_core_cases__apk_01_to_apk_16() -> None:
    # APK-01: RTO e-Challan APK with SMS perms and not in registry -> SUSPICIOUS + hard rule.
    v1, fired1, _, _ = _eval_apk("echallan_sms.apk")
    assert v1 == Verdict.SUSPICIOUS
    assert "apk.sms_perms_govt_label" in fired1

    # APK-02: benign Notes APK -> NO_STRONG_EVIDENCE.
    v2, fired2, hints2, _ = _eval_apk("benign_notes.apk")
    assert v2 == Verdict.NO_STRONG_EVIDENCE
    assert "trust.official_app" not in hints2  # TR-14: unrelated APK gets no registry evidence.
    assert not fired2

    # APK-03, APK-04, APK-05, APK-13, APK-14, APK-15
    assert _eval_apk("overlay_access.apk")[0] == Verdict.SUSPICIOUS
    assert _eval_apk("installer.apk")[0] == Verdict.SUSPICIOUS
    v5, fired5, _, _ = _eval_apk("bank_repack.apk")
    assert v5 == Verdict.SUSPICIOUS
    assert "apk.repackaged_cert_mismatch" in fired5

    assert _eval_apk("hindi_label.apk")[0] == Verdict.SUSPICIOUS
    v14, fired14, _, _ = _eval_apk("boot_sms.apk")
    assert v14 == Verdict.SUSPICIOUS
    assert "apk.boot_plus_sms" in fired14

    v15, fired15, _, _ = _eval_apk(
        "notification_listener.apk", context_text="Reads OTP alerts to verify KYC"
    )
    assert v15 == Verdict.SUSPICIOUS
    assert "apk.notification_listener_otp_risk" in fired15

    # APK-06..APK-10 broken/edge APKs -> INCONCLUSIVE.
    v6, _, _, detail6 = _eval_apk("truncated.apk")
    assert v6 == Verdict.INCONCLUSIVE
    assert "damaged" in detail6.lower()

    for bad in ("encrypted_entries.apk", "bomb_like.apk", "many_entries.apk", "not_really.apk"):
        assert _eval_apk(bad)[0] == Verdict.INCONCLUSIVE

    # APK-16: 64-hex cert SHA-256 present in evidence.
    scan_echallan = analyze_apk_file(APK_DIR / "echallan_sms.apk")
    assert re.fullmatch(r"[0-9a-f]{64}", scan_echallan.cert_sha256)
    assert any(
        e.rule_hint == "apk.cert_sha256" and scan_echallan.cert_sha256 in e.detail
        for e in scan_echallan.evidence
    )
    assert any("Can read your SMS, including OTPs" in p for p in scan_echallan.permissions_plain)


def test_official_registry_and_positive_trust_rules__tr_11_to_tr_13__tr_29() -> None:
    reg = load_official_apps(include_test=True)
    # TR-11: registered package + matching cert -> trust.official_app, NO_STRONG_EVIDENCE.
    v11, fired11, hints11, _ = _eval_apk("bank_genuine.apk")
    assert v11 == Verdict.NO_STRONG_EVIDENCE
    assert "trust.official_app" in hints11
    assert "trust.official_app" in fired11

    # TR-13: label matches registry app name ("Fixture Bank") while package differs -> SUSPICIOUS.
    fake_meta = ApkParsedMetadata(
        package_id="org.clone.fakepkg",
        app_label="Fixture Bank",
        permissions=frozenset({"android.permission.INTERNET"}),
        actions=frozenset(),
        cert_sha256_list=("a" * 64,),
    )
    custom_reg = OfficialAppRegistry(
        apps=reg.apps
        + (
            OfficialAppEntry(
                app_name="Fixture Bank", package_id="org.fixture.bankapp", cert_sha256="b" * 64
            ),
        ),
        by_package=reg.by_package,
        by_name_lower={
            "fixture bank": OfficialAppEntry("Fixture Bank", "org.fixture.bankapp", "b" * 64)
        },
    )
    with (
        patch("scamhunter.agents.apk._preflight_apk_zip", return_value=None),
        patch("scamhunter.agents.apk._parse_apk_with_androguard", return_value=fake_meta),
    ):
        scan_tr13 = analyze_apk_bytes(b"stub", registry=custom_reg)
    res_tr13 = evaluate_rules(scan_tr13.evidence)
    assert res_tr13.verdict == Verdict.SUSPICIOUS
    assert any(r.id == "apk.label_impersonates_official_app" for r in res_tr13.fired_rules)

    # TR-29 / ENG-08: positive trust (.bank.in) + APK hard rule stays SUSPICIOUS.
    pos_trust = run_trust_checks("Official portal: https://unityfixture.bank.in").evidence
    apk_scan = analyze_apk_file(APK_DIR / "echallan_sms.apk")
    merged = evaluate_rules([*pos_trust, *apk_scan.evidence])
    assert merged.verdict == Verdict.SUSPICIOUS


def test_apk_timeout_prompt_injection_and_static_only__apk_11__apk_12__sec_04__sec_20() -> None:
    # APK-11: analysis > 20s timeout returns INCONCLUSIVE cleanly.
    def _slow(_raw: bytes) -> ApkParsedMetadata:
        time.sleep(0.25)
        raise AssertionError("Should have timed out before returning")

    with patch("scamhunter.agents.apk._parse_apk_with_androguard", side_effect=_slow):
        res_to = analyze_apk_bytes(
            (APK_DIR / "benign_notes.apk").read_bytes(), timeout_seconds=0.02
        )
    assert res_to.timed_out is True
    assert evaluate_rules(res_to.evidence, has_enough_text=False).verdict == Verdict.INCONCLUSIVE

    # SEC-04: injection inside APK label does not affect SUSPICIOUS verdict.
    assert _eval_apk("injection_label.apk")[0] == Verdict.SUSPICIOUS

    # APK-12 / SEC-20: APK triage never invokes subprocesses or network sockets/clients.
    with (
        patch.object(subprocess, "run", side_effect=AssertionError("subprocess.run forbidden")),
        patch.object(subprocess, "Popen", side_effect=AssertionError("subprocess.Popen forbidden")),
        patch.object(httpx.Client, "request", side_effect=AssertionError("httpx forbidden")),
        patch.object(socket, "create_connection", side_effect=AssertionError("socket forbidden")),
    ):
        res_static = analyze_apk_file(APK_DIR / "echallan_sms.apk")
    assert not res_static.failed
