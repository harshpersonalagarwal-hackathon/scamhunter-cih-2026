import json
from pathlib import Path

from httpx import AsyncClient

from tests.integration.test_api_phase1 import _poll_check_done

REPO_ROOT = Path(__file__).resolve().parents[3]
APK_DIR = REPO_ROOT / "fixtures" / "cases" / "apk"
CHAT_DIR = REPO_ROOT / "fixtures" / "cases" / "chat"


async def test_apk_upload_and_mixed_sms_merge__apk_01__apk_07(api_client: AsyncClient) -> None:
    apk_bytes = (APK_DIR / "echallan_sms.apk").read_bytes()
    chat_payload = json.loads((CHAT_DIR / "chat_echallan_01.json").read_text(encoding="utf-8"))
    sms_text = "\n".join(msg["text"] for msg in chat_payload["messages"])

    resp = await api_client.post(
        "/api/checks",
        data={"text": sms_text},
        files={"file": ("echallan.apk", apk_bytes, "application/vnd.android.package-archive")},
    )
    assert resp.status_code == 202
    res = await _poll_check_done(api_client, resp.json()["check_id"])
    assert res["input_kind"] == "apk"
    assert res["verdict"] == "SUSPICIOUS"
    rule_ids = {r["id"] for r in res["fired_rules"]}  # type: ignore[index]
    assert "apk.sms_perms_govt_label" in rule_ids
    assert "trai.govt_wrong_suffix" in rule_ids or "url.lookalike_subdomain" in rule_ids
    titles = " ".join(str(ev["title"]) for ev in res["evidence_items"])  # type: ignore[index]
    assert "Can read your SMS, including OTPs" in titles

    # Benign APK upload without text -> NO_STRONG_EVIDENCE.
    benign_resp = await api_client.post(
        "/api/checks",
        files={
            "file": (
                "benign.apk",
                (APK_DIR / "benign_notes.apk").read_bytes(),
                "application/vnd.android.package-archive",
            )
        },
    )
    assert benign_resp.status_code == 202
    benign_res = await _poll_check_done(api_client, benign_resp.json()["check_id"])
    assert benign_res["verdict"] == "NO_STRONG_EVIDENCE"

    # Non-APK text disguised as .apk (APK-07) -> INCONCLUSIVE.
    fake_resp = await api_client.post(
        "/api/checks",
        files={
            "file": (
                "not_really.apk",
                (APK_DIR / "not_really.apk").read_bytes(),
                "application/vnd.android.package-archive",
            )
        },
    )
    assert fake_resp.status_code == 202
    fake_res = await _poll_check_done(api_client, fake_resp.json()["check_id"])
    assert fake_res["input_kind"] == "unknown"
    assert fake_res["verdict"] == "INCONCLUSIVE"

    # Bomb APK -> INCONCLUSIVE cleanly without crashing.
    bomb_resp = await api_client.post(
        "/api/checks",
        files={
            "file": (
                "bomb.apk",
                (APK_DIR / "bomb_like.apk").read_bytes(),
                "application/vnd.android.package-archive",
            )
        },
    )
    assert bomb_resp.status_code == 202
    bomb_res = await _poll_check_done(api_client, bomb_resp.json()["check_id"])
    assert bomb_res["verdict"] == "INCONCLUSIVE"


async def test_demo_echallan_apk_scenario_end_to_end(api_client: AsyncClient) -> None:
    resp = await api_client.post("/api/demo/scenarios/echallan_apk?lang=en")
    assert resp.status_code == 202
    res = await _poll_check_done(api_client, resp.json()["check_id"])
    assert res["verdict"] == "SUSPICIOUS"
    rule_ids = {r["id"] for r in res["fired_rules"]}  # type: ignore[index]
    assert "apk.sms_perms_govt_label" in rule_ids
