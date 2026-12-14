from datetime import UTC, datetime, timedelta

from httpx import AsyncClient

from tests.integration.test_api_phase1 import _poll_check_done


async def test_pack_skeleton_create_download_and_verify(api_client: AsyncClient) -> None:
    check_resp = await api_client.post("/api/checks", data={"text": "Suspicious payment link"})
    check_id = check_resp.json()["check_id"]
    await _poll_check_done(api_client, check_id)

    past_time = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    pack_resp = await api_client.post(
        "/api/packs",
        json={
            "check_id": check_id,
            "amount_inr": 5000,
            "utr": "123456789012",
            "incident_time": past_time,
            "bank_or_app": "Fixture Bank",
            "suspect_identifier": "test@okfixture",
            "description": "Transferred money after receiving a fake link.",
            "language": "en",
        },
    )
    assert pack_resp.status_code == 200
    pack_body = pack_resp.json()

    pdf_resp = await api_client.get(pack_body["download_url"])
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF-")

    verify_match = await api_client.post(
        "/api/packs/verify",
        files={"file": ("pack.pdf", pdf_resp.content, "application/pdf")},
    )
    assert verify_match.status_code == 200
    assert verify_match.json()["status"] == "match"

    verify_unknown = await api_client.post(
        "/api/packs/verify",
        files={"file": ("other.pdf", b"%PDF-1.4\nother", "application/pdf")},
    )
    assert verify_unknown.status_code == 200
    assert verify_unknown.json()["status"] == "unknown"


async def test_analyst_queue_and_review_skeleton(api_client: AsyncClient) -> None:
    resp = await api_client.post(
        "/api/checks",
        files={"file": ("blob.bin", b"\x01\x02\x03\x04not_known", "application/octet-stream")},
    )
    check_id = resp.json()["check_id"]
    result = await _poll_check_done(api_client, check_id)
    assert result["verdict"] == "INCONCLUSIVE"

    queue_resp = await api_client.get("/api/analyst/queue")
    assert queue_resp.status_code == 200
    items = queue_resp.json()
    assert any(item["check_id"] == check_id and item["reviewed"] is False for item in items)

    review_resp = await api_client.post(
        f"/api/analyst/{check_id}/review",
        json={"reviewer": "volunteer_1", "decision": "confirmed_inconclusive", "notes": "Checked"},
    )
    assert review_resp.status_code == 200
    assert review_resp.json()["decision"] == "confirmed_inconclusive"

    queue_after = await api_client.get("/api/analyst/queue")
    assert any(
        item["check_id"] == check_id and item["reviewed"] is True for item in queue_after.json()
    )


async def test_demo_scenarios_skeleton(api_client: AsyncClient) -> None:
    list_resp = await api_client.get("/api/demo/scenarios")
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 5

    run_resp = await api_client.post("/api/demo/scenarios/echallan_apk")
    assert run_resp.status_code == 202
    done = await _poll_check_done(api_client, run_resp.json()["check_id"])
    assert done["status"] == "done"
