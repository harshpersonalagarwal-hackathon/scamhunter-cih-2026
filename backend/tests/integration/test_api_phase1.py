import asyncio
import json
import stat
from pathlib import Path
from uuid import UUID

import fakeredis.aioredis
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from scamhunter.api.schemas import CheckResultResponse, Verdict
from scamhunter.config import Settings
from scamhunter.db import build_session_factory
from scamhunter.events import append_check_event
from scamhunter.main import create_app
from scamhunter.models import CheckRecord
from tests.conftest import make_apk_bytes, make_jpeg_bytes, make_png_bytes


async def _poll_check_done(client: AsyncClient, check_id: str) -> dict[str, object]:
    for _ in range(250):
        resp = await client.get(f"/api/checks/{check_id}")
        assert resp.status_code == 200
        body = resp.json()
        if body["status"] in ("done", "failed"):
            return body
        await asyncio.sleep(0.04)
    raise AssertionError(f"Check {check_id} did not finish in time")


def _parse_sse_events(raw_body: str) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    for block in raw_body.replace("\r\n", "\n").split("\n\n"):
        for line in block.split("\n"):
            if line.startswith("data:"):
                payload = line.removeprefix("data:").strip()
                if payload:
                    events.append(json.loads(payload))
    return events


async def test_health_all_up__api_01(api_client: AsyncClient) -> None:
    resp = await api_client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["db"] == "ok"
    assert body["redis"] == "ok"
    assert body["queue"] == "ok"
    assert body["ollama"] == "ok"
    assert body["ocr"] == "ok"


async def test_health_ollama_stopped__api_02(
    test_settings: Settings,
    test_engine: AsyncEngine,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    async def down_ollama(_url: str) -> bool:
        return False

    app = create_app(
        settings=test_settings,
        engine=test_engine,
        redis_client=fake_redis,
        manage_redis=False,
        inline_worker=True,
        ollama_probe=down_ollama,
        ocr_probe=lambda: "tesseract",
    )
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
    ):
        resp = await client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ollama"] == "down"
    assert body["explainer"] == "template"
    assert body["status"] == "degraded"


async def test_submit_plain_text__api_03(api_client: AsyncClient) -> None:
    resp = await api_client.post("/api/checks", data={"text": "Hello bank team"})
    assert resp.status_code == 202
    body = resp.json()
    parsed = UUID(body["check_id"])
    assert parsed.version == 4
    result = await _poll_check_done(api_client, body["check_id"])
    assert result["status"] == "done"


async def test_submit_image_emits_ocr_step__api_04(api_client: AsyncClient) -> None:
    resp = await api_client.post(
        "/api/checks",
        files={"file": ("shot.png", make_png_bytes(), "image/png")},
    )
    assert resp.status_code == 202
    check_id = resp.json()["check_id"]
    await _poll_check_done(api_client, check_id)

    sse_resp = await api_client.get(f"/api/checks/{check_id}/events")
    assert sse_resp.status_code == 200
    events = _parse_sse_events(sse_resp.text)
    steps = [evt["step"] for evt in events]
    assert "ocr" in steps
    assert steps[-1] == "done"


async def test_submit_apk_emits_apk_step__api_05(api_client: AsyncClient) -> None:
    resp = await api_client.post(
        "/api/checks",
        files={"file": ("sample.apk", make_apk_bytes(), "application/vnd.android.package-archive")},
    )
    assert resp.status_code == 202
    check_id = resp.json()["check_id"]
    await _poll_check_done(api_client, check_id)

    sse_resp = await api_client.get(f"/api/checks/{check_id}/events")
    assert sse_resp.status_code == 200
    events = _parse_sse_events(sse_resp.text)
    steps = [evt["step"] for evt in events]
    assert "apk" in steps
    assert steps[-1] == "done"


async def test_submit_text_and_image_together__api_06(api_client: AsyncClient) -> None:
    resp = await api_client.post(
        "/api/checks",
        data={"text": "Urgent message with OTP 123456"},
        files={"file": ("chat.png", make_png_bytes(), "image/png")},
    )
    assert resp.status_code == 202
    check_id = resp.json()["check_id"]
    result = await _poll_check_done(api_client, check_id)
    assert result["input_kind"] == "mixed"
    checked = result["checked"]
    assert isinstance(checked, list)
    assert "ocr" in checked
    assert "123456" not in str(result["masked_text"])


async def test_submit_nothing_returns_422__api_07(api_client: AsyncClient) -> None:
    resp = await api_client.post("/api/checks", data={"text": "   "})
    assert resp.status_code == 422
    assert resp.json()["detail"] == "Add text, a link or a file"


async def test_get_unknown_check_returns_404__api_08(api_client: AsyncClient) -> None:
    resp = await api_client.get("/api/checks/00000000-0000-4000-8000-000000000000")
    assert resp.status_code == 404


async def test_get_invalid_uuid_returns_422__api_09(api_client: AsyncClient) -> None:
    resp = await api_client.get("/api/checks/not-a-uuid")
    assert resp.status_code == 422


async def test_sse_stream_order_ends_with_done__api_10(api_client: AsyncClient) -> None:
    resp = await api_client.post("/api/checks", data={"text": "Checking stream order"})
    check_id = resp.json()["check_id"]
    await _poll_check_done(api_client, check_id)

    sse_resp = await api_client.get(f"/api/checks/{check_id}/events")
    assert sse_resp.status_code == 200
    events = _parse_sse_events(sse_resp.text)
    seqs = [int(str(evt["seq"])) for evt in events]
    assert seqs == sorted(seqs)
    assert events[0]["step"] == "received"
    assert events[-1]["step"] == "done"


async def test_sse_reconnect_receives_remaining_events__api_11(
    test_settings: Settings,
    test_engine: AsyncEngine,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    session_factory = build_session_factory(test_engine)
    async with session_factory() as session:
        rec = CheckRecord(content_hash="sse_reconnect", input_kind="text", status="done")
        session.add(rec)
        await session.commit()
        await append_check_event(session, rec, "received", "completed", "Input received")
        await append_check_event(session, rec, "trust", "completed", "Trust checks complete")
        await append_check_event(session, rec, "rules", "completed", "Rules evaluated")
        await append_check_event(session, rec, "done", "completed", "Check complete")
        check_id = str(rec.id)

    app = create_app(
        settings=test_settings,
        engine=test_engine,
        redis_client=fake_redis,
        manage_redis=False,
        inline_worker=True,
    )
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
    ):
        sse_resp = await client.get(
            f"/api/checks/{check_id}/events",
            headers={"Last-Event-ID": "2"},
        )
    assert sse_resp.status_code == 200
    events = _parse_sse_events(sse_resp.text)
    assert [evt["step"] for evt in events] == ["rules", "done"]


async def test_result_matches_schema_and_allowed_verdicts__api_12(api_client: AsyncClient) -> None:
    resp = await api_client.post("/api/checks", data={"text": "Verify response schema"})
    check_id = resp.json()["check_id"]
    raw = await _poll_check_done(api_client, check_id)
    parsed = CheckResultResponse.model_validate(raw)
    assert parsed.verdict in {
        Verdict.SUSPICIOUS,
        Verdict.NO_STRONG_EVIDENCE,
        Verdict.INCONCLUSIVE,
    }


async def test_cors_unknown_origin_rejected__api_13(api_client: AsyncClient) -> None:
    preflight = await api_client.options(
        "/api/health",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert preflight.status_code == 400
    assert "access-control-allow-origin" not in preflight.headers


async def test_duplicate_submission_within_10_min_returns_cached__api_14(
    api_client: AsyncClient,
) -> None:
    first = await api_client.post("/api/checks", data={"text": "Same message   twice"})
    assert first.status_code == 202
    first_id = first.json()["check_id"]
    assert first.json()["cached"] is False
    await _poll_check_done(api_client, first_id)

    second = await api_client.post("/api/checks", data={"text": "Same message twice"})
    assert second.status_code == 202
    assert second.json()["check_id"] == first_id
    assert second.json()["cached"] is True


async def test_text_20000_chars_accepted__lim_01(api_client: AsyncClient) -> None:
    resp = await api_client.post("/api/checks", data={"text": "a" * 20000})
    assert resp.status_code == 202


async def test_text_20001_chars_rejected_413__lim_02(api_client: AsyncClient) -> None:
    resp = await api_client.post("/api/checks", data={"text": "a" * 20001})
    assert resp.status_code == 413
    assert "20000" in resp.json()["detail"]


async def test_image_10mb_accepted__lim_03(api_client: AsyncClient) -> None:
    payload = make_png_bytes(10 * 1024 * 1024)
    resp = await api_client.post(
        "/api/checks",
        files={"file": ("exact.png", payload, "image/png")},
    )
    assert resp.status_code == 202


async def test_image_10mb_plus_1_rejected_413__lim_04(api_client: AsyncClient) -> None:
    payload = make_png_bytes(10 * 1024 * 1024 + 1)
    resp = await api_client.post(
        "/api/checks",
        files={"file": ("over.png", payload, "image/png")},
    )
    assert resp.status_code == 413


async def test_apk_50mb_accepted__lim_05(api_client: AsyncClient) -> None:
    payload = make_apk_bytes(50 * 1024 * 1024)
    resp = await api_client.post(
        "/api/checks",
        files={"file": ("big.apk", payload, "application/vnd.android.package-archive")},
    )
    assert resp.status_code == 202


async def test_jpg_named_apk_sniffed_as_apk__lim_06(api_client: AsyncClient) -> None:
    resp = await api_client.post(
        "/api/checks",
        files={"file": ("photo.jpg", make_apk_bytes(), "image/jpeg")},
    )
    assert resp.status_code == 202
    result = await _poll_check_done(api_client, resp.json()["check_id"])
    assert result["input_kind"] == "apk"


async def test_apk_named_jpeg_sniffed_as_image__lim_07(api_client: AsyncClient) -> None:
    resp = await api_client.post(
        "/api/checks",
        files={"file": ("malware.apk", make_jpeg_bytes(), "application/octet-stream")},
    )
    assert resp.status_code == 202
    result = await _poll_check_done(api_client, resp.json()["check_id"])
    assert result["input_kind"] == "image"


async def test_path_traversal_filename_stored_by_hash_0600__lim_08(
    api_client: AsyncClient,
    test_settings: Settings,
    test_engine: AsyncEngine,
) -> None:
    png_bytes = make_png_bytes()
    resp = await api_client.post(
        "/api/checks",
        files={"file": ("../../etc/passwd", png_bytes, "image/png")},
    )
    assert resp.status_code == 202
    check_id = UUID(resp.json()["check_id"])

    session_factory = build_session_factory(test_engine)
    async with session_factory() as session:
        rec = await session.scalar(select(CheckRecord).where(CheckRecord.id == check_id))
    assert rec is not None
    assert rec.upload_sha256 is not None
    stored_path = Path(test_settings.upload_path) / rec.upload_sha256
    assert stored_path.exists()
    assert stat.S_IMODE(stored_path.stat().st_mode) == 0o600
    assert not Path("/etc/passwd.png").exists()


async def test_redis_down_runs_inline_and_reports_degraded__deg_01(
    test_settings: Settings,
    test_engine: AsyncEngine,
) -> None:
    async def ok_ollama(_url: str) -> bool:
        return True

    app = create_app(
        settings=test_settings,
        engine=test_engine,
        redis_client=None,
        manage_redis=False,
        inline_worker=True,
        ollama_probe=ok_ollama,
        ocr_probe=lambda: "tesseract",
    )
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
    ):
        health_resp = await client.get("/api/health")
        assert health_resp.status_code == 200
        assert health_resp.json()["redis"] == "down"
        assert health_resp.json()["queue"] == "degraded"

        create_resp = await client.post("/api/checks", data={"text": "Redis down test"})
        assert create_resp.status_code == 202
        result = await _poll_check_done(client, create_resp.json()["check_id"])
        assert result["status"] == "done"


async def test_postgres_down_returns_503__deg_02(
    test_settings: Settings,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    broken_settings = test_settings.model_copy(
        update={"database_url": "postgresql+psycopg://127.0.0.1:1/missing"}
    )

    async def down_db(_engine: AsyncEngine) -> bool:
        return False

    app = create_app(
        settings=broken_settings,
        redis_client=fake_redis,
        manage_redis=False,
        db_probe=down_db,
        ollama_probe=lambda _url: _async_true(),
        ocr_probe=lambda: "tesseract",
    )
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
    ):
        health_resp = await client.get("/api/health")
        assert health_resp.status_code == 503
        assert health_resp.json()["db"] == "down"

        check_resp = await client.post("/api/checks", data={"text": "DB down test"})
        assert check_resp.status_code == 503
        assert "Database" in check_resp.json()["detail"]


async def _async_true() -> bool:
    return True
