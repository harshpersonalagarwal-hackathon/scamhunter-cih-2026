import asyncio
from pathlib import Path

import fakeredis.aioredis
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from scamhunter.config import Settings
from scamhunter.db import build_session_factory
from scamhunter.engine.expr import RuleConfigError
from scamhunter.main import create_app
from scamhunter.models import CheckRecord, EvidenceItemRecord
from tests.integration.test_api_phase1 import _poll_check_done


async def test_health_reports_version_rss_and_inline_queue__dep_02__dep_08(
    test_settings: Settings,
    test_engine: AsyncEngine,
) -> None:
    cfg = test_settings.model_copy(
        update={
            "app_version": "0.2.0",
            "queue": "inline",
            "cors_origins": "https://harsh.github.io",
        }
    )

    async def ok_ollama(_url: str) -> bool:
        return True

    app = create_app(
        settings=cfg,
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
        resp = await client.get("/api/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["version"] == "0.2.0"
        assert body["queue"] == "inline"
        assert isinstance(body["rss_mb"], float)
        assert body["rss_mb"] > 0.0

        cors_ok = await client.options(
            "/api/health",
            headers={
                "Origin": "https://harsh.github.io",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert cors_ok.headers.get("access-control-allow-origin") == "https://harsh.github.io"


async def test_emoji_only_text_returns_inconclusive__int_02(api_client: AsyncClient) -> None:
    resp = await api_client.post("/api/checks", data={"text": "😀🔥🚨💸"})
    assert resp.status_code == 202
    done = await _poll_check_done(api_client, resp.json()["check_id"])
    assert done["verdict"] == "INCONCLUSIVE"
    assert "not enough readable text" in str(done["summary"]).lower()


async def test_full_check_redacts_pii_from_logs_and_db__red_15__red_16(
    api_client: AsyncClient,
    test_engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_otp = "839204"
    secret_phone = "9810000007"
    secret_pan = "ABCDE1234F"
    secret_email = "priya.fixture@example.test"
    secret_upi = "priya@okfixture"
    text = (
        f"AD-KAVACH-P: Urgent KYC blocked! Share OTP {secret_otp} or call {secret_phone}, "
        f"PAN {secret_pan}, email {secret_email}, send fee to {secret_upi} "
        f"at https://fixturebank.bank.in.verify.test/kyc"
    )
    with caplog.at_level("DEBUG"):
        resp = await api_client.post("/api/checks", data={"text": text})
    assert resp.status_code == 202
    check_id = resp.json()["check_id"]
    done = await _poll_check_done(api_client, check_id)
    assert done["verdict"] == "SUSPICIOUS"

    for secret in (secret_otp, secret_phone, secret_pan, secret_email, secret_upi):
        assert secret not in caplog.text
        assert secret not in str(done)

    session_factory = build_session_factory(test_engine)
    async with session_factory() as session:
        rec = (await session.execute(select(CheckRecord))).scalar_one()
        items = (await session.execute(select(EvidenceItemRecord))).scalars().all()
        dumped = f"{rec.masked_text} {rec.summary} {rec.reasons} {rec.events} " + " ".join(
            f"{i.title} {i.detail}" for i in items
        )
        for secret in (secret_otp, secret_phone, secret_pan, secret_email, secret_upi):
            assert secret not in dumped


async def test_multilingual_pipeline_outputs_requested_language(api_client: AsyncClient) -> None:
    resp = await api_client.post(
        "/api/checks",
        data={
            "text": "Urgent KYC expires today: https://fixturebank.bank.in.verify.test/kyc",
            "lang": "hi",
        },
    )
    assert resp.status_code == 202
    check_id = resp.json()["check_id"]
    done = await _poll_check_done(api_client, check_id)
    assert done["verdict"] == "SUSPICIOUS"
    assert any(ord(ch) >= 0x0900 and ord(ch) <= 0x097F for ch in str(done["summary"]))

    mr_resp = await api_client.get(f"/api/checks/{check_id}?lang=mr")
    assert mr_resp.status_code == 200
    assert any("फसवणुकी" in str(mr_resp.json()["summary"]) for _ in [1])


async def test_demo_text_scenarios_produce_suspicious_verdict__dep_03(
    api_client: AsyncClient,
) -> None:
    for name in ("digital_arrest", "fake_kyc_link", "echallan_apk"):
        resp = await api_client.post(f"/api/demo/scenarios/{name}")
        assert resp.status_code == 202
        done = await _poll_check_done(api_client, resp.json()["check_id"])
        assert done["verdict"] == "SUSPICIOUS"


async def test_rate_limit_30_checks_per_minute__sec_12(api_client: AsyncClient) -> None:
    statuses: list[int] = []
    for idx in range(31):
        resp = await api_client.post(
            "/api/checks",
            data={"text": f"Check rate limit sample payload #{idx} please verify"},
        )
        statuses.append(resp.status_code)
        await asyncio.sleep(0.002)
    assert all(code == 202 for code in statuses[:30])
    assert statuses[30] == 429


async def test_security_headers_and_cors_enforcement__sec_13__sec_14(
    api_client: AsyncClient,
) -> None:
    resp = await api_client.get("/api/health")
    assert (
        resp.headers.get("content-security-policy") == "default-src 'none'; frame-ancestors 'none'"
    )
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("referrer-policy") == "no-referrer"

    bad_cors = await api_client.options(
        "/api/checks",
        headers={"Origin": "https://attacker.example", "Access-Control-Request-Method": "POST"},
    )
    assert bad_cors.status_code == 400
    assert "access-control-allow-origin" not in bad_cors.headers


async def test_sql_injection_payload_stored_safely_as_text__sec_18(
    api_client: AsyncClient,
) -> None:
    sqli = "Update KYC'; DROP TABLE checks; -- https://fixturebank.bank.in"
    resp = await api_client.post("/api/checks", data={"text": sqli})
    assert resp.status_code == 202
    done = await _poll_check_done(api_client, resp.json()["check_id"])
    assert "DROP TABLE checks" in str(done["masked_text"])


async def test_app_startup_fails_on_broken_rules_yaml__eng_12(
    test_settings: Settings,
    test_engine: AsyncEngine,
    fake_redis: fakeredis.aioredis.FakeRedis,
    tmp_path: Path,
) -> None:
    broken_rules = tmp_path / "broken_rules.yaml"
    broken_rules.write_text("rules: [unclosed", encoding="utf-8")
    app = create_app(
        settings=test_settings,
        engine=test_engine,
        redis_client=fake_redis,
        manage_redis=False,
        inline_worker=True,
        rules_path=broken_rules,
    )
    with pytest.raises(RuleConfigError):
        async with app.router.lifespan_context(app):
            pass
