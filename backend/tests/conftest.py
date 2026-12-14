import io
import zipfile
from collections.abc import AsyncIterator
from pathlib import Path

import fakeredis.aioredis
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncEngine

from scamhunter.config import Settings
from scamhunter.db import Base, build_engine
from scamhunter.main import create_app


def make_png_bytes(total_size: int | None = None) -> bytes:
    header = (
        b"\x89PNG\r\n\x1a\n"
        b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
        b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\xc9\xfe\x92\xef"
        b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    if total_size is None or total_size <= len(header):
        return header
    return header + (b"\x00" * (total_size - len(header)))


def make_jpeg_bytes() -> bytes:
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


def make_apk_bytes(target_size: int | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
    base = buf.getvalue()
    if target_size is None or target_size <= len(base):
        return base

    # Build a stored archive whose exact byte length matches target_size.
    low, high = 0, target_size
    while low < high:
        mid = (low + high + 1) // 2
        probe = io.BytesIO()
        with zipfile.ZipFile(probe, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("AndroidManifest.xml", b"manifest")
            zf.writestr("assets/pad.bin", b"\x00" * mid)
        if len(probe.getvalue()) <= target_size:
            low = mid
        else:
            high = mid - 1

    final_buf = io.BytesIO()
    with zipfile.ZipFile(final_buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("assets/pad.bin", b"\x00" * low)
    data = final_buf.getvalue()
    if len(data) < target_size:
        data += b"\x00" * (target_size - len(data))
    return data


@pytest.fixture
async def test_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "test.db"
    return Settings(
        app_env="test",
        database_url=f"sqlite+aiosqlite:///{db_file}",
        upload_dir=str(tmp_path / "uploads"),
        pack_dir=str(tmp_path / "packs"),
        frontend_origin="http://localhost:5173",
    )


@pytest.fixture
async def test_engine(test_settings: Settings) -> AsyncIterator[AsyncEngine]:
    engine = build_engine(test_settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def fake_redis() -> AsyncIterator[fakeredis.aioredis.FakeRedis]:
    client = fakeredis.aioredis.FakeRedis()
    try:
        yield client
    finally:
        await client.aclose()


@pytest.fixture
async def api_client(
    test_settings: Settings,
    test_engine: AsyncEngine,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> AsyncIterator[AsyncClient]:
    async def ok_ollama(_url: str) -> bool:
        return True

    app = create_app(
        settings=test_settings,
        engine=test_engine,
        redis_client=fake_redis,
        manage_redis=False,
        inline_worker=True,
        ollama_probe=ok_ollama,
        ocr_probe=lambda: "tesseract",
    )
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
    ):
        yield client
