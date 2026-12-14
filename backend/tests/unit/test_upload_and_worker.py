import io
import os
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import time_machine

from scamhunter.config import Settings
from scamhunter.db import build_session_factory
from scamhunter.intake.upload import UploadError, cleanup_expired_uploads, sniff_payload
from scamhunter.models import CheckRecord
from scamhunter.worker import cleanup_uploads_job, run_check_job
from tests.conftest import make_apk_bytes, make_jpeg_bytes, make_png_bytes


def test_sniff_payload_detects_apk_regardless_of_name() -> None:
    kind, mime = sniff_payload(make_apk_bytes())
    assert kind == "apk"
    assert mime == "application/vnd.android.package-archive"


def test_sniff_payload_detects_jpeg() -> None:
    kind, mime = sniff_payload(make_jpeg_bytes())
    assert kind == "image"
    assert mime == "image/jpeg"


def test_sniff_payload_rejects_pdf_and_encrypted_non_apk_zip() -> None:
    try:
        sniff_payload(b"%PDF-1.7\n")
        raise AssertionError("Expected UploadError for PDF")
    except UploadError as exc:
        assert exc.status_code == 415

    # Construct a zip header with encrypted flag bit set and non-APK filename.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("secret.txt", b"hello")
    raw = bytearray(buf.getvalue())
    # Set bit 0 (encrypted) in local file header and central directory flags.
    raw[6] |= 0x01
    cd_offset = raw.find(b"PK\x01\x02")
    assert cd_offset != -1
    raw[cd_offset + 8] |= 0x01
    try:
        sniff_payload(bytes(raw))
        raise AssertionError("Expected UploadError for encrypted zip")
    except UploadError as exc:
        assert exc.status_code == 415


def test_cleanup_expired_uploads_removes_files_older_than_24h(tmp_path: Path) -> None:
    old_file = tmp_path / ("a" * 64)
    new_file = tmp_path / ("b" * 64)
    old_file.write_bytes(b"old")
    new_file.write_bytes(b"new")

    now = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
    old_ts = (now - timedelta(hours=25)).timestamp()
    new_ts = (now - timedelta(hours=2)).timestamp()
    os.utime(old_file, (old_ts, old_ts))
    os.utime(new_file, (new_ts, new_ts))

    with time_machine.travel(now, tick=False):
        removed = cleanup_expired_uploads(tmp_path, max_age_hours=24)

    assert removed == 1
    assert not old_file.exists()
    assert new_file.exists()


async def test_arq_worker_jobs_run_cleanly(
    test_settings: Settings,
    test_engine: object,
    tmp_path: Path,
) -> None:
    from sqlalchemy.ext.asyncio import AsyncEngine

    assert isinstance(test_engine, AsyncEngine)
    session_factory = build_session_factory(test_engine)
    async with session_factory() as session:
        rec = CheckRecord(
            content_hash="abc123",
            input_kind="text",
            masked_text="Fixture Bank branch is closed on Saturday.",
            status="queued",
        )
        session.add(rec)
        await session.commit()
        check_id = rec.id

    ctx: dict[str, object] = {
        "settings": test_settings,
        "session_factory": session_factory,
    }
    await run_check_job(ctx, str(check_id))

    async with session_factory() as session:
        loaded = await session.get(CheckRecord, check_id)
        assert loaded is not None
        assert loaded.status == "done"
        assert loaded.verdict == "NO_STRONG_EVIDENCE"

    upload_dir = test_settings.upload_path
    upload_dir.mkdir(parents=True, exist_ok=True)
    sample = upload_dir / ("c" * 64)
    sample.write_bytes(make_png_bytes())
    old_ts = (datetime.now(UTC) - timedelta(hours=30)).timestamp()
    os.utime(sample, (old_ts, old_ts))
    removed = await cleanup_uploads_job(ctx)
    assert removed == 1
