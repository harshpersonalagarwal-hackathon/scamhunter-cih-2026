import hashlib
import io
import os
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import filetype
from fastapi import UploadFile

from scamhunter.config import Settings

APK_MIME = "application/vnd.android.package-archive"
PDF_MIME = "application/pdf"
IMAGE_MIMES = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/heic",
        "image/heif",
        "image/gif",
        "image/bmp",
    }
)
HEIF_BRANDS = frozenset({b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"})
CHUNK_SIZE = 64 * 1024


class UploadError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


@dataclass(frozen=True)
class StoredUpload:
    kind: str
    mime_type: str
    sha256: str
    size_bytes: int
    path: Path


def _is_heif_header(head: bytes) -> bool:
    return len(head) >= 12 and head[4:8] == b"ftyp" and head[8:12] in HEIF_BRANDS


def _inspect_zip(payload: bytes) -> tuple[str, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            infos = zf.infolist()
            names = {info.filename for info in infos}
            if "AndroidManifest.xml" in names or "classes.dex" in names:
                return "apk", APK_MIME
            if any(info.flag_bits & 0x1 for info in infos):
                raise UploadError(415, "Password-protected archives are not supported")
            return "unknown", "application/zip"
    except zipfile.BadZipFile:
        if b"AndroidManifest.xml" in payload:
            return "apk", APK_MIME
        return "unknown", "application/octet-stream"


def sniff_payload(payload: bytes) -> tuple[str, str]:
    """Classify uploaded bytes strictly by magic bytes, never by filename."""
    guessed = filetype.guess(payload)
    if guessed is not None:
        mime = guessed.mime
        if mime == PDF_MIME:
            raise UploadError(415, "PDF uploads are not supported, send a screenshot instead")
        if mime in IMAGE_MIMES:
            return "image", mime
        if mime == "application/zip":
            return _inspect_zip(payload)
        return "unknown", mime

    if _is_heif_header(payload[:32]):
        return "image", "image/heic"

    if payload.startswith(b"PK\x03\x04") or payload.startswith(b"PK\x05\x06"):
        return _inspect_zip(payload)

    return "unknown", "application/octet-stream"


async def read_bounded_upload(upload: UploadFile, max_bytes: int, max_mb: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise UploadError(413, f"File is larger than {max_mb} MB")
        chunks.append(chunk)
    return b"".join(chunks)


async def validate_and_store_upload(upload: UploadFile, settings: Settings) -> StoredUpload:
    payload = await read_bounded_upload(upload, settings.max_apk_bytes, settings.max_apk_mb)
    if not payload:
        raise UploadError(422, "Uploaded file is empty")

    kind, mime = sniff_payload(payload)
    if kind == "apk" and len(payload) > settings.max_apk_bytes:
        raise UploadError(413, f"APK is larger than {settings.max_apk_mb} MB")
    if kind != "apk" and len(payload) > settings.max_image_bytes:
        label = "Image" if kind == "image" else "File"
        raise UploadError(413, f"{label} is larger than {settings.max_image_mb} MB")

    digest = hashlib.sha256(payload).hexdigest()
    upload_dir = settings.upload_path
    dest = upload_dir / digest
    try:
        upload_dir.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(payload)
        os.chmod(dest, 0o600)
    except OSError as exc:
        raise UploadError(503, "Temporary storage unavailable. Please try again shortly.") from exc

    return StoredUpload(
        kind=kind,
        mime_type=mime,
        sha256=digest,
        size_bytes=len(payload),
        path=dest,
    )


def cleanup_expired_uploads(
    upload_dir: Path,
    max_age_hours: int = 24,
    now: datetime | None = None,
) -> int:
    if not upload_dir.exists():
        return 0
    current = now or datetime.now(UTC)
    cutoff = current - timedelta(hours=max_age_hours)
    removed = 0
    for entry in upload_dir.iterdir():
        if not entry.is_file():
            continue
        mtime = datetime.fromtimestamp(entry.stat().st_mtime, tz=UTC)
        if mtime < cutoff:
            entry.unlink(missing_ok=True)
            removed += 1
    return removed
