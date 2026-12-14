import io
import struct
import zipfile
from pathlib import Path

from tools.fixtures.common import CASES_DIR

FIXED_ZIP_TIME = (2026, 12, 14, 0, 0, 0)


def normalize_apk_zip(apk_path: Path) -> None:
    raw = apk_path.read_bytes()
    buf = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(raw), "r") as src,
        zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as dst,
    ):
        for info in sorted(src.infolist(), key=lambda i: i.filename):
            data = src.read(info.filename)
            new_info = zipfile.ZipInfo(info.filename, date_time=FIXED_ZIP_TIME)
            new_info.compress_type = zipfile.ZIP_DEFLATED
            dst.writestr(new_info, data)
    apk_path.write_bytes(buf.getvalue())


def generate_broken_apks() -> list[Path]:
    apk_dir = CASES_DIR / "apk"
    apk_dir.mkdir(parents=True, exist_ok=True)
    echallan = apk_dir / "echallan_sms.apk"
    valid_bytes = echallan.read_bytes() if echallan.exists() else b"PK\x03\x04AndroidManifest.xml"
    created: list[Path] = []

    # 1. truncated.apk: first 60% of a valid APK
    truncated = apk_dir / "truncated.apk"
    truncated.write_bytes(valid_bytes[: int(len(valid_bytes) * 0.6)])
    created.append(truncated)

    # 2. not_really.apk: plain text file with .apk extension
    not_really = apk_dir / "not_really.apk"
    not_really.write_text("This is a plain text message disguised as an APK.\n", encoding="utf-8")
    created.append(not_really)

    # 3. encrypted_entries.apk: APK zip with encrypted flag bit set on manifest
    enc_buf = io.BytesIO()
    with zipfile.ZipFile(enc_buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(
            zipfile.ZipInfo("AndroidManifest.xml", date_time=FIXED_ZIP_TIME), b"encrypted_stub"
        )
    enc_bytes = bytearray(enc_buf.getvalue())
    enc_bytes[6] |= 0x01
    cd_idx = enc_bytes.find(b"PK\x01\x02")
    if cd_idx != -1:
        enc_bytes[cd_idx + 8] |= 0x01
    encrypted_apk = apk_dir / "encrypted_entries.apk"
    encrypted_apk.write_bytes(bytes(enc_bytes))
    created.append(encrypted_apk)

    # 4. bomb_like.apk: zip declaring huge uncompressed size (600 MB) in headers while tiny on disk
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(zipfile.ZipInfo("AndroidManifest.xml", date_time=FIXED_ZIP_TIME), b"manifest")
        zf.writestr(zipfile.ZipInfo("assets/huge.bin", date_time=FIXED_ZIP_TIME), b"\x00" * 4096)
    bomb_raw = bytearray(bomb_buf.getvalue())
    huge_size = 600 * 1024 * 1024
    # Patch local file header uncompressed size for assets/huge.bin
    lfh_pos = bomb_raw.find(b"assets/huge.bin")
    if lfh_pos != -1:
        header_start = bomb_raw.rfind(b"PK\x03\x04", 0, lfh_pos)
        if header_start != -1:
            struct.pack_into("<I", bomb_raw, header_start + 22, huge_size)
    # Patch central directory header uncompressed size for assets/huge.bin
    cd_pos = bomb_raw.rfind(b"assets/huge.bin")
    if cd_pos != -1:
        cd_start = bomb_raw.rfind(b"PK\x01\x02", 0, cd_pos)
        if cd_start != -1:
            struct.pack_into("<I", bomb_raw, cd_start + 24, huge_size)
    bomb_apk = apk_dir / "bomb_like.apk"
    bomb_apk.write_bytes(bytes(bomb_raw))
    created.append(bomb_apk)

    # 5. many_entries.apk: 20,000 empty entries plus AndroidManifest.xml
    many_buf = io.BytesIO()
    with zipfile.ZipFile(many_buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(zipfile.ZipInfo("AndroidManifest.xml", date_time=FIXED_ZIP_TIME), b"manifest")
        for idx in range(20000):
            zf.writestr(zipfile.ZipInfo(f"e/{idx:05d}", date_time=FIXED_ZIP_TIME), b"")
    many_apk = apk_dir / "many_entries.apk"
    many_apk.write_bytes(many_buf.getvalue())
    created.append(many_apk)

    return created


if __name__ == "__main__":
    out = generate_broken_apks()
    print(f"Generated {len(out)} broken APK fixtures")
