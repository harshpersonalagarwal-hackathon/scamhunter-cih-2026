import hashlib
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from tools.fixtures.common import (
    CASES_DIR,
    EXPECTED_DIR,
    FIXTURE_PHONES,
    GENUINE_DOMAINS,
    REPO_DIR,
)

REAL_BANK_DOMAINS = (
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "pnbindia.in",
    "bankofbaroda.in",
    "paytm.com",
    "phonepe.com",
)
PHONE_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\+91[\s-]?)?([6-9]\d{9})(?!\d)")
ALLOWED_FIXTURE_DOMAINS = set(GENUINE_DOMAINS) | {
    "fxurl.test",
    "go.fx.test",
    "link.fx.example",
    "bank.in",
    "gov.in",
}


def _hash_tree(root: Path, *, skip_images: bool = False) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            if skip_images and path.parent.name == "image":
                continue
            rel = str(path.relative_to(root))
            hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def test_make_fixtures_is_deterministic__fix_01() -> None:
    # Headless CI runners skip Playwright screenshot rasterization and compare two consecutive runs
    # so cross-OS zlib/libpng differences do not cause false positives.
    is_ci = bool(os.environ.get("CI"))
    cmd = [sys.executable, str(REPO_DIR / "tools" / "fixtures" / "generate_all.py")]
    if is_ci:
        cmd.append("--skip-render")
        subprocess.run(cmd, check=True, cwd=str(REPO_DIR))

    before = _hash_tree(CASES_DIR, skip_images=is_ci)
    before_expected = _hash_tree(EXPECTED_DIR)
    subprocess.run(cmd, check=True, cwd=str(REPO_DIR))
    after = _hash_tree(CASES_DIR, skip_images=is_ci)
    after_expected = _hash_tree(EXPECTED_DIR)
    assert before == after
    assert before_expected == after_expected


def test_every_case_has_expected_json__fix_02() -> None:
    for case_path in sorted(CASES_DIR.rglob("*")):
        if not case_path.is_file():
            continue
        if case_path.parent.name == "image" and case_path.suffix == ".txt":
            continue
        expected_file = EXPECTED_DIR / f"{case_path.stem}.json"
        assert expected_file.exists(), f"Missing expected file for {case_path}"


def test_no_real_bank_domains_in_fixtures__fix_03() -> None:
    allowed_phone_set = set(FIXTURE_PHONES)
    for case_path in sorted(CASES_DIR.rglob("*")):
        if not case_path.is_file():
            continue
        if case_path.suffix in (".png", ".jpg", ".jpeg", ".webp", ".heic", ".apk"):
            continue
        text = case_path.read_text(encoding="utf-8", errors="ignore").lower()
        for real_dom in REAL_BANK_DOMAINS:
            assert real_dom not in text, f"Found real domain {real_dom} in {case_path}"
        for match in re.findall(r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+", text):
            if match.endswith((".example", ".test", ".invalid", ".apk", ".json", ".txt")):
                continue
            if match in ALLOWED_FIXTURE_DOMAINS:
                continue
            # Ignore dotted package IDs (org.fixture.*) or risky-tld test domains
            if match.startswith("org.fixture.") or match.endswith(".xyz"):
                continue
            # Ensure no unexpected real domains sneak into .in / .com / .org / .net
            assert not match.endswith((".com", ".in", ".org", ".net", ".co")), (
                f"Unexpected domain-like token {match} in {case_path}"
            )
        assert allowed_phone_set  # keeps linter happy while FIX_04 checks phones


def test_only_reserved_fixture_phone_numbers__fix_04() -> None:
    allowed_phones = set(FIXTURE_PHONES)
    for case_path in sorted(CASES_DIR.rglob("*")):
        if not case_path.is_file():
            continue
        if case_path.suffix in (".png", ".jpg", ".jpeg", ".webp", ".heic", ".apk"):
            continue
        text = case_path.read_text(encoding="utf-8", errors="ignore")
        for phone in PHONE_CANDIDATE_RE.findall(text):
            assert phone in allowed_phones, f"Non-fixture phone {phone} in {case_path}"


def test_fixture_apks_contain_no_classes_dex__fix_05() -> None:
    broken_names = {"truncated.apk", "not_really.apk"}
    for apk_path in sorted((CASES_DIR / "apk").glob("*.apk")):
        if apk_path.name in broken_names:
            continue
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = set(zf.namelist())
            assert "classes.dex" not in names, f"Unexpected classes.dex in {apk_path.name}"
            assert "AndroidManifest.xml" in names
