import importlib.util
from pathlib import Path

from tools.check_storage import combined_kb

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_project_storage_under_3gb_budget__sto_01() -> None:
    tracked = [
        REPO_ROOT / "backend" / ".venv",
        REPO_ROOT / "frontend" / "node_modules",
        REPO_ROOT / "fixtures",
        REPO_ROOT / "backend" / "var",
    ]
    total_kb = combined_kb(tracked)
    total_gb = total_kb / (1024 * 1024)
    assert total_gb < 3.0, f"Tracked workspace footprint {total_gb:.2f} GB exceeds 3.0 GB budget"


def test_no_heavy_ml_or_android_sdk_installed__sto_02() -> None:
    for banned in ("torch", "paddleocr", "paddle"):
        assert importlib.util.find_spec(banned) is None
