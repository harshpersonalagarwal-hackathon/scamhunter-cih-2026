import subprocess
from pathlib import Path


def dir_kb(path: Path) -> int:
    if not path.exists():
        return 0
    out = subprocess.check_output(["du", "-sk", str(path)], text=True)
    return int(out.split()[0])


def combined_kb(paths: list[Path]) -> int:
    existing = [str(p) for p in paths if p.exists()]
    if not existing:
        return 0
    out = subprocess.check_output(["du", "-skc", *existing], text=True)
    last_line = [line for line in out.strip().splitlines() if line][-1]
    return int(last_line.split()[0])


def main() -> None:
    home = Path.home()
    tracked: list[tuple[str, Path]] = [
        ("backend/.venv", Path("backend/.venv")),
        ("frontend/node_modules", Path("frontend/node_modules")),
        ("fixtures", Path("fixtures")),
        ("backend/var", Path("backend/var")),
        ("playwright_browsers", home / "Library/Caches/ms-playwright"),
        ("uv_cache", home / ".cache/uv"),
        ("pnpm_store", home / "Library/pnpm/store"),
        ("ollama_models", home / ".ollama/models"),
    ]
    print("ScamHunter storage usage:")
    for label, path in tracked:
        kb = dir_kb(path)
        print(f"  {label:22s} {kb / 1024:8.1f} MB")

    unique_kb = combined_kb([path for _, path in tracked])
    print(
        f"Total (hardlink-deduped): {unique_kb / (1024 * 1024):7.2f} GB ({unique_kb / 1024:.1f} MB)"
    )


if __name__ == "__main__":
    main()
