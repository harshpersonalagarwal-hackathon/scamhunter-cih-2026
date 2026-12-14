import json
import sys
from pathlib import Path


def strip_notebook(path: Path) -> bool:
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    changed = False
    for cell in data.get("cells", []):
        if cell.get("outputs"):
            cell["outputs"] = []
            changed = True
        if cell.get("execution_count") is not None:
            cell["execution_count"] = None
            changed = True
    if changed:
        path.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return changed


def main(args: list[str]) -> int:
    for arg in args:
        path = Path(arg)
        if path.suffix == ".ipynb" and path.exists():
            strip_notebook(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
