import os
import subprocess
import sys
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parents[2]
if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

from tools.fixtures.make_broken_apks import generate_broken_apks  # noqa: E402
from tools.fixtures.make_calls import generate_calls  # noqa: E402
from tools.fixtures.make_chats import generate_chats  # noqa: E402
from tools.fixtures.make_expected import generate_expected  # noqa: E402
from tools.fixtures.make_qr import generate_qrs  # noqa: E402
from tools.fixtures.make_urls import generate_urls  # noqa: E402
from tools.fixtures.render_chats import render_all_screenshots  # noqa: E402


def main() -> None:
    chats = generate_chats()
    calls = generate_calls()
    urls = generate_urls()
    images = render_all_screenshots()
    qrs = generate_qrs()

    apk_script = Path(__file__).resolve().parent / "make_apks.sh"
    env = os.environ.copy()
    subprocess.run(["bash", str(apk_script)], check=True, env=env)
    broken = generate_broken_apks()
    expected = generate_expected()

    print(
        f"Fixtures ready: chats={len(chats)} calls={len(calls)} urls={len(urls)} "
        f"images={len(images)} qrs={len(qrs)} broken_apks={len(broken)} expected={expected}"
    )


if __name__ == "__main__":
    main()
