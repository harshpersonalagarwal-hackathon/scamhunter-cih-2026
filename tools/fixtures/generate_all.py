import argparse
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
    parser = argparse.ArgumentParser(description="Generate synthetic ScamHunter fixtures.")
    parser.add_argument(
        "--skip-render",
        action="store_true",
        help="Skip Chromium screenshot rendering (useful in headless CI).",
    )
    args = parser.parse_args()

    chats = generate_chats()
    calls = generate_calls()
    urls = generate_urls()
    images = [] if args.skip_render else render_all_screenshots()
    qrs = generate_qrs()

    # Manifest-only APKs are built in Colab (notebooks/01_build_fixture_apks.ipynb)
    # and committed to fixtures/cases/apk/; only broken edge-case APKs regenerate locally.
    broken = generate_broken_apks()
    expected = generate_expected()

    print(
        f"Fixtures ready: chats={len(chats)} calls={len(calls)} urls={len(urls)} "
        f"images={len(images)} qrs={len(qrs)} broken_apks={len(broken)} expected={expected}"
    )


if __name__ == "__main__":
    main()
