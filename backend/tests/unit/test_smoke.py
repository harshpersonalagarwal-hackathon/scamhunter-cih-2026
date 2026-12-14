from unittest.mock import patch

import httpx
from tools.smoke import parse_origin, root_pitch_url, run_smoke_checks

from scamhunter import __version__
from scamhunter.db import normalize_database_url


def test_package_version_is_set() -> None:
    assert __version__ == "0.2.0"


def test_normalize_database_url_converts_postgres_schemes() -> None:
    assert (
        normalize_database_url("postgres://u:p@host/db?sslmode=require")
        == "postgresql+psycopg://u:p@host/db?sslmode=require"
    )
    assert normalize_database_url("postgresql://u:p@host/db") == "postgresql+psycopg://u:p@host/db"
    assert normalize_database_url("sqlite+aiosqlite:///test.db") == "sqlite+aiosqlite:///test.db"


def test_smoke_helpers_and_runner_offline() -> None:
    app_url = "https://example.github.io/scamhunter-cih-2026/app/"
    assert parse_origin(app_url) == "https://example.github.io"
    assert root_pitch_url(app_url) == "https://example.github.io/scamhunter-cih-2026/"

    polls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/scamhunter-cih-2026/":
            return httpx.Response(200, text="<html><h1>ScamHunter by MADHYANTRA</h1></html>")
        if request.url.path == "/scamhunter-cih-2026/app/":
            return httpx.Response(
                200,
                text=(
                    '<html><div id="root"></div>'
                    '<script src="/scamhunter-cih-2026/app/assets/app.js"></script></html>'
                ),
            )
        if request.url.path == "/scamhunter-cih-2026/app/assets/app.js":
            return httpx.Response(200, text='const api="https://api.example.test";')
        if request.url.path.startswith("/scamhunter-cih-2026/app/check/"):
            return httpx.Response(404, text='<html><div id="root"></div></html>')
        if request.method == "OPTIONS" and request.url.path == "/api/health":
            origin = request.headers.get("origin", "")
            if origin == "https://example.github.io":
                return httpx.Response(200, headers={"access-control-allow-origin": origin})
            return httpx.Response(400)
        if request.url.path == "/api/health":
            return httpx.Response(
                200,
                json={"status": "ok", "version": "0.2.0", "db": "ok", "ocr": "ok", "rss_mb": 112.4},
            )
        if request.method == "POST" and request.url.path.startswith("/api/demo/scenarios/"):
            return httpx.Response(202, json={"check_id": "11111111-1111-4111-8111-111111111111"})
        if request.url.path.startswith("/api/checks/"):
            polls["count"] += 1
            return httpx.Response(200, json={"status": "done", "verdict": "SUSPICIOUS"})
        return httpx.Response(404)

    with patch("tools.smoke.time.sleep", return_value=None):
        report = run_smoke_checks(
            app_url,
            "https://api.example.test",
            expected_version="0.2.0",
            transport=httpx.MockTransport(handler),
        )
    assert report.ok is True
    assert report.rss_mb == 112.4
    assert len(report.checks) == 7


def test_dockerfile_copy_sources_not_excluded_by_dockerignore() -> None:
    import fnmatch
    from pathlib import Path

    repo = Path(__file__).resolve().parents[3]
    dockerfile = (repo / "backend" / "Dockerfile").read_text(encoding="utf-8")
    rules = [
        line.strip()
        for line in (repo / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    def is_ignored(rel: str) -> bool:
        ignored = False
        for rule in rules:
            neg = rule.startswith("!")
            pat = rule[1:] if neg else rule
            if fnmatch.fnmatch(rel, pat) or rel == pat or rel.startswith(f"{pat.rstrip('/')}/"):
                ignored = not neg
        return ignored

    for line in dockerfile.splitlines():
        stripped = line.strip()
        if not stripped.startswith("COPY ") or "--from=" in stripped:
            continue
        tokens = [tok for tok in stripped.split()[1:] if not tok.startswith("--")]
        for src in tokens[:-1]:
            src_path = repo / src
            assert src_path.exists(), f"Missing Dockerfile COPY source: {src}"
            parts = Path(src).parts
            for idx in range(1, len(parts)):
                parent = "/".join(parts[:idx])
                # Directory-level ignore without `/*` drops children before `!` exceptions.
                assert parent not in rules, f"Parent {parent} in .dockerignore blocks {src}"
            assert not is_ignored(src), f"Dockerfile COPY source {src} is excluded by .dockerignore"


async def test_inline_queue_skips_redis_connect_and_unreachable_pool_fails_fast(
    tmp_path,
) -> None:
    import time

    from scamhunter.config import Settings
    from scamhunter.main import create_app
    from scamhunter.worker import create_arq_pool

    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'inline.db'}",
        upload_dir=str(tmp_path / "up"),
        pack_dir=str(tmp_path / "pk"),
        queue="inline",
        redis_url="redis://127.0.0.1:1/0",
    )
    app = create_app(settings, manage_redis=True)
    with patch("scamhunter.main.create_arq_pool") as mock_pool:
        async with app.router.lifespan_context(app):
            assert app.state.redis_client is None
    mock_pool.assert_not_called()

    t0 = time.monotonic()
    pool = await create_arq_pool("redis://127.0.0.1:1/0")
    assert pool is None
    assert (time.monotonic() - t0) < 2.0
