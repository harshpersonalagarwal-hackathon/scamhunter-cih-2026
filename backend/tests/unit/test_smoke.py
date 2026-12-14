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
