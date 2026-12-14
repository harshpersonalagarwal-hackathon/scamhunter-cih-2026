import argparse
import re
import sys
import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx


@dataclass(frozen=True)
class SmokeReport:
    ok: bool
    checks: list[tuple[str, bool, str]]
    rss_mb: float | None = None


def parse_origin(url: str) -> str:
    parsed = urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def root_pitch_url(app_url: str) -> str:
    parsed = urlsplit(app_url)
    path = parsed.path.rstrip("/")
    if path.endswith("/app"):
        path = path[:-4]
    prefix = f"{path}/" if path else "/"
    return f"{parsed.scheme}://{parsed.netloc}{prefix}"


def wait_for_health(
    client: httpx.Client,
    api_base: str,
    *,
    max_wait_seconds: float = 95.0,
) -> tuple[dict[str, object], bool]:
    deadline = time.monotonic() + max_wait_seconds
    url = f"{api_base.rstrip('/')}/api/health"
    while True:
        try:
            resp = client.get(url, timeout=15.0)
            if resp.status_code == 200:
                return resp.json(), True
        except httpx.HTTPError:
            pass
        if time.monotonic() >= deadline:
            return {}, False
        time.sleep(3.0)


def run_smoke_checks(
    app_url: str,
    api_base: str,
    *,
    expected_version: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> SmokeReport:
    results: list[tuple[str, bool, str]] = []
    api = api_base.rstrip("/")
    app = app_url.rstrip("/") + "/"
    app_origin = parse_origin(app)
    pitch_url = root_pitch_url(app)
    final_rss: float | None = None

    with httpx.Client(transport=transport, follow_redirects=True, timeout=20.0) as client:
        # DEP-05: Root pitch page stays alive.
        try:
            pitch_resp = client.get(pitch_url)
            pitch_ok = pitch_resp.status_code == 200 and (
                "ScamHunter" in pitch_resp.text or "MADHYANTRA" in pitch_resp.text
            )
            results.append(("DEP-05 pitch page", pitch_ok, f"HTTP {pitch_resp.status_code}"))
        except httpx.HTTPError as exc:
            results.append(("DEP-05 pitch page", False, str(exc)))

        # DEP-01: Live frontend /app/ loads.
        try:
            app_resp = client.get(app)
            app_ok = app_resp.status_code == 200 and 'id="root"' in app_resp.text
            api_host = urlsplit(api).netloc
            if app_ok and api_host:
                js_match = re.search(r'src="([^"]+\.js)"', app_resp.text)
                if js_match:
                    js_url = urljoin(app, js_match.group(1))
                    js_body = client.get(js_url).text
                    if api_host not in js_body:
                        app_ok = False
                        results.append(
                            (
                                "DEP-01 app shell",
                                False,
                                f"Missing VITE_API_BASE ({api_host}) in built JS",
                            )
                        )
                    else:
                        results.append(("DEP-01 app shell", True, f"HTTP {app_resp.status_code}"))
                else:
                    results.append(("DEP-01 app shell", False, "No module script in index.html"))
            else:
                results.append(("DEP-01 app shell", app_ok, f"HTTP {app_resp.status_code}"))
        except httpx.HTTPError as exc:
            results.append(("DEP-01 app shell", False, str(exc)))

        # DEP-06: Deep link /app/check/<id> fallback serves app shell.
        try:
            deep_url = urljoin(app, "check/00000000-0000-4000-8000-000000000000")
            deep_resp = client.get(deep_url)
            deep_ok = deep_resp.status_code in (200, 404) and 'id="root"' in deep_resp.text
            results.append(("DEP-06 deep link SPA", deep_ok, f"HTTP {deep_resp.status_code}"))
        except httpx.HTTPError as exc:
            results.append(("DEP-06 deep link SPA", False, str(exc)))

        # DEP-02 & DEP-04: Health after waking Render container.
        health, awake = wait_for_health(client, api)
        ver_ok = awake and bool(health.get("version"))
        if expected_version and health.get("version") != expected_version:
            ver_ok = False
        results.append(
            (
                "DEP-02 health & version",
                ver_ok and health.get("db") == "ok" and health.get("ocr") == "ok",
                (
                    f"status={health.get('status')} "
                    f"version={health.get('version')} ocr={health.get('ocr')}"
                ),
            )
        )

        # DEP-07: CORS allows frontend origin and rejects unknown origin.
        try:
            ok_cors = client.options(
                f"{api}/api/health",
                headers={"Origin": app_origin, "Access-Control-Request-Method": "GET"},
            )
            bad_cors = client.options(
                f"{api}/api/health",
                headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
            )
            cors_passed = (
                ok_cors.headers.get("access-control-allow-origin") == app_origin
                and "access-control-allow-origin" not in bad_cors.headers
            )
            results.append(("DEP-07 CORS enforcement", cors_passed, f"origin={app_origin}"))
        except httpx.HTTPError as exc:
            results.append(("DEP-07 CORS enforcement", False, str(exc)))

        # DEP-03: Run all Release 1 and Release 2 demo scenarios on the live API.
        demo_passed = True
        demo_details: list[str] = []
        for name in (
            "digital_arrest",
            "fake_kyc_link",
            "echallan_apk",
            "investment_chat",
            "refund_upi_qr",
        ):
            try:
                post = client.post(f"{api}/api/demo/scenarios/{name}")
                if post.status_code != 202:
                    demo_passed = False
                    demo_details.append(f"{name}:HTTP{post.status_code}")
                    continue
                check_id = post.json()["check_id"]
                verdict = None
                for _ in range(30):
                    poll = client.get(f"{api}/api/checks/{check_id}")
                    if poll.status_code == 200 and poll.json().get("status") == "done":
                        verdict = poll.json().get("verdict")
                        break
                    time.sleep(0.5)
                if verdict != "SUSPICIOUS":
                    demo_passed = False
                demo_details.append(f"{name}={verdict}")
            except httpx.HTTPError as exc:
                demo_passed = False
                demo_details.append(f"{name}:{exc}")
        results.append(("DEP-03 demo verdicts", demo_passed, ", ".join(demo_details)))

        # DEP-08: Memory stays under 450 MB RSS after smoke test.
        try:
            after_health = client.get(f"{api}/api/health").json()
            rss_val = after_health.get("rss_mb")
            final_rss = float(rss_val) if isinstance(rss_val, (int, float)) else None
            mem_ok = final_rss is not None and 0 < final_rss < 450.0
            results.append(("DEP-08 memory budget", mem_ok, f"rss_mb={final_rss}"))
        except httpx.HTTPError as exc:
            results.append(("DEP-08 memory budget", False, str(exc)))

    all_ok = all(item[1] for item in results)
    return SmokeReport(ok=all_ok, checks=results, rss_mb=final_rss)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify live ScamHunter deployment.")
    parser.add_argument("--url", required=True, help="Live frontend app URL (/app/)")
    parser.add_argument("--api", required=True, help="Live backend API URL")
    parser.add_argument("--version", default=None, help="Expected release version")
    args = parser.parse_args()

    if not args.url.strip() or not args.api.strip():
        print("Error: --url and --api must be non-empty.", file=sys.stderr)
        return 2

    report = run_smoke_checks(args.url, args.api, expected_version=args.version)
    for label, passed, detail in report.checks:
        marker = "PASS" if passed else "FAIL"
        print(f"[{marker}] {label}: {detail}")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
