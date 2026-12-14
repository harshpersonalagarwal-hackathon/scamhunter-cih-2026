import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent / "site"
APK_PATH = Path(__file__).resolve().parents[2] / "fixtures" / "cases" / "apk" / "echallan_sms.apk"


class FixtureSiteHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]

        if path in ("/r1", "/r2"):
            nxt = "/r2" if path == "/r1" else "/r3"
            self._redirect(nxt)
            return
        if path == "/r3":
            self._redirect("/kyc-update")
            return
        if path.startswith("/loop/"):
            step_str = path.removeprefix("/loop/")
            if step_str.isdigit():
                step = int(step_str)
                if 1 <= step < 7:
                    self._redirect(f"/loop/{step + 1}")
                    return
                if step == 7:
                    self._redirect("/kyc-update")
                    return
        if path == "/slow":
            time.sleep(30)
            self._send_html((SITE_DIR / "about.html").read_bytes())
            return
        if path == "/echallan_sms.apk":
            payload = APK_PATH.read_bytes() if APK_PATH.exists() else b"PK\x03\x04fixture"
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.android.package-archive")
            self.send_header("Content-Disposition", 'attachment; filename="echallan_sms.apk"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        html_map = {
            "/kyc-update": "kyc-update.html",
            "/meta": "meta.html",
            "/js": "js.html",
            "/challan": "challan.html",
            "/hidden": "hidden.html",
            "/popup": "popup.html",
            "/about": "about.html",
            "/": "about.html",
        }
        filename = html_map.get(path)
        if filename is None:
            self.send_error(404, "Not found")
            return
        self._send_html((SITE_DIR / filename).read_bytes())

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    def _send_html(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def run_server(host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), FixtureSiteHandler)
    return server


if __name__ == "__main__":
    srv = run_server()
    print("Serving synthetic fixture site at http://127.0.0.1:8787")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.server_close()
