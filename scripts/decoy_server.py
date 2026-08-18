"""A local decoy page for the demo.

The demo must not depend on the internet, and it must not send traffic to any real
suspicious host. This serves a synthetic credential-harvest page on loopback so the
scanner has something concrete to analyse.

Scanning loopback requires ALLOW_PRIVATE_SCAN_TARGETS=true, which the demo sets
explicitly and loudly. That flag exists for exactly this case and must never be on
in a real deployment.
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PHISH_PAGE = b"""<!doctype html>
<html><head><title>Secure Account Verification</title></head>
<body>
  <h1>Verify your account</h1>
  <p>Your account has been suspended. Confirm your details to restore access.</p>
  <form action="http://127.0.0.1:8099/collect" method="post">
    <input type="text" name="username" placeholder="Username">
    <input type="password" name="password" placeholder="Password">
    <button type="submit">Verify now</button>
  </form>
</body></html>
"""

BENIGN_PAGE = b"""<!doctype html>
<html><head><title>Example Documentation</title></head>
<body><h1>Documentation</h1><p>Reference material. Nothing to sign in to.</p></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, body: bytes, status: int = 200, headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):  # noqa: N802
        self._send(b"", 200)

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/redirect"):
            # A short chain, so the redirect signals have something real to read.
            self._send(b"", 301, {"Location": "http://127.0.0.1:8099/secure-login/verify"})
        elif self.path.startswith("/secure-login"):
            self._send(PHISH_PAGE)
        elif self.path.startswith("/docs"):
            self._send(BENIGN_PAGE)
        else:
            self._send(BENIGN_PAGE, 404)

    def do_POST(self):  # noqa: N802
        # Nothing is ever posted here by CyberSentinel; the scanner does not submit
        # forms. Present only so the page's action target resolves.
        self._send(b"<html><body>no</body></html>", 200)

    def log_message(self, *args):
        return  # keep the demo output clean


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8099)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"decoy server on http://127.0.0.1:{args.port} (synthetic; loopback only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
