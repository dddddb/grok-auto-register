"""
Cloudflare Turnstile Solver Service
------------------------------------
Listens on http://0.0.0.0:8191 (or PORT env var).

POST /solve
  Body (JSON): {"sitekey": "...", "siteurl": "https://example.com"}
  Response:    {"token": "...", "elapsed": 4.23}
               {"error": "..."} on failure

GET /
GET /index.html  -> web console UI
GET /health      -> service status


made by ismoiloff
"""


import mimetypes
import os
import platform
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from typing import Optional
from urllib.parse import unquote, urlparse
import json

from .solver import solve


PORT = int(os.environ.get("PORT", 8191))
# How many Chrome instances to run in parallel.
# Rule of thumb: ~500 MB RAM per worker. 4 workers = ~2 GB.
MAX_WORKERS = int(os.environ.get("MAX_WORKERS", 4))

# Directory that holds the web console (web/index.html).
WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

# Semaphore caps concurrent Chrome instances; threads above the limit
# block here (queued) until a slot opens - no requests are dropped.
_worker_sem = threading.Semaphore(MAX_WORKERS)
_active_count = 0
_queued_count = 0
_count_lock = threading.Lock()


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """Handle each request in its own thread so solves don't block each other."""
    daemon_threads = True


def _ensure_display() -> Optional[subprocess.Popen]:
    """On Linux headless servers, start a virtual display so Chrome can run."""
    if platform.system() != "Linux":
        return None
    if os.environ.get("DISPLAY"):
        return None
    xvfb = subprocess.Popen(
        ["Xvfb", ":99", "-screen", "0", "1280x900x24"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.environ["DISPLAY"] = ":99"
    time.sleep(0.5)
    print("[service] started Xvfb on :99")
    return xvfb


def _safe_web_path(url_path: str) -> Optional[str]:
    """Map a URL path to a file under WEB_DIR, or None if invalid/missing."""
    path = unquote(urlparse(url_path).path)
    if path in ("", "/"):
        path = "/index.html"
    # Disallow absolute paths and parent traversal.
    rel = path.lstrip("/").replace("\\", "/")
    if not rel or ".." in rel.split("/"):
        return None
    full = os.path.normpath(os.path.join(WEB_DIR, rel))
    web_root = os.path.normpath(WEB_DIR)
    if not full.startswith(web_root + os.sep) and full != web_root:
        return None
    if not os.path.isfile(full):
        return None
    return full


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # suppress default access log noise
        print(f"[service] {self.address_string()} - {fmt % args}")

    def _cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def send_json(self, code: int, data: dict):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, filepath: str, code: int = 200):
        ctype = mimetypes.guess_type(filepath)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in (
            "application/javascript",
            "application/json",
        ):
            if "charset" not in ctype:
                ctype = f"{ctype}; charset=utf-8"
        with open(filepath, "rb") as f:
            body = f.read()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self._cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if self.path != "/solve":
            self.send_json(404, {"error": "not found - use POST /solve"})
            return

        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)

        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            self.send_json(400, {"error": "invalid JSON"})
            return

        sitekey = payload.get("sitekey", "").strip()
        siteurl = payload.get("siteurl", "").strip()
        timeout = int(payload.get("timeout", 45))

        if not sitekey or not siteurl:
            self.send_json(400, {"error": "sitekey and siteurl are required"})
            return

        global _active_count, _queued_count

        with _count_lock:
            _queued_count += 1
        print(f"[service] queued - sitekey={sitekey!r} url={siteurl!r} "
              f"(active={_active_count}/{MAX_WORKERS} queued={_queued_count})")

        # Block until a worker slot is free - other threads keep running
        _worker_sem.acquire()

        with _count_lock:
            _queued_count -= 1
            _active_count += 1

        t0 = time.time()
        try:
            print(f"[service] solving sitekey={sitekey!r} url={siteurl!r} "
                  f"(active={_active_count}/{MAX_WORKERS})")
            token = solve(sitekey, siteurl, timeout=timeout)
            elapsed = round(time.time() - t0, 2)
            print(f"[service] solved in {elapsed}s  token={token[:20]}...")
            self.send_json(200, {"token": token, "elapsed": elapsed})
        except Exception as exc:
            elapsed = round(time.time() - t0, 2)
            print(f"[service] error after {elapsed}s: {exc}")
            err = str(exc)
            if "timeout" in err.lower() or "timed out" in err.lower():
                err = (
                    f"{err}; hint: set caller HTTP timeout >= solve timeout + 30s "
                    f"(got solve timeout={timeout}s)"
                )
            self.send_json(500, {"error": err})
        finally:
            with _count_lock:
                _active_count -= 1
            _worker_sem.release()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/health":
            with _count_lock:
                self.send_json(200, {
                    "status": "ok",
                    "workers": MAX_WORKERS,
                    "active": _active_count,
                    "queued": _queued_count,
                })
            return

        # Serve web console and any static files under /web mapped at /
        filepath = _safe_web_path(path)
        if filepath:
            self.send_file(filepath)
            return

        self.send_json(404, {"error": "use GET / for console, GET /health, or POST /solve"})


def main() -> None:
    xvfb_proc = _ensure_display()
    if not os.path.isdir(WEB_DIR):
        print(f"[service] warning: web UI directory missing: {WEB_DIR}")
    server = ThreadedHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"[service] Turnstile solver service running on http://0.0.0.0:{PORT}")
    print(f"[service] console UI: http://127.0.0.1:{PORT}/")
    print(f"[service] worker pool: {MAX_WORKERS} concurrent Chrome instances "
          f"(set MAX_WORKERS env var to change)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[service] shutting down")
        server.server_close()
        if xvfb_proc:
            xvfb_proc.terminate()


if __name__ == "__main__":
    main()
