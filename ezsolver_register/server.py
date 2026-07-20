# -*- coding: utf-8 -*-
"""Stdlib web console for registration modes: legacy / EzSolver / pure-HTTP protocol."""
from __future__ import annotations
import argparse
import json
import mimetypes
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse
from .client import EzSolverClient
from .pipeline import (
    JobController,
    LogBuffer,
    resolve_ezsolver_settings,
    start_job_async,
)
STATIC_DIR = Path(__file__).resolve().parent / "static"
HOST_DEFAULT = "127.0.0.1"
PORT_DEFAULT = 8787
_controller = JobController()
_logs = LogBuffer()
_server_lock = threading.Lock()

def _client_disconnected(exc: BaseException) -> bool:
    """Browser refresh / navigation often aborts in-flight /api/status polls."""
    if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
        return True
    if isinstance(exc, OSError):
        # WinError 10053/10054: software abort / connection reset by peer
        win = getattr(exc, "winerror", None)
        if win in (10053, 10054, 10058):
            return True
        if getattr(exc, "errno", None) in (32, 104):  # EPIPE / ECONNRESET
            return True
    return False

def _safe_write(handler: BaseHTTPRequestHandler, data: bytes) -> None:
    try:
        handler.wfile.write(data)
    except Exception as exc:  # noqa: BLE001
        if _client_disconnected(exc):
            return
        raise

def _json_response(handler: BaseHTTPRequestHandler, status: int, payload: Any) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    try:
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        _safe_write(handler, body)
    except Exception as exc:  # noqa: BLE001
        if _client_disconnected(exc):
            return
        raise

def _read_json(handler: BaseHTTPRequestHandler) -> dict:
    length = int(handler.headers.get("Content-Length") or 0)
    raw = handler.rfile.read(length) if length > 0 else b"{}"
    if not raw:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}

def _serve_static(handler: BaseHTTPRequestHandler, rel_path: str) -> None:
    rel = rel_path.lstrip("/")
    if rel in ("", "/"):
        rel = "index.html"
    # prevent path traversal
    target = (STATIC_DIR / rel).resolve()
    if not str(target).startswith(str(STATIC_DIR.resolve())):
        handler.send_error(403, "Forbidden")
        return
    if not target.is_file():
        handler.send_error(404, "Not Found")
        return
    data = target.read_bytes()
    ctype, _ = mimetypes.guess_type(str(target))
    if not ctype:
        ctype = "application/octet-stream"
    if target.suffix == ".html":
        ctype = "text/html; charset=utf-8"
    elif target.suffix == ".js":
        ctype = "application/javascript; charset=utf-8"
    elif target.suffix == ".css":
        ctype = "text/css; charset=utf-8"
    try:
        handler.send_response(200)
        handler.send_header("Content-Type", ctype)
        handler.send_header("Content-Length", str(len(data)))
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        _safe_write(handler, data)
    except Exception as exc:  # noqa: BLE001
        if _client_disconnected(exc):
            return
        raise

class Handler(BaseHTTPRequestHandler):
    server_version = "EzSolverRegister/0.1"
    def log_message(self, fmt: str, *args) -> None:
        # quieter: only print API errors-ish
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))
    def handle_one_request(self) -> None:  # noqa: N802
        try:
            super().handle_one_request()
        except Exception as exc:  # noqa: BLE001
            if _client_disconnected(exc):
                return
            raise
    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        if path == "/api/status":
            settings = resolve_ezsolver_settings()
            ez = EzSolverClient(base_url=settings["ezsolver_api_base"]).health()
            snap = _controller.snapshot()
            snap["ezsolver"] = ez
            snap["settings"] = settings
            tm = str(settings.get("turnstile_mode") or "auto")
            # effective route hint for UI
            gw_info = {
                "base": settings.get("captcha_gateway_api_base"),
                "has_key": bool(settings.get("captcha_gateway_api_key")),
                "timeout_sec": settings.get("captcha_gateway_timeout_sec"),
            }
            if tm == "http":
                route = "外部 HTTP 8191"
            elif tm == "embedded":
                route = "内置 turnstile_engine"
            elif tm == "gateway":
                route = "Captcha Gateway 云端打码"
            else:
                if ez.get("http_ok"):
                    route = "自动 → 外部 HTTP（当前可用）"
                elif ez.get("embedded_ok"):
                    route = "自动 → 内置引擎（外部离线）"
                else:
                    route = "自动 → 无可用打码源"
            snap["turnstile"] = {
                "mode": tm,
                "route_label": route,
                "http_ok": bool(ez.get("http_ok")),
                "embedded_ok": bool(ez.get("embedded_ok")),
                "any_ok": bool(
                    ez.get("any_ok")
                    or ez.get("ok")
                    or ez.get("embedded_ok")
                    or (tm == "gateway" and gw_info["has_key"])
                ),
                "http_base": settings.get("ezsolver_api_base"),
                "embedded": ez.get("embedded") or {},
                "gateway": gw_info,
            }
            try:
                from protocol_register.flow import resolve_protocol_settings
                ps = resolve_protocol_settings()
                snap["protocol"] = {
                    "pure_api_ready": bool(ps.get("pure_api_ready", True)),
                    "protocol_fallback_browser": bool(
                        ps.get("protocol_fallback_browser", False)
                    ),
                    "fallback_browser": bool(
                        ps.get("protocol_fallback_browser", False)
                    ),
                    "default_sitekey": str(ps.get("default_sitekey") or ""),
                    "turnstile_mode": str(ps.get("turnstile_mode") or tm),
                }
            except Exception as exc:  # noqa: BLE001
                snap["protocol"] = {"error": str(exc)}
            return _json_response(self, 200, snap)
        if path == "/api/logs":
            qs = parse_qs(parsed.query or "")
            after = int((qs.get("after") or ["0"])[0] or 0)
            limit = int((qs.get("limit") or ["300"])[0] or 300)
            items = _logs.since(after_id=after, limit=limit)
            return _json_response(self, 200, {"items": items})
        if path == "/api/ezsolver/health":
            settings = resolve_ezsolver_settings()
            qs = parse_qs(parsed.query or "")
            base = (qs.get("base") or [settings["ezsolver_api_base"]])[0]
            client = EzSolverClient(base_url=base)
            return _json_response(self, 200, client.health())
        if path == "/api/captcha-gateway/health":
            settings = resolve_ezsolver_settings()
            qs = parse_qs(parsed.query or "")
            base = (qs.get("base") or [settings.get("captcha_gateway_api_base") or ""])[0]
            key = (qs.get("key") or [settings.get("captcha_gateway_api_key") or ""])[0]
            try:
                from protocol_register.gateway_client import CaptchaGatewayClient
                client = CaptchaGatewayClient(
                    base_url=str(base or ""),
                    api_key=str(key or ""),
                    timeout_sec=float(settings.get("captcha_gateway_timeout_sec") or 120),
                )
                return _json_response(self, 200, client.health())
            except Exception as exc:  # noqa: BLE001
                return _json_response(
                    self,
                    200,
                    {
                        "ok": False,
                        "provider": "captcha_gateway",
                        "error": str(exc),
                        "status": "error",
                    },
                )
        if path.startswith("/api/"):
            return _json_response(self, 404, {"error": "not found"})
        return _serve_static(self, path)
    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        data = _read_json(self)
        if path == "/api/start":
            with _server_lock:
                if _controller.running:
                    return _json_response(
                        self, 409, {"ok": False, "error": "任务已在运行"}
                    )
                mode = str(data.get("mode") or "legacy").strip().lower()
                count = int(data.get("count") or 1)
                concurrent = data.get("concurrent")
                if concurrent is None:
                    concurrent = data.get("concurrent_count")
                try:
                    concurrent = int(concurrent or 1)
                except Exception:
                    concurrent = 1
                concurrent = max(1, min(concurrent, 20))
                overrides = {
                    "ezsolver_api_base": data.get("ezsolver_api_base"),
                    "ezsolver_timeout_sec": data.get("ezsolver_timeout_sec"),
                    "ezsolver_prefer_existing": data.get("ezsolver_prefer_existing"),
                    "ezsolver_sitekey": data.get("ezsolver_sitekey"),
                    "ezsolver_confirm_with_legacy": data.get(
                        "ezsolver_confirm_with_legacy"
                    ),
                    "protocol_fallback_browser": data.get("protocol_fallback_browser"),
                    "turnstile_mode": data.get("turnstile_mode"),
                    "captcha_gateway_api_base": data.get("captcha_gateway_api_base"),
                    "captcha_gateway_api_key": data.get("captcha_gateway_api_key"),
                    "captcha_gateway_timeout_sec": data.get(
                        "captcha_gateway_timeout_sec"
                    ),
                    "concurrent_count": concurrent,
                }
                # drop Nones
                overrides = {k: v for k, v in overrides.items() if v is not None}
                _logs.clear()
                ok = start_job_async(
                    mode=mode,
                    count=count,
                    controller=_controller,
                    log_buffer=_logs,
                    ezsolver_overrides=overrides or None,
                    concurrent=concurrent,
                )
                if not ok:
                    return _json_response(
                        self, 409, {"ok": False, "error": "任务已在运行"}
                    )
                return _json_response(
                    self,
                    200,
                    {"ok": True, "status": _controller.snapshot()},
                )
        if path == "/api/stop":
            _controller.request_stop()
            _logs.append("[*] 已请求停止，等待当前步骤结束…")
            return _json_response(
                self, 200, {"ok": True, "status": _controller.snapshot()}
            )
        if path == "/api/logs/clear":
            _logs.clear()
            return _json_response(self, 200, {"ok": True})
        return _json_response(self, 404, {"error": "not found"})

def create_server(host: str = HOST_DEFAULT, port: int = PORT_DEFAULT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)

def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Grok multi-mode register web console")
    parser.add_argument("--host", default=HOST_DEFAULT)
    parser.add_argument("--port", type=int, default=PORT_DEFAULT)
    args = parser.parse_args(argv)
    if not STATIC_DIR.is_dir():
        raise SystemExit(f"static dir missing: {STATIC_DIR}")
    httpd = create_server(args.host, args.port)
    url = f"http://{args.host}:{args.port}/"
    print(f"[*] register console: {url}")
    print("[*] modes: legacy / ezsolver / protocol / gateway")
    print("[*] Ctrl+C to stop")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] stopped")
    finally:
        httpd.server_close()

if __name__ == "__main__":
    main()
