# -*- coding: utf-8 -*-
"""HTTP client for local EzSolver (default http://127.0.0.1:8191)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

LogFn = Callable[[str], None]


def _noop_log(_: str) -> None:
    return None


class EzSolverError(RuntimeError):
    pass


class EzSolverClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8191",
        timeout_sec: float = 90,
        log: Optional[LogFn] = None,
    ) -> None:
        self.base_url = str(base_url or "http://127.0.0.1:8191").rstrip("/")
        # Hard CF challenges often need >45s; README also suggests raising timeout.
        self.timeout_sec = max(15.0, float(timeout_sec or 90))
        self.log = log or _noop_log

    def health(self, request_timeout: float = 3.0) -> dict[str, Any]:
        emb: dict[str, Any] = {}
        try:
            from turnstile_engine.embedded import health_embedded

            emb = health_embedded()
        except Exception as e2:  # noqa: BLE001
            emb = {"ok": False, "error": str(e2), "status": "unavailable"}

        url = f"{self.base_url}/health"
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=request_timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw) if raw else {}
                if not isinstance(data, dict):
                    data = {"raw": data}
                data.setdefault("ok", str(data.get("status", "")).lower() == "ok")
                data["base_url"] = self.base_url
                data["http_ok"] = bool(data.get("ok"))
                data["embedded"] = emb
                data["embedded_ok"] = bool(emb.get("ok"))
                # overall: external OK or embedded OK (protocol can use either in auto)
                data["any_ok"] = bool(data.get("http_ok") or data.get("embedded_ok"))
                return data
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "http_ok": False,
                "status": "offline",
                "base_url": self.base_url,
                "error": str(exc),
                "embedded": emb,
                "embedded_ok": bool(emb.get("ok")),
                "any_ok": bool(emb.get("ok")),
            }

    def solve(
        self,
        sitekey: str,
        siteurl: str,
        timeout: Optional[float] = None,
        cancel_callback: Optional[Callable[[], bool]] = None,
    ) -> str:
        sitekey = str(sitekey or "").strip()
        siteurl = str(siteurl or "").strip()
        if not sitekey or not siteurl:
            raise EzSolverError("sitekey and siteurl are required")
        if not (siteurl.startswith("http://") or siteurl.startswith("https://")):
            raise EzSolverError("siteurl must start with http:// or https://")
        if cancel_callback and cancel_callback():
            raise EzSolverError("cancelled before solve")

        wait = max(15.0, float(timeout if timeout is not None else self.timeout_sec))
        payload = {
            "sitekey": sitekey,
            "siteurl": siteurl,
            "timeout": int(wait),
        }
        body = json.dumps(payload).encode("utf-8")
        url = f"{self.base_url}/solve"
        # HTTP socket timeout must exceed solver timeout so we receive error JSON
        # instead of a bare client-side "timed out". Chrome startup adds overhead.
        http_timeout = wait + 45
        self.log(
            f"[EzSolver] POST /solve sitekey_len={len(sitekey)} "
            f"sitekey={sitekey[:24]}... url={siteurl[:90]} "
            f"timeout={int(wait)}s http_timeout={int(http_timeout)}s"
        )
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=http_timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            detail = err_body
            try:
                parsed = json.loads(err_body) if err_body else {}
                if isinstance(parsed, dict) and parsed.get("error"):
                    detail = str(parsed.get("error"))
            except Exception:
                pass
            raise EzSolverError(f"HTTP {exc.code}: {detail or exc.reason}") from exc
        except Exception as exc:  # noqa: BLE001
            raise EzSolverError(f"request failed: {exc}") from exc

        if cancel_callback and cancel_callback():
            raise EzSolverError("cancelled after solve")
        if not isinstance(data, dict):
            raise EzSolverError(f"unexpected response type: {type(data)}")
        if data.get("error"):
            raise EzSolverError(str(data.get("error")))
        token = str(data.get("token") or "").strip()
        if len(token) < 20:
            raise EzSolverError(
                f"empty or short token in response: keys={list(data.keys())}"
            )
        elapsed = data.get("elapsed")
        if elapsed is not None:
            self.log(f"[EzSolver] solved token_len={len(token)} elapsed={elapsed}")
        else:
            self.log(f"[EzSolver] solved token_len={len(token)}")
        return token
