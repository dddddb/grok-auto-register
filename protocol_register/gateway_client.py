# -*- coding: utf-8 -*-
"""Captcha Gateway client (e.g. https://sub.aixiangshu.com).

Sync Turnstile solve via POST /captcha/solve.
Uses curl_cffi (Chrome TLS) when available to avoid handshake failures
common with urllib + CDN/WAF. Falls back to urllib with TLS1.2+.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

LogFn = Callable[[str], None]

DEFAULT_GATEWAY_BASE = "https://sub.aixiangshu.com"


def _noop_log(_: str) -> None:
    return None


class CaptchaGatewayError(RuntimeError):
    pass


def _modern_ssl_context(*, verify: bool) -> ssl.SSLContext:
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl._create_unverified_context()
    # Prefer modern TLS only (avoid legacy renegotiation issues)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except Exception:
        pass
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
    except Exception:
        pass
    return ctx


class CaptchaGatewayClient:
    """Minimal Turnstile client for Captcha Gateway style APIs."""

    def __init__(
        self,
        base_url: str = DEFAULT_GATEWAY_BASE,
        api_key: str = "",
        timeout_sec: float = 120,
        log: Optional[LogFn] = None,
        ssl_verify: bool = True,
    ) -> None:
        self.base_url = str(base_url or DEFAULT_GATEWAY_BASE).rstrip("/")
        self.api_key = str(api_key or "").strip()
        self.timeout_sec = max(15.0, float(timeout_sec or 120))
        self.log = log or _noop_log
        self.ssl_verify = bool(ssl_verify)

    def _auth_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/138.0.0.0 Safari/537.36"
            ),
        }
        if self.api_key:
            if self.api_key.lower().startswith("bearer "):
                headers["Authorization"] = self.api_key
            else:
                headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        body: Optional[bytes] = None,
        timeout: float = 30,
    ) -> tuple[int, Any, str]:
        """Return (status, parsed_json_or_None, raw_text). Tries curl_cffi then urllib."""
        headers = self._auth_headers()
        errors: list[str] = []

        # 1) curl_cffi — better TLS fingerprint vs CDN/WAF
        try:
            from curl_cffi import requests as crequests  # type: ignore

            kwargs: dict[str, Any] = {
                "headers": headers,
                "timeout": timeout,
                "verify": self.ssl_verify,
                "impersonate": "chrome131",
            }
            if method.upper() == "GET":
                resp = crequests.get(url, **kwargs)
            else:
                resp = crequests.post(url, data=body or b"", **kwargs)
            raw = resp.text or ""
            code = int(resp.status_code or 0)
            data: Any = None
            if raw:
                try:
                    data = resp.json()
                except Exception:
                    try:
                        data = json.loads(raw)
                    except Exception:
                        data = None
            return code, data, raw
        except ImportError:
            pass
        except Exception as exc:  # noqa: BLE001
            errors.append(f"curl_cffi: {exc}")
            # fall through to urllib

        # 2) urllib with modern SSL context
        try:
            req = urllib.request.Request(
                url,
                data=body if method.upper() != "GET" else None,
                headers=headers,
                method=method.upper(),
            )
            ctx = _modern_ssl_context(verify=self.ssl_verify)
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                code = int(getattr(resp, "status", 200) or 200)
                data = None
                if raw:
                    try:
                        data = json.loads(raw)
                    except Exception:
                        data = None
                return code, data, raw
        except urllib.error.HTTPError as exc:
            raw = ""
            try:
                raw = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            data = None
            if raw:
                try:
                    data = json.loads(raw)
                except Exception:
                    data = None
            return int(exc.code or 0), data, raw
        except Exception as exc:  # noqa: BLE001
            errors.append(f"urllib: {exc}")

        # 3) last resort: curl_cffi without verify (only if still failing TLS)
        if self.ssl_verify:
            try:
                from curl_cffi import requests as crequests  # type: ignore

                self.log("[Gateway] TLS 失败，自动重试 verify=false + chrome impersonate")
                kwargs = {
                    "headers": headers,
                    "timeout": timeout,
                    "verify": False,
                    "impersonate": "chrome131",
                }
                if method.upper() == "GET":
                    resp = crequests.get(url, **kwargs)
                else:
                    resp = crequests.post(url, data=body or b"", **kwargs)
                raw = resp.text or ""
                code = int(resp.status_code or 0)
                data = None
                if raw:
                    try:
                        data = resp.json()
                    except Exception:
                        try:
                            data = json.loads(raw)
                        except Exception:
                            data = None
                return code, data, raw
            except Exception as exc:  # noqa: BLE001
                errors.append(f"curl_cffi(no-verify): {exc}")

        raise CaptchaGatewayError(
            "request failed: "
            + " | ".join(errors or ["unknown"])
            + " | 提示: 若使用系统代理/Clash，请给 sub.aixiangshu.com 设直连，"
            "或换用平台提供的正确 Base URL"
        )

    def health(self, request_timeout: float = 8.0) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ok": False,
            "provider": "captcha_gateway",
            "base_url": self.base_url,
            "has_key": bool(self.api_key),
            "ssl_verify": self.ssl_verify,
            "status": "unknown",
        }
        if not self.api_key:
            out["status"] = "missing_key"
            out["error"] = "captcha_gateway_api_key is empty"
            return out

        probe_urls = [f"{self.base_url}/", f"{self.base_url}/captcha/solve"]
        last_err = ""
        for url in probe_urls:
            try:
                code, data, raw = self._request_json("GET", url, timeout=request_timeout)
                out["http_status"] = code
                out["probe"] = url
                if 200 <= code < 500:
                    out["ok"] = True
                    out["status"] = "reachable"
                    return out
                last_err = f"HTTP {code}"
            except Exception as exc:  # noqa: BLE001
                last_err = str(exc)
                continue

        out["ok"] = True
        out["status"] = "configured"
        out["probe_error"] = last_err or "unreachable"
        return out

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
            raise CaptchaGatewayError("sitekey and siteurl are required")
        if not (siteurl.startswith("http://") or siteurl.startswith("https://")):
            raise CaptchaGatewayError("siteurl must start with http:// or https://")
        if not self.api_key:
            raise CaptchaGatewayError("captcha_gateway_api_key is empty")
        if cancel_callback and cancel_callback():
            raise CaptchaGatewayError("cancelled before solve")

        wait = max(15.0, float(timeout if timeout is not None else self.timeout_sec))
        http_timeout = wait + 30

        payload: dict[str, Any] = {
            "type": "Turnstile",
            "site_url": siteurl,
            "site_key": sitekey,
            "websiteURL": siteurl,
            "websiteKey": sitekey,
            "siteurl": siteurl,
            "sitekey": sitekey,
            "clientKey": self.api_key,
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        url = f"{self.base_url}/captcha/solve"
        self.log(
            f"[Gateway] POST /captcha/solve sitekey={sitekey[:24]}... "
            f"url={siteurl[:90]} timeout={int(wait)}s ssl_verify={self.ssl_verify}"
        )

        try:
            code, data, raw = self._request_json(
                "POST", url, body=body, timeout=http_timeout
            )
        except CaptchaGatewayError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise CaptchaGatewayError(f"request failed: {exc}") from exc

        if cancel_callback and cancel_callback():
            raise CaptchaGatewayError("cancelled after solve")

        if code and code >= 400:
            detail = raw
            if isinstance(data, dict):
                detail = (
                    data.get("error")
                    or data.get("errorDescription")
                    or data.get("message")
                    or raw
                )
            raise CaptchaGatewayError(f"HTTP {code}: {detail}")

        if not isinstance(data, dict):
            raise CaptchaGatewayError(
                f"unexpected response type: {type(data)} raw={raw[:200]!r}"
            )

        err_id = data.get("errorId", data.get("error_id", 0))
        try:
            err_id_n = int(err_id or 0)
        except Exception:
            err_id_n = 0
        if err_id_n not in (0,):
            msg = (
                data.get("errorDescription")
                or data.get("error")
                or data.get("message")
                or f"errorId={err_id_n}"
            )
            raise CaptchaGatewayError(str(msg))
        if data.get("error") and not data.get("solution") and not data.get("token"):
            raise CaptchaGatewayError(str(data.get("error")))

        status = str(data.get("status") or "").lower()
        if status and status not in (
            "ready",
            "success",
            "ok",
            "solved",
            "complete",
            "completed",
        ):
            if status in ("processing", "working", "pending", "idle"):
                raise CaptchaGatewayError(f"task not ready: status={status}")

        token = _extract_token(data)
        if len(token) < 20:
            raise CaptchaGatewayError(
                f"empty or short token in response: keys={list(data.keys())} raw={raw[:180]!r}"
            )
        self.log(f"[Gateway] solved token_len={len(token)}")
        return token


def _extract_token(data: dict[str, Any]) -> str:
    sol = data.get("solution")
    if isinstance(sol, dict):
        for key in (
            "token",
            "cf_turnstile_response",
            "gRecaptchaResponse",
            "text",
            "response",
        ):
            val = str(sol.get(key) or "").strip()
            if len(val) >= 20:
                return val
    for key in (
        "token",
        "cf_turnstile_response",
        "gRecaptchaResponse",
        "text",
        "response",
    ):
        val = str(data.get(key) or "").strip()
        if len(val) >= 20:
            return val
    nested = data.get("data")
    if isinstance(nested, dict):
        return _extract_token(nested)
    return ""
