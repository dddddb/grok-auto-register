# -*- coding: utf-8 -*-
"""curl_cffi session helpers for pure-protocol steps."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _ensure_root() -> None:
    root = str(PROJECT_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)


def _import_reg():
    _ensure_root()
    import grok_register_ttk as reg  # type: ignore

    return reg


class ProtocolSession:
    """Thin wrapper around curl_cffi chrome120 session + project proxy/UA."""

    def __init__(self, impersonate: str = "chrome120") -> None:
        from curl_cffi import requests as curl_requests

        reg = _import_reg()
        proxies = None
        try:
            proxies = reg.get_proxies()
        except Exception:
            proxies = None
        ua = ""
        try:
            ua = reg.get_user_agent()
        except Exception:
            ua = (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/138.0.0.0 Safari/537.36"
            )
        self._requests = curl_requests
        self.session = curl_requests.Session(impersonate=impersonate, proxies=proxies)
        self.session.headers.update(
            {
                "user-agent": ua,
                "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "accept-language": "en-US,en;q=0.9",
            }
        )
        self.user_agent = ua
        self.proxies = proxies

    def get(self, url: str, **kwargs: Any):
        return self.session.get(url, **kwargs)

    def post(self, url: str, **kwargs: Any):
        return self.session.post(url, **kwargs)

    def cookies_dict(self) -> dict[str, str]:
        try:
            return dict(self.session.cookies.get_dict())
        except Exception:
            out: dict[str, str] = {}
            try:
                for c in self.session.cookies:
                    name = getattr(c, "name", None) or (c[0] if isinstance(c, (list, tuple)) else None)
                    value = getattr(c, "value", None) or (c[1] if isinstance(c, (list, tuple)) else None)
                    if name is not None and value is not None:
                        out[str(name)] = str(value)
            except Exception:
                pass
            return out

    def cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies_dict().items())

    def set_cookies(self, cookies: dict[str, str], domain: str = ".x.ai") -> None:
        for k, v in (cookies or {}).items():
            try:
                self.session.cookies.set(k, v, domain=domain)
            except Exception:
                try:
                    self.session.cookies.set(k, v)
                except Exception:
                    pass

    def close(self) -> None:
        try:
            self.session.close()
        except Exception:
            pass

    def __enter__(self) -> "ProtocolSession":
        return self

    def __exit__(self, *args) -> None:
        self.close()


def bootstrap_signup_cookies(
    url: str = "https://accounts.x.ai/sign-up?redirect=grok-com",
    timeout: float = 30,
) -> dict[str, Any]:
    """GET signup page once; return status, cookies, html snippet, sitekey guess."""
    import re

    sess = ProtocolSession()
    try:
        resp = sess.get(url, timeout=timeout, allow_redirects=True)
        html = resp.text or ""
        sitekey = ""
        m = re.search(
            r'(?:sitekey|data-sitekey)\s*[:=]\s*["\'](0x[0-9A-Za-z_-]{20,})["\']',
            html,
            re.I,
        )
        if m:
            sitekey = m.group(1)
        if not sitekey:
            m2 = re.search(r"(0x4AAAAA[0-9A-Za-z_-]{10,})", html)
            if m2:
                sitekey = m2.group(1)
        return {
            "ok": int(getattr(resp, "status_code", 0) or 0) < 500,
            "status_code": getattr(resp, "status_code", None),
            "final_url": str(getattr(resp, "url", url)),
            "cookies": sess.cookies_dict(),
            "sitekey": sitekey,
            "html_len": len(html),
            "html_head": html[:2000],
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "cookies": sess.cookies_dict()}
    finally:
        sess.close()
