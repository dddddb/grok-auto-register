# -*- coding: utf-8 -*-
"""Pure-HTTP OAuth device-code approval for Grok Build / CPA (no browser)."""

from __future__ import annotations

import re
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

from .oauth_device import (
    DeviceCodeSession,
    TokenResult,
    poll_device_token,
    request_device_code,
)

LogFn = Callable[[str], None]


def _noop(_: str) -> None:
    return None


class HttpConfirmError(RuntimeError):
    pass

# Limit concurrent device-code grants across protocol workers (avoid HTTP 429).
_DEVICE_CODE_SEM = threading.Semaphore(1)
_DEVICE_CODE_SEM_LIMIT = 1


def configure_device_code_concurrency(limit: int = 1) -> None:
    """Set max concurrent device-code mint operations (default 1)."""
    global _DEVICE_CODE_SEM, _DEVICE_CODE_SEM_LIMIT
    n = max(1, min(int(limit or 1), 3))
    _DEVICE_CODE_SEM_LIMIT = n
    _DEVICE_CODE_SEM = threading.Semaphore(n)



def _build_session(sso: str, *, proxy: str | None = None, impersonate: str = "chrome120"):
    from curl_cffi import requests as curl_requests

    proxies = None
    if proxy:
        proxies = {"http": proxy, "https": proxy}
    sess = curl_requests.Session(impersonate=impersonate, proxies=proxies)
    sso = (sso or "").strip()
    if not sso:
        raise HttpConfirmError("缺少 SSO")
    # Mirror browser_confirm domain expansion so accounts.x.ai + auth.x.ai both auth.
    for name in ("sso", "sso-rw"):
        for domain in (".x.ai", "accounts.x.ai", "auth.x.ai", ".accounts.x.ai"):
            try:
                sess.cookies.set(name, sso, domain=domain, path="/")
            except Exception:
                try:
                    sess.cookies.set(name, sso)
                except Exception:
                    pass
    sess.headers.update(
        {
            "user-agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/138.0.0.0 Safari/537.36"
            ),
            "accept-language": "en-US,en;q=0.9",
        }
    )
    return sess


def _abs_url(base: str, loc: str) -> str:
    if not loc:
        return ""
    if loc.startswith("http://") or loc.startswith("https://"):
        return loc
    if loc.startswith("/"):
        # device paths live on accounts.x.ai; auth host used for verify/approve
        if loc.startswith("/oauth2/device") or loc.startswith("/sign-") or loc.startswith("/account"):
            return "https://accounts.x.ai" + loc
        if loc.startswith("/oauth2/"):
            # ambiguous — prefer accounts for device, auth otherwise
            if "device" in loc:
                return "https://accounts.x.ai" + loc
            return "https://auth.x.ai" + loc
        return urljoin(base if base.startswith("http") else "https://accounts.x.ai/", loc)
    return urljoin(base, loc)


def approve_device_code_http(
    *,
    sso: str,
    verification_uri_complete: str,
    user_code: str,
    proxy: str | None = None,
    timeout_sec: float = 60.0,
    log: LogFn | None = None,
    session: Any | None = None,
) -> dict[str, Any]:
    """Approve device code using accounts SSO session cookies (no browser)."""
    log = log or _noop
    user_code = (user_code or "").strip()
    if not user_code and "user_code=" in (verification_uri_complete or ""):
        try:
            user_code = verification_uri_complete.split("user_code=", 1)[1].split("&", 1)[0]
        except Exception:
            user_code = ""
    if not user_code:
        raise HttpConfirmError("缺少 user_code")

    owns = session is None
    sess = session or _build_session(sso, proxy=proxy)
    try:
        # Warm session — should stay on /account when SSO valid
        warm = sess.get("https://accounts.x.ai/account", timeout=30, allow_redirects=True)
        warm_url = str(getattr(warm, "url", "") or "")
        log(f"[协议CPA] 预热会话 status={getattr(warm,'status_code',None)} url={warm_url[:120]}")
        if "sign-in" in warm_url:
            raise HttpConfirmError("SSO 无效（被重定向到登录页）")

        log(f"[协议CPA] 打开设备授权页: {verification_uri_complete}")
        page = sess.get(verification_uri_complete, timeout=40, allow_redirects=True)
        log(f"[协议CPA] 设备页 status={getattr(page,'status_code',None)} url={str(getattr(page,'url',''))[:120]}")

        # Submit user_code
        verify_url = "https://auth.x.ai/oauth2/device/verify"
        log(f"[协议CPA] 提交设备码 user_code={user_code}")
        resp = sess.post(
            verify_url,
            data={"user_code": user_code},
            headers={
                "origin": "https://accounts.x.ai",
                "referer": verification_uri_complete,
                "content-type": "application/x-www-form-urlencoded",
                "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            },
            timeout=40,
            allow_redirects=False,
        )
        loc = resp.headers.get("location") or ""
        log(f"[协议CPA] 校验设备码 status={resp.status_code} loc={loc[:140]}")
        if not loc:
            body = (resp.text or "")[:300]
            raise HttpConfirmError(f"设备码校验无跳转: http={resp.status_code} body={body!r}")
        if "rate_limited" in loc or "error=rate_limited" in loc:
            raise HttpConfirmError("设备授权限流 rate_limited")
        if "error=" in loc and "consent" not in loc and "done" not in loc:
            raise HttpConfirmError(f"设备码校验错误跳转: {loc}")

        # Follow to consent (or done)
        url = _abs_url("https://accounts.x.ai/", loc)
        consent_html = ""
        for hop in range(6):
            if "sign-in" in url:
                raise HttpConfirmError(f"设备流程跳到登录页: {url}")
            if "rate_limited" in url:
                raise HttpConfirmError("设备流程限流 rate_limited")
            r = sess.get(url, timeout=40, allow_redirects=False)
            nxt = r.headers.get("location") or ""
            log(f"[协议CPA] 跳转 hop{hop} status={r.status_code} url={url[:120]} loc={(nxt or '')[:100]}")
            if nxt:
                url = _abs_url(url, nxt)
                continue
            consent_html = r.text or ""
            break

        if "device/done" in url:
            log("[协议CPA] 设备已授权（无需 consent）")
            return {"ok": True, "url": url, "user_code": user_code}

        if "consent" not in url and "consent" not in consent_html.lower() and "Grok Build" not in consent_html:
            raise HttpConfirmError(
                f"未进入授权确认页 url={url[:160]} body={(consent_html or '')[:180]!r}"
            )

        # Parse consent form fields (always keep original user_code)
        uc = re.search(r'name=["\']user_code["\'][^>]*value=["\']([^"\']*)["\']', consent_html, re.I)
        pt = re.search(r'name=["\']principal_type["\'][^>]*value=["\']([^"\']*)["\']', consent_html, re.I)
        pid = re.search(r'name=["\']principal_id["\'][^>]*value=["\']([^"\']*)["\']', consent_html, re.I)
        form_user_code = (uc.group(1).strip() if uc and uc.group(1).strip() else user_code)
        form = {
            "user_code": form_user_code,
            "action": "allow",
            "principal_type": (pt.group(1) if pt else "User") or "User",
            "principal_id": (pid.group(1) if pid else "") or "",
        }
        approve_url = "https://auth.x.ai/oauth2/device/approve"
        # Prefer form action if present
        m_act = re.search(r'<form[^>]+action=["\']([^"\']+)["\']', consent_html, re.I)
        if m_act and "approve" in m_act.group(1):
            approve_url = m_act.group(1)
            if approve_url.startswith("/"):
                approve_url = "https://auth.x.ai" + approve_url

        log(f"[协议CPA] 提交授权允许 code={form['user_code']}")
        ap = sess.post(
            approve_url,
            data=form,
            headers={
                "origin": "https://accounts.x.ai",
                "referer": url if url.startswith("http") else "https://accounts.x.ai/oauth2/device/consent",
                "content-type": "application/x-www-form-urlencoded",
                "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            },
            timeout=40,
            allow_redirects=False,
        )
        done_loc = ap.headers.get("location") or ""
        log(f"[协议CPA] 授权结果 status={ap.status_code} loc={done_loc[:140]}")
        if done_loc:
            done_url = _abs_url(url, done_loc)
            try:
                done = sess.get(done_url, timeout=30, allow_redirects=True)
                log(
                    f"[协议CPA] 授权完成页 status={getattr(done,'status_code',None)} "
                    f"url={str(getattr(done,'url',''))[:120]}"
                )
            except Exception as exc:  # noqa: BLE001
                log(f"[协议CPA] 完成页跟随跳过: {exc}")
        elif ap.status_code >= 400:
            raise HttpConfirmError(
                f"设备授权失败 http={ap.status_code} body={(ap.text or '')[:200]!r}"
            )
        return {"ok": True, "url": done_loc or url, "user_code": user_code}
    finally:
        if owns:
            try:
                sess.close()
            except Exception:
                pass


def mint_tokens_http(
    *,
    sso: str,
    proxy: str | None = None,
    log: LogFn | None = None,
    cancel: Callable[[], bool] | None = None,
    browser_timeout_sec: float = 240.0,
    max_rate_limit_retries: int = 5,
) -> dict[str, Any]:
    """Device-code request + pure HTTP approve + token poll."""
    log = log or _noop
    if cancel and cancel():
        raise HttpConfirmError("已取消")

    acquired = _DEVICE_CODE_SEM.acquire(
        timeout=max(30.0, float(browser_timeout_sec) + 120.0)
    )
    if not acquired:
        raise HttpConfirmError("等待设备码并发名额超时")
    try:
        return _mint_tokens_http_locked(
            sso=sso,
            proxy=proxy,
            log=log,
            cancel=cancel,
            browser_timeout_sec=browser_timeout_sec,
            max_rate_limit_retries=max_rate_limit_retries,
        )
    finally:
        _DEVICE_CODE_SEM.release()


def _mint_tokens_http_locked(
    *,
    sso: str,
    proxy: str | None = None,
    log: LogFn | None = None,
    cancel: Callable[[], bool] | None = None,
    browser_timeout_sec: float = 240.0,
    max_rate_limit_retries: int = 5,
) -> dict[str, Any]:
    """Inner mint holding the device-code semaphore."""
    log = log or _noop
    if cancel and cancel():
        raise HttpConfirmError("已取消")

    from .oauth_device import OAuthDeviceError

    last_err: Exception | None = None
    dc: DeviceCodeSession | None = None
    for attempt in range(max(1, int(max_rate_limit_retries))):
        if cancel and cancel():
            raise HttpConfirmError("已取消")
        try:
            # 429/slow_down 在 request_device_code 内退避重试
            dc = request_device_code(
                proxy=proxy,
                log=lambda m: log(f"[协议CPA] {m}"),
                cancel=cancel,
                max_retries=6,
                base_wait_sec=25.0,
            )
        except OAuthDeviceError as e:
            last_err = e
            msg = str(e).lower()
            if (
                "429" in msg or "slow_down" in msg or "too many" in msg
            ) and attempt + 1 < max_rate_limit_retries:
                wait = 30 * (attempt + 1)
                log(f"[协议CPA] 申请设备码仍限流: {e}；再等 {wait}s 后整轮重试")
                end = time.time() + wait
                while time.time() < end:
                    if cancel and cancel():
                        raise HttpConfirmError("已取消")
                    time.sleep(min(1.0, end - time.time()))
                continue
            raise HttpConfirmError(f"申请设备码失败: {e}") from e

        log(
            f"[协议CPA] 已申请设备码 user_code={dc.user_code} "
            f"expires_in={dc.expires_in} interval={dc.interval} 第{attempt+1}次"
        )
        try:
            approve_device_code_http(
                sso=sso,
                verification_uri_complete=dc.verification_uri_complete,
                user_code=dc.user_code,
                proxy=proxy,
                timeout_sec=min(float(browser_timeout_sec), 90.0),
                log=log,
            )
            last_err = None
            break
        except HttpConfirmError as e:
            last_err = e
            msg = str(e).lower()
            if (
                "rate_limited" in msg or "slow_down" in msg or "429" in msg
            ) and attempt + 1 < max_rate_limit_retries:
                wait = 20 * (attempt + 1)
                log(f"[协议CPA] 授权限流，等待 {wait}s 后重试")
                end = time.time() + wait
                while time.time() < end:
                    if cancel and cancel():
                        raise HttpConfirmError("已取消")
                    time.sleep(min(1.0, end - time.time()))
                continue
            raise
    if last_err is not None or dc is None:
        raise last_err or HttpConfirmError("设备授权失败")

    if cancel and cancel():
        raise HttpConfirmError("已取消")
    # Give auth service a beat after approve
    time.sleep(0.5)
    tokens: TokenResult = poll_device_token(
        dc.device_code,
        interval=dc.interval,
        expires_in=min(int(dc.expires_in), int(browser_timeout_sec)),
        log=log,
        cancel=cancel,
        proxy=proxy,
    )
    return {
        "access_token": tokens.access_token,
        "refresh_token": tokens.refresh_token,
        "id_token": tokens.id_token,
        "expires_in": tokens.expires_in,
        "user_code": dc.user_code,
        "token_type": tokens.token_type,
    }
