"""High-level: mint CPA xai-*.json for one free registered account."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from .browser_confirm import mint_with_browser
from .probe import probe_mini_response, probe_models
from .proxyutil import proxy_log_label, resolve_proxy, set_runtime_proxy
from .schema import DEFAULT_BASE_URL, build_cpa_xai_auth
from .writer import write_cpa_xai_auth

LogFn = Callable[[str], None]


def _noop(_: str) -> None:
    return None


def mint_and_export(
    *,
    email: str,
    password: str,
    auth_dir: str | Path,
    page: Any | None = None,
    proxy: str | None = None,
    headless: bool = False,
    base_url: str = DEFAULT_BASE_URL,
    headers: dict[str, str] | None = None,
    probe: bool = True,
    probe_chat: bool = False,
    browser_timeout_sec: float = 240.0,
    force_standalone: bool = False,
    cookies: Any | None = None,
    reuse_browser: bool = True,
    recycle_every: int = 15,
    log: LogFn | None = None,
    cancel: Callable[[], bool] | None = None,
    sso: str | None = None,
    prefer_http: bool | None = None,
) -> dict[str, Any]:
    """Full pipeline: device-auth → write CPA file → optional probe.

    When ``sso`` is provided (session cookie JWT) and no browser page is required,
    prefer pure-HTTP device approval (Grok Build protocol path).

    Returns dict with keys: ok, path, email, probe, error?
    """
    log = log or _noop
    email = (email or "").strip()
    if not email or not password:
        return {"ok": False, "email": email, "error": "缺少邮箱/密码"}

    # Config/explicit proxy wins over shell https_proxy (common 7890 trap).
    # Thread-local pin — safe under concurrent mint workers.
    resolved = resolve_proxy(proxy)
    set_runtime_proxy(resolved or None)
    log(f"开始 mint: {email} 代理={proxy_log_label(resolved) or '(无)'}")

    # Resolve SSO from explicit arg or cookie list
    sso_val = (sso or "").strip()
    if not sso_val and isinstance(cookies, list):
        for c in cookies:
            if isinstance(c, dict) and c.get("name") in ("sso", "sso-rw") and c.get("value"):
                sso_val = str(c.get("value")).strip()
                if sso_val:
                    break

    use_http = prefer_http
    if use_http is None:
        # Default: pure HTTP when we have sso and are not reusing a live page
        use_http = bool(sso_val) and page is None

    tokens = None
    http_only = bool(use_http) and page is None and prefer_http is not False
    if use_http and sso_val:
        try:
            from .http_confirm import mint_tokens_http

            log("使用纯 HTTP 设备授权（无浏览器）")
            tokens = mint_tokens_http(
                sso=sso_val,
                proxy=resolved or None,
                log=log,
                cancel=cancel,
                browser_timeout_sec=browser_timeout_sec,
            )
        except Exception as e:  # noqa: BLE001
            if http_only:
                log(f"纯 HTTP mint 失败（不回退浏览器）: {e}")
                return {"ok": False, "email": email, "error": f"http mint: {e}"}
            log(f"纯 HTTP mint 失败: {e}；回退浏览器")
            tokens = None

    if tokens is None:
        try:
            tokens = mint_with_browser(
                email=email,
                password=password,
                page=page,
                proxy=resolved or None,
                headless=headless,
                browser_timeout_sec=browser_timeout_sec,
                force_standalone=force_standalone,
                cookies=cookies,
                reuse_browser=reuse_browser,
                recycle_every=recycle_every,
                poll_log=log,
                cancel=cancel,
            )
        except Exception as e:  # noqa: BLE001
            log(f"mint 失败: {e}")
            return {"ok": False, "email": email, "error": str(e)}

    payload = build_cpa_xai_auth(
        email=email,
        access_token=tokens["access_token"],
        refresh_token=tokens["refresh_token"],
        id_token=tokens.get("id_token"),
        expires_in=tokens.get("expires_in"),
        base_url=base_url,
        headers=headers,
    )
    path = write_cpa_xai_auth(auth_dir, payload)
    log(f"已写入 {path}")

    result: dict[str, Any] = {
        "ok": True,
        "email": email,
        "path": str(path),
        "user_code": tokens.get("user_code"),
        "base_url": base_url,
        "proxy": proxy_log_label(resolved),
    }

    if probe:
        pr = probe_models(tokens["access_token"], base_url=base_url, proxy=resolved or None)
        result["probe_models"] = pr
        log(f"探测 models: ok={pr.get('ok')} has_grok_45={pr.get('has_grok_45')} ids={pr.get('model_ids')}")
        if not pr.get("has_grok_45"):
            result["ok"] = False
            result["error"] = "token 可用但未列出 grok-4.5"
        if probe_chat and pr.get("has_grok_45"):
            ch = probe_mini_response(
                tokens["access_token"], base_url=base_url, proxy=resolved or None
            )
            result["probe_chat"] = ch
            log(f"探测 chat: ok={ch.get('ok')} model={ch.get('model')} text={ch.get('text')!r}")
            if not ch.get("ok"):
                result["ok"] = False
                result["error"] = f"chat probe failed: {ch.get('error') or ch.get('status')}"
    return result
