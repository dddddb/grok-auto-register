# -*- coding: utf-8 -*-
"""Pure HTTP protocol registration for accounts.x.ai.

全程 HTTP，不打开浏览器。打码仅在 Turnstile 处走本机 EzSolver。
不修改 grok_register_ttk.py。
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable, Optional

from .captcha import DEFAULT_SIGNUP_SITEKEY, DEFAULT_SIGNUP_URL
from .endpoints import load_specs
from .xai_http import register_account_pure_http

LogFn = Callable[[str], None]


class ProtocolCpaError(RuntimeError):
    """HTTP 注册已完成但 CPA 导出失败；应计 fail，禁止浏览器回退。"""
    pass


CancelFn = Callable[[], bool]

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _noop(_: str) -> None:
    return None


def _ensure_root() -> None:
    root = str(PROJECT_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)


def _import_reg():
    _ensure_root()
    import grok_register_ttk as reg  # type: ignore

    return reg


def resolve_protocol_settings(overrides: Optional[dict] = None) -> dict[str, Any]:
    _ensure_root()
    from ezsolver_register.pipeline import resolve_ezsolver_settings

    reg = _import_reg()
    cfg = reg.config if isinstance(getattr(reg, "config", None), dict) else {}
    overrides = overrides or {}
    ez = resolve_ezsolver_settings(overrides)
    specs = load_specs()

    fallback = overrides.get("protocol_fallback_browser")
    if fallback is None:
        fallback = cfg.get(
            "protocol_fallback_browser",
            specs.get("protocol_fallback_browser", False),
        )

    sitekey = str(
        overrides.get("ezsolver_sitekey")
        or cfg.get("ezsolver_sitekey")
        or specs.get("default_sitekey")
        or DEFAULT_SIGNUP_SITEKEY
    ).strip()

    return {
        **ez,
        "turnstile_mode": str(ez.get("turnstile_mode") or "auto"),
        "protocol_fallback_browser": bool(fallback),
        "default_sitekey": sitekey,
        "signup_url": str(specs.get("signup_url") or DEFAULT_SIGNUP_URL),
        "specs": specs,
        "pure_api_ready": True,
    }


def _create_mailbox_protocol(reg, log: LogFn) -> tuple[str, str]:
    """通过已有 HTTP 邮箱接口创建临时邮箱（无浏览器）。"""
    try:
        if hasattr(reg, "get_email_and_token"):
            email, token = reg.get_email_and_token()
            if email:
                return str(email), str(token or "")
    except Exception as exc:  # noqa: BLE001
        log(f"[协议] 创建邮箱失败(get_email_and_token): {exc}")

    provider = str(reg.config.get("email_provider") or "cloudflare").lower()
    if provider == "yyds" or reg.config.get("yyds_api_key") or reg.config.get("yyds_jwt"):
        try:
            email, token = reg.yyds_get_email_and_token()
            if email and token:
                return str(email), str(token)
        except Exception as exc:  # noqa: BLE001
            log(f"[协议] YYDS 创建邮箱失败: {exc}")

    if provider in ("cloud-mail", "cloud_mail"):
        try:
            email, token = reg.cloud_mail_get_email_and_token()
            if email:
                return str(email), str(token or "")
        except Exception as exc:  # noqa: BLE001
            log(f"[协议] Cloud Mail 创建邮箱失败: {exc}")

    try:
        api_base = str(reg.config.get("cloudflare_api_base") or "").rstrip("/")
        if api_base and hasattr(reg, "cloudflare_create_temp_address"):
            data = reg.cloudflare_create_temp_address(api_base)
            if isinstance(data, (tuple, list)) and data:
                return str(data[0]), str(data[1] if len(data) > 1 else "")
            if isinstance(data, dict):
                email = data.get("address") or data.get("email") or data.get("addr")
                token = (
                    data.get("token")
                    or data.get("jwt")
                    or data.get("authorization")
                    or data.get("password")
                    or ""
                )
                if email:
                    return str(email), str(token or "")
    except Exception as exc:  # noqa: BLE001
        log(f"[协议] Cloudflare 创建邮箱失败: {exc}")

    try:
        import secrets
        import string

        domains = reg.get_domains()
        domain = None
        if domains:
            d0 = domains[0]
            domain = d0.get("domain") if isinstance(d0, dict) else str(d0)
        if not domain:
            domain = str(reg.config.get("defaultDomains") or "example.com").split(",")[0]
        user = "".join(
            secrets.choice(string.ascii_lowercase + string.digits) for _ in range(10)
        )
        email = f"{user}@{domain}"
        password = "Aa1!" + "".join(
            secrets.choice(string.ascii_letters + string.digits) for _ in range(10)
        )
        reg.create_account(email, password)
        token = reg.get_token(email, password)
        return email, str(token or password)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"创建邮箱失败: {exc}") from exc


def _poll_mail_code(
    reg, email: str, mail_token: str, log: LogFn, stop_fn: CancelFn
) -> str:
    """轮询验证码（HTTP）。"""
    if hasattr(reg, "get_oai_code") and callable(reg.get_oai_code):
        try:
            code = reg.get_oai_code(
                mail_token,
                email,
                log_callback=log,
                cancel_callback=stop_fn,
            )
            if code:
                return str(code)
        except TypeError:
            try:
                code = reg.get_oai_code(mail_token, email)
                if code:
                    return str(code)
            except Exception as exc:  # noqa: BLE001
                log(f"[协议] 拉取验证码失败(get_oai_code): {exc}")
        except Exception as exc:  # noqa: BLE001
            log(f"[协议] 拉取验证码失败(get_oai_code): {exc}")

    provider = str(reg.config.get("email_provider") or "").lower()
    candidates = []
    if provider in ("cloud-mail", "cloud_mail"):
        candidates.append(("cloud_mail_get_oai_code", True))
    if provider == "yyds":
        candidates.append(("yyds_get_oai_code", True))
    if provider == "cloudflare":
        candidates.append(("cloudflare_get_oai_code", True))
    candidates.extend(
        [
            ("cloud_mail_get_oai_code", True),
            ("yyds_get_oai_code", True),
            ("cloudflare_get_oai_code", True),
            ("duckmail_get_oai_code", True),
        ]
    )
    seen = set()
    for name, token_first in candidates:
        if name in seen:
            continue
        seen.add(name)
        fn = getattr(reg, name, None)
        if not callable(fn):
            continue
        try:
            if token_first:
                code = fn(
                    mail_token,
                    email,
                    log_callback=log,
                    cancel_callback=stop_fn,
                )
            else:
                code = fn(
                    email,
                    mail_token,
                    log_callback=log,
                    cancel_callback=stop_fn,
                )
            if code:
                return str(code)
        except TypeError:
            try:
                code = fn(mail_token, email) if token_first else fn(email, mail_token)
                if code:
                    return str(code)
            except Exception:
                continue
        except Exception as exc:  # noqa: BLE001
            log(f"[协议] 拉取验证码失败({name}): {exc}")
    raise RuntimeError("协议路径拉取验证码失败")


def try_pure_api_register(
    *,
    log_fn: LogFn,
    stop_fn: CancelFn,
    settings: dict[str, Any],
) -> dict[str, Any]:
    """纯 HTTP 注册（无浏览器）。"""
    reg = _import_reg()
    log = log_fn or _noop
    log("[协议] 开始纯 HTTP 注册：创建临时邮箱")
    email, mail_token = _create_mailbox_protocol(reg, log)
    log(f"[协议] 邮箱已创建: {email}")

    def _poll(token, addr, **kwargs):
        return _poll_mail_code(reg, addr, token, log, stop_fn)

    result = register_account_pure_http(
        email=email,
        mail_token=mail_token,
        poll_code_fn=_poll,
        ezsolver_base=str(settings.get("ezsolver_api_base") or "http://127.0.0.1:8191"),
        ezsolver_timeout_sec=float(settings.get("ezsolver_timeout_sec") or 90),
        turnstile_mode=str(settings.get("turnstile_mode") or "auto"),
        gateway_base=str(settings.get("captcha_gateway_api_base") or ""),
        gateway_api_key=str(settings.get("captcha_gateway_api_key") or ""),
        gateway_timeout_sec=float(settings.get("captcha_gateway_timeout_sec") or 120),
        log=log,
        stop_fn=stop_fn,
    )
    return result


def register_one_protocol(
    *,
    log_fn: LogFn,
    stop_fn: CancelFn,
    accounts_output_file: str,
    settings: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """注册一个账号：默认纯 HTTP，不打开浏览器。"""
    settings = settings or resolve_protocol_settings()
    log = log_fn or _noop
    reg = _import_reg()

    log(
        f"[协议] 纯 HTTP 模式 "
        f"浏览器回退={settings.get('protocol_fallback_browser')} "
        f"EzSolver={settings.get('ezsolver_api_base')} "
        f"打码模式={settings.get('turnstile_mode') or 'auto'} "
        f"sitekey={str(settings.get('default_sitekey') or '')[:28]}"
    )

    try:
        result = try_pure_api_register(
            log_fn=log, stop_fn=stop_fn, settings=settings
        )
        _post_success(reg, result, accounts_output_file, log)
        return result
    except ProtocolCpaError as exc:
        # 账号可能已写入，但 CPA 失败整体算失败；绝不走浏览器回退
        log(f"[!] 协议注册 CPA 失败（计失败）: {exc}")
        raise
    except Exception as exc:  # noqa: BLE001
        log(f"[!] 纯 HTTP 注册失败: {exc}")
        if not settings.get("protocol_fallback_browser", False):
            raise
        log("[!] 已开启紧急浏览器回退（不推荐）")

    _ensure_root()
    from ezsolver_register.pipeline import (
        ezsolver_turnstile_patch,
        register_one_account,
    )

    sitekey = str(
        settings.get("ezsolver_sitekey")
        or settings.get("default_sitekey")
        or DEFAULT_SIGNUP_SITEKEY
    )
    with ezsolver_turnstile_patch(
        base_url=settings["ezsolver_api_base"],
        timeout_sec=float(settings["ezsolver_timeout_sec"]),
        prefer_existing=bool(settings.get("ezsolver_prefer_existing", True)),
        fixed_sitekey=sitekey,
        confirm_with_legacy=bool(settings.get("ezsolver_confirm_with_legacy", True)),
        log=log,
    ):
        register_one_account(
            log_fn=log,
            stop_fn=stop_fn,
            accounts_output_file=accounts_output_file,
        )
    return {"mode": "min_browser_hybrid", "accounts_file": accounts_output_file}


def _post_success(
    reg, result: dict[str, Any], accounts_output_file: str, log: LogFn
) -> None:
    email = result.get("email") or ""
    password = result.get("password") or ""
    sso = result.get("sso") or ""
    try:
        line = f"{email}----{password}----{sso}\n"
        with reg._io_lock:
            with open(accounts_output_file, "a", encoding="utf-8") as f:
                f.write(line)
        log(f"[协议] 账号已写入: {accounts_output_file}")
    except Exception as exc:  # noqa: BLE001
        log(f"[协议] 保存账号失败: {exc}")

    if reg.config.get("enable_nsfw", True) and sso:
        log("[协议] 开启 NSFW（HTTP）")
        try:
            ok, msg = reg.enable_nsfw_for_token(sso, log_callback=log)
            log(f"[协议] NSFW 结果 ok={ok} {msg}")
        except Exception as exc:  # noqa: BLE001
            log(f"[协议] NSFW 失败: {exc}")

    if sso:
        try:
            reg.add_token_to_grok2api_pools(sso, email=email, log_callback=log)
        except Exception as exc:  # noqa: BLE001
            log(f"[协议] 写入 grok2api 池失败: {exc}")
        try:
            reg.add_token_to_token_only_file(sso, log_callback=log)
        except Exception as exc:  # noqa: BLE001
            log(f"[协议] 写入 token 文件失败: {exc}")

    cpa_error: str | None = None
    if reg.config.get("cpa_export_enabled", True):
        if not sso:
            cpa_error = "无 SSO，无法进行 CPA 导出"
            log(f"[协议] CPA 失败: {cpa_error}")
        else:
            try:
                log("[协议] Grok Build / CPA 导出（纯 HTTP，无浏览器）")
                if isinstance(getattr(reg, "config", None), dict):
                    reg.config.setdefault("cpa_prefer_http", True)
                r = reg.export_cpa_xai_for_account(
                    email,
                    password,
                    sso=sso,
                    log_callback=log,
                    page=None,
                )
                if r.get("ok"):
                    log(f"[协议] CPA 成功: {r.get('path')}")
                    result["cpa_ok"] = True
                    result["cpa_path"] = r.get("path")
                elif r.get("skipped"):
                    log(f"[协议] CPA 跳过: {r.get('error') or r.get('reason') or 'skipped'}")
                    result["cpa_skipped"] = True
                else:
                    cpa_error = str(r.get("error") or "CPA 导出失败")
                    log(f"[协议] CPA 失败: {cpa_error}")
            except Exception as exc:  # noqa: BLE001
                cpa_error = str(exc)
                log(f"[协议] CPA 异常: {cpa_error}")

    if cpa_error:
        result["cpa_ok"] = False
        result["cpa_error"] = cpa_error
        # 账号/token 可能已落盘，但 CPA 失败整体记失败，不计入 success
        raise ProtocolCpaError(f"CPA 失败: {cpa_error}")

    log(f"[+] 协议注册成功: {email}")
