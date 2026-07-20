# -*- coding: utf-8 -*-
"""Turnstile captcha adapter for protocol registration.

Modes (TURNSTILE_MODE / EZSOLVER_MODE, or explicit mode=):
  - auto (default): external 8191 if available, else embedded turnstile_engine
  - http: external http://127.0.0.1:8191 only
  - embedded: in-process turnstile_engine only
  - gateway: Captcha Gateway cloud API only (new layer; does not alter above paths)
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Callable, Optional

LogFn = Callable[[str], None]

PROJECT_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_SIGNUP_SITEKEY = "0x4AAAAAAAhr9JGVDZbrZOo0"
DEFAULT_SIGNUP_URL = "https://accounts.x.ai/sign-up?redirect=grok-com"
DEFAULT_GATEWAY_BASE = "https://sub.aixiangshu.com"


def _ensure_root() -> None:
    root = str(PROJECT_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)


def _resolve_mode(explicit: Optional[str] = None) -> str:
    mode = (
        explicit
        or os.environ.get("TURNSTILE_MODE")
        or os.environ.get("EZSOLVER_MODE")
        or "auto"
    ).strip().lower()
    if mode in ("local", "inprocess", "builtin", "内置"):
        return "embedded"
    if mode in ("remote", "service", "api"):
        return "http"
    if mode in (
        "gateway",
        "cloud",
        "aixiangshu",
        "captcha_gateway",
        "captcha-gateway",
    ):
        return "gateway"
    if mode not in ("auto", "http", "embedded", "gateway"):
        return "auto"
    return mode


def _load_gateway_settings() -> tuple[str, str, float, bool]:
    """Read gateway base/key/timeout from env, then config.json via reg.config."""
    base = (
        os.environ.get("CAPTCHA_GATEWAY_API_BASE")
        or os.environ.get("CAPTCHA_GATEWAY_BASE")
        or ""
    ).strip()
    key = (
        os.environ.get("CAPTCHA_GATEWAY_API_KEY")
        or os.environ.get("CAPTCHA_GATEWAY_KEY")
        or ""
    ).strip()
    timeout_raw = (
        os.environ.get("CAPTCHA_GATEWAY_TIMEOUT_SEC")
        or os.environ.get("CAPTCHA_GATEWAY_TIMEOUT")
        or ""
    ).strip()
    timeout = 120.0
    if timeout_raw:
        try:
            timeout = float(timeout_raw)
        except Exception:
            timeout = 120.0

    try:
        _ensure_root()
        import grok_register_ttk as reg  # type: ignore

        cfg = reg.config if isinstance(getattr(reg, "config", None), dict) else {}
        if not base:
            base = str(
                cfg.get("captcha_gateway_api_base")
                or cfg.get("captcha_gateway_base")
                or DEFAULT_GATEWAY_BASE
            ).strip()
        if not key:
            key = str(
                cfg.get("captcha_gateway_api_key")
                or cfg.get("captcha_gateway_key")
                or ""
            ).strip()
        if "CAPTCHA_GATEWAY_TIMEOUT_SEC" not in os.environ:
            t = cfg.get("captcha_gateway_timeout_sec")
            if t is not None:
                try:
                    timeout = float(t)
                except Exception:
                    pass
    except Exception:
        if not base:
            base = DEFAULT_GATEWAY_BASE

    base = (base or DEFAULT_GATEWAY_BASE).rstrip("/")
    ssl_verify = True
    try:
        v = os.environ.get("CAPTCHA_GATEWAY_SSL_VERIFY")
        if v is not None and str(v).strip() != "":
            ssl_verify = str(v).strip().lower() not in ("0", "false", "no", "off")
        else:
            import grok_register_ttk as reg  # type: ignore
            cfg = reg.config if isinstance(getattr(reg, "config", None), dict) else {}
            if "captcha_gateway_ssl_verify" in cfg:
                ssl_verify = bool(cfg.get("captcha_gateway_ssl_verify"))
    except Exception:
        pass
    return base, key, max(15.0, float(timeout or 120)), ssl_verify


def solve_turnstile(
    *,
    sitekey: str,
    siteurl: str,
    base_url: str = "http://127.0.0.1:8191",
    timeout_sec: float = 90,
    log: Optional[LogFn] = None,
    cancel_callback: Optional[Callable[[], bool]] = None,
    mode: Optional[str] = None,
    gateway_base: Optional[str] = None,
    gateway_api_key: Optional[str] = None,
    gateway_timeout_sec: Optional[float] = None,
) -> str:
    """Solve Turnstile for protocol registration.

    Existing auto/http/embedded paths are unchanged.
    mode=gateway is an additional cloud path.
    """
    _ensure_root()
    from ezsolver_register.client import EzSolverClient, EzSolverError

    def _log(msg: str) -> None:
        if log:
            log(msg)

    m = _resolve_mode(mode)
    wait = max(15.0, float(timeout_sec or 90))
    errors: list[str] = []

    # --- new layer: Captcha Gateway (does not fall into local paths) ---
    if m == "gateway":
        from .gateway_client import CaptchaGatewayClient

        g_base, g_key, g_wait, g_ssl = _load_gateway_settings()
        if gateway_base:
            g_base = str(gateway_base).rstrip("/")
        if gateway_api_key is not None and str(gateway_api_key).strip():
            g_key = str(gateway_api_key).strip()
        if gateway_timeout_sec is not None:
            g_wait = max(15.0, float(gateway_timeout_sec))
        # Prefer call-level timeout when caller passed one for this solve.
        g_wait = max(g_wait, wait)

        client = CaptchaGatewayClient(
            base_url=g_base,
            api_key=g_key,
            timeout_sec=g_wait,
            log=_log,
        )
        _log(f"[打码] 使用 Captcha Gateway {g_base}")
        try:
            return client.solve(
                sitekey=sitekey,
                siteurl=siteurl,
                timeout=g_wait,
                cancel_callback=cancel_callback,
            )
        except Exception as exc:  # noqa: BLE001
            err = f"Captcha Gateway 失败: {exc}"
            _log(f"[!] {err}")
            raise EzSolverError(err) from exc

    # --- existing local routes (unchanged) ---
    if m in ("auto", "http"):
        client = EzSolverClient(base_url=base_url, timeout_sec=wait, log=_log)
        health = client.health(request_timeout=2.5)
        if health.get("ok"):
            try:
                _log(
                    f"[打码] 使用外部服务 {base_url} "
                    f"workers={health.get('workers')} active={health.get('active')}"
                )
                return client.solve(
                    sitekey=sitekey,
                    siteurl=siteurl,
                    timeout=wait,
                    cancel_callback=cancel_callback,
                )
            except Exception as exc:  # noqa: BLE001
                err = f"外部服务失败: {exc}"
                errors.append(err)
                _log(f"[!] {err}")
                if m == "http":
                    raise EzSolverError(err) from exc
        else:
            err = f"外部服务不可用: {health.get('error') or health.get('status')}"
            errors.append(err)
            if m == "http":
                raise EzSolverError(err)
            _log(f"[打码] {err}，尝试内置 turnstile_engine")

    if m in ("auto", "embedded"):
        try:
            from turnstile_engine.embedded import solve_embedded

            _log("[打码] 使用内置 turnstile_engine（本进程 Chrome）")
            return solve_embedded(
                sitekey=sitekey,
                siteurl=siteurl,
                timeout=wait,
                log=_log,
                cancel_callback=cancel_callback,
            )
        except Exception as exc:  # noqa: BLE001
            err = f"内置引擎失败: {exc}"
            errors.append(err)
            _log(f"[!] {err}")
            if m == "embedded":
                raise EzSolverError(err) from exc

    raise EzSolverError(
        "打码失败（外部服务与内置引擎均不可用）: "
        + " | ".join(errors or ["unknown"])
    )
