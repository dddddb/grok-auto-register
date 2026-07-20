# -*- coding: utf-8 -*-
"""Registration runners for legacy and EzSolver modes.

Reuses functions from grok_register_ttk without editing that file.
EzSolver mode temporarily swaps getTurnstileToken only inside a job context.
"""

from __future__ import annotations

import datetime
import os
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Optional

LogFn = Callable[[str], None]
CancelFn = Callable[[], bool]

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _ensure_project_root_on_path() -> None:
    root = str(PROJECT_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)


def _import_reg():
    _ensure_project_root_on_path()
    import grok_register_ttk as reg  # type: ignore

    return reg


def resolve_ezsolver_settings(overrides: Optional[dict] = None) -> dict[str, Any]:
    reg = _import_reg()
    cfg = reg.config if isinstance(getattr(reg, "config", None), dict) else {}
    overrides = overrides or {}
    base = str(
        overrides.get("ezsolver_api_base")
        or cfg.get("ezsolver_api_base")
        or "http://127.0.0.1:8191"
    ).rstrip("/")
    timeout = overrides.get("ezsolver_timeout_sec")
    if timeout is None:
        timeout = cfg.get("ezsolver_timeout_sec", 90)
    prefer_existing = overrides.get("ezsolver_prefer_existing")
    if prefer_existing is None:
        prefer_existing = cfg.get("ezsolver_prefer_existing", True)
    fixed_sitekey = str(
        overrides.get("ezsolver_sitekey")
        or cfg.get("ezsolver_sitekey")
        or ""
    ).strip()
    confirm_with_legacy = overrides.get("ezsolver_confirm_with_legacy")
    if confirm_with_legacy is None:
        confirm_with_legacy = cfg.get("ezsolver_confirm_with_legacy", True)
    # Turnstile route: auto | embedded | http | gateway
    import os
    tm = (
        overrides.get("turnstile_mode")
        or cfg.get("turnstile_mode")
        or os.environ.get("TURNSTILE_MODE")
        or os.environ.get("EZSOLVER_MODE")
        or "auto"
    )
    tm = str(tm or "auto").strip().lower()
    if tm in ("local", "inprocess", "builtin", "内置"):
        tm = "embedded"
    if tm in ("remote", "service", "api"):
        tm = "http"
    if tm in (
        "gateway",
        "cloud",
        "aixiangshu",
        "captcha_gateway",
        "captcha-gateway",
    ):
        tm = "gateway"
    if tm not in ("auto", "http", "embedded", "gateway"):
        tm = "auto"

    gw_base = str(
        overrides.get("captcha_gateway_api_base")
        or cfg.get("captcha_gateway_api_base")
        or cfg.get("captcha_gateway_base")
        or os.environ.get("CAPTCHA_GATEWAY_API_BASE")
        or "https://sub.aixiangshu.com"
    ).rstrip("/")
    if "captcha_gateway_api_key" in overrides and overrides.get("captcha_gateway_api_key") is not None:
        gw_key = str(overrides.get("captcha_gateway_api_key") or "").strip()
    else:
        gw_key = str(
            cfg.get("captcha_gateway_api_key")
            or cfg.get("captcha_gateway_key")
            or os.environ.get("CAPTCHA_GATEWAY_API_KEY")
            or ""
        ).strip()
    gw_timeout = overrides.get("captcha_gateway_timeout_sec")
    if gw_timeout is None:
        gw_timeout = cfg.get("captcha_gateway_timeout_sec", 120)
    try:
        gw_timeout = float(gw_timeout or 120)
    except Exception:
        gw_timeout = 120.0

    return {
        "ezsolver_api_base": base,
        "ezsolver_timeout_sec": float(timeout or 90),
        "ezsolver_prefer_existing": bool(prefer_existing),
        "ezsolver_sitekey": fixed_sitekey,
        "ezsolver_confirm_with_legacy": bool(confirm_with_legacy),
        "turnstile_mode": tm,
        "captcha_gateway_api_base": gw_base,
        "captcha_gateway_api_key": gw_key,
        "captcha_gateway_timeout_sec": max(15.0, gw_timeout),
        "captcha_gateway_ssl_verify": (
            bool(overrides["captcha_gateway_ssl_verify"])
            if "captcha_gateway_ssl_verify" in overrides and overrides.get("captcha_gateway_ssl_verify") is not None
            else bool(cfg.get("captcha_gateway_ssl_verify", True))
        ),
    }


@contextmanager
def ezsolver_turnstile_patch(
    *,
    base_url: str = "http://127.0.0.1:8191",
    timeout_sec: float = 90,
    prefer_existing: bool = True,
    fixed_sitekey: str = "",
    confirm_with_legacy: bool = True,
    log: Optional[LogFn] = None,
    solve_client: Any = None,
):
    """Temporarily replace reg.getTurnstileToken with remote-solver-backed impl.

    Existing default uses EzSolverClient (local 8191). Pass solve_client to use
    another provider (e.g. CaptchaGatewayClient) without changing the patch path.
    """
    from .client import EzSolverClient
    from .turnstile import make_get_turnstile_token

    reg = _import_reg()
    original = reg.getTurnstileToken
    client = solve_client or EzSolverClient(
        base_url=base_url, timeout_sec=timeout_sec, log=log
    )
    if log is not None and hasattr(client, "log"):
        client.log = log
    patched = make_get_turnstile_token(
        client,
        reg._get_page,
        prefer_existing=prefer_existing,
        log=log,
        fallback_fn=original,
        fixed_sitekey=fixed_sitekey,
        confirm_with_legacy=confirm_with_legacy,
    )
    reg.getTurnstileToken = patched
    try:
        yield client
    finally:
        reg.getTurnstileToken = original


class JobController:
    def __init__(self) -> None:
        self.stop_requested = False
        self.lock = threading.Lock()
        self.success = 0
        self.fail = 0
        self.running = False
        self.mode = "legacy"
        self.target = 0
        self.concurrent = 1
        self.active_workers = 0
        self.started_at = 0.0
        self.finished_at = 0.0
        self.last_error = ""
        self.accounts_file = ""
        self.thread: Optional[threading.Thread] = None

    def request_stop(self) -> None:
        self.stop_requested = True

    def should_stop(self) -> bool:
        return bool(self.stop_requested)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "running": self.running,
                "mode": self.mode,
                "target": self.target,
                "success": self.success,
                "fail": self.fail,
                "concurrent": self.concurrent,
                "active_workers": self.active_workers,
                "stop_requested": self.stop_requested,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "last_error": self.last_error,
                "accounts_file": self.accounts_file,
            }


class LogBuffer:
    def __init__(self, max_lines: int = 2000) -> None:
        self._lines: list[dict[str, Any]] = []
        self._seq = 0
        self._lock = threading.Lock()
        self.max_lines = max_lines

    def clear(self) -> None:
        with self._lock:
            self._lines.clear()

    def append(self, message: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        with self._lock:
            self._seq += 1
            self._lines.append(
                {"id": self._seq, "ts": ts, "message": str(message)}
            )
            if len(self._lines) > self.max_lines:
                self._lines = self._lines[-self.max_lines :]

    def since(self, after_id: int = 0, limit: int = 300) -> list[dict[str, Any]]:
        with self._lock:
            items = [x for x in self._lines if int(x["id"]) > int(after_id or 0)]
            return items[-limit:]


def register_one_account(
    *,
    log_fn: LogFn,
    stop_fn: CancelFn,
    accounts_output_file: str,
) -> None:
    """Mirror of grok_register_ttk._register_one_account_cli (call only, no edits)."""
    reg = _import_reg()
    email = ""
    dev_token = ""
    code = ""
    mail_ok = False
    max_mail_retry = 3
    for mail_try in range(1, max_mail_retry + 1):
        log_fn(f"[*] 1. 打开注册页 (尝试 {mail_try}/{max_mail_retry})")
        reg.open_signup_page(log_callback=log_fn, cancel_callback=stop_fn)
        log_fn("[*] 2. 创建邮箱并提交")
        email, dev_token = reg.fill_email_and_submit(
            log_callback=log_fn, cancel_callback=stop_fn
        )
        log_fn(f"[*] 邮箱: {email}")
        try:
            with reg._io_lock:
                with open(
                    os.path.join(str(PROJECT_ROOT), "mail_credentials.txt"),
                    "a",
                    encoding="utf-8",
                ) as f:
                    f.write(f"{email}\t{dev_token}\n")
        except Exception:
            pass
        log_fn("[*] 3. 拉取验证码")
        try:
            code = reg.fill_code_and_submit(
                email,
                dev_token,
                log_callback=log_fn,
                cancel_callback=stop_fn,
            )
            mail_ok = True
            break
        except Exception as mail_exc:
            msg = str(mail_exc)
            if ("未收到验证码" in msg or "验证码" in msg) and mail_try < max_mail_retry:
                log_fn(f"[!] 本邮箱未取到验证码，自动更换新邮箱重试: {msg}")
                reg.restart_browser(log_callback=log_fn)
                reg.sleep_with_cancel(1, stop_fn)
                continue
            raise
    if not mail_ok:
        raise Exception("验证码阶段失败，已达到最大重试次数")
    log_fn(f"[*] 验证码: {code}")
    log_fn("[*] 4. 填写资料")
    profile = reg.fill_profile_and_submit(
        log_callback=log_fn, cancel_callback=stop_fn
    )
    log_fn(
        f"[*] 资料已填: {profile.get('given_name')} {profile.get('family_name')}"
    )
    log_fn("[*] 5. 等待 sso cookie")
    sso = reg.wait_for_sso_cookie(log_callback=log_fn, cancel_callback=stop_fn)
    _cpa_page = reg._get_page()
    if reg.config.get("cpa_export_enabled", True):
        cpa_async = bool(reg.config.get("cpa_mint_async", True))
        if cpa_async:
            log_fn("[*] 6. CPA xAI 导出 (异步)")

            def _cpa_mint_bg():
                time.sleep(5)
                try:
                    r = reg.export_cpa_xai_for_account(
                        email,
                        profile.get("password", ""),
                        sso=sso,
                        log_callback=log_fn,
                        page=None,
                    )
                    if r.get("ok"):
                        log_fn(f"[+] CPA xAI 导出成功: {r.get('path', '')}")
                    elif not r.get("skipped"):
                        log_fn(f"[!] CPA xAI 导出失败: {r.get('error', '未知错误')}")
                except Exception as e:  # noqa: BLE001
                    log_fn(f"[!] CPA xAI 导出异常: {e}")

            _t = threading.Thread(target=_cpa_mint_bg, daemon=True)
            _t.start()
            reg._track_cpa_async_thread(_t)
        else:
            log_fn("[*] 6. CPA xAI 导出 (同步)")
            cpa_result = reg.export_cpa_xai_for_account(
                email,
                profile.get("password", ""),
                sso=sso,
                log_callback=log_fn,
                page=_cpa_page,
            )
            if cpa_result.get("ok"):
                log_fn(f"[+] CPA xAI 导出成功: {cpa_result.get('path', '')}")
            elif not cpa_result.get("skipped"):
                log_fn(f"[!] CPA xAI 导出失败: {cpa_result.get('error', '未知错误')}")
    if reg.config.get("enable_nsfw", True):
        log_fn("[*] 6. 开启 NSFW")
        nsfw_ok, nsfw_msg = reg.enable_nsfw_for_token(sso, log_callback=log_fn)
        if nsfw_ok:
            log_fn(f"[+] NSFW 开启成功: {nsfw_msg}")
        else:
            log_fn(f"[!] NSFW 未开启，继续保存账号: {nsfw_msg}")
    try:
        line = f"{email}----{profile.get('password','')}----{sso}\n"
        with reg._io_lock:
            with open(accounts_output_file, "a", encoding="utf-8") as f:
                f.write(line)
    except Exception as file_exc:  # noqa: BLE001
        log_fn(f"[Debug] 保存账号文件失败: {file_exc}")
    reg.add_token_to_grok2api_pools(sso, email=email, log_callback=log_fn)
    reg.add_token_to_token_only_file(sso, log_callback=log_fn)
    log_fn(f"[+] 注册成功: {email}")



def _clamp_concurrent(mode: str, concurrent: int, count: int) -> int:
    """Browser modes force 1; protocol allows multi."""
    try:
        n = int(concurrent or 1)
    except Exception:
        n = 1
    n = max(1, n)
    if mode not in ("protocol", "gateway"):
        return 1
    # hard cap: avoid melting EzSolver / device-code rate limits
    n = min(n, 20)
    n = min(n, max(1, int(count or 1)))
    return n


def _run_protocol_concurrent(
    *,
    count: int,
    concurrent: int,
    controller: JobController,
    log_fn: LogFn,
    accounts_output_file: str,
    protocol_settings: dict[str, Any],
) -> None:
    """Run pure-HTTP protocol registrations with a thread pool.

    Synchronization:
    - next index / success / fail: controller.lock
    - logs: LogBuffer lock
    - accounts / token files: reg._io_lock (inside protocol_register.flow)
    - CPA device-code: semaphore inside cpa_xai.http_confirm
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    reg = _import_reg()
    from protocol_register.flow import register_one_protocol

    next_idx = 0
    idx_lock = threading.Lock()
    max_slot_retry = 2

    def worker_log(wid: int, msg: str) -> None:
        log_fn(f"[W{wid}] {msg}")

    def claim_slot() -> int:
        nonlocal next_idx
        with idx_lock:
            if next_idx >= count:
                return -1
            if controller.should_stop():
                return -1
            next_idx += 1
            return next_idx  # 1-based

    def run_one(wid: int) -> None:
        reg._set_worker_id(wid)
        with controller.lock:
            controller.active_workers += 1
        try:
            # stagger start to reduce thundering herd on mail / device-code
            if wid > 0:
                time.sleep(min(0.8 * wid, 4.0))
            while not controller.should_stop():
                slot = claim_slot()
                if slot < 0:
                    return
                wlog = lambda m, _w=wid: worker_log(_w, m)  # noqa: E731
                wlog(f"--- 开始第 {slot}/{count} 个账号 ---")
                ok = False
                last_exc: Exception | None = None
                for attempt in range(1, max_slot_retry + 2):
                    if controller.should_stop():
                        return
                    try:
                        register_one_protocol(
                            log_fn=wlog,
                            stop_fn=controller.should_stop,
                            accounts_output_file=accounts_output_file,
                            settings=protocol_settings,
                        )
                        ok = True
                        break
                    except reg.RegistrationCancelled:
                        wlog("注册被用户停止")
                        return
                    except Exception as exc:  # noqa: BLE001
                        last_exc = exc
                        if attempt <= max_slot_retry and not controller.should_stop():
                            wlog(
                                f"失败，重试 {attempt}/{max_slot_retry}: {exc}"
                            )
                            time.sleep(1.5 * attempt)
                            continue
                        break
                if ok:
                    with controller.lock:
                        controller.success += 1
                    wlog(f"第 {slot}/{count} 个账号成功")
                else:
                    with controller.lock:
                        controller.fail += 1
                        if last_exc is not None:
                            controller.last_error = str(last_exc)
                    wlog(f"第 {slot}/{count} 个账号失败: {last_exc}")
        finally:
            with controller.lock:
                controller.active_workers = max(0, controller.active_workers - 1)

    log_fn(f"[*] 协议并发 workers={concurrent} 目标={count}")
    with ThreadPoolExecutor(
        max_workers=concurrent, thread_name_prefix="proto-reg"
    ) as pool:
        futs = [pool.submit(run_one, wid) for wid in range(concurrent)]
        for fut in as_completed(futs):
            try:
                fut.result()
            except Exception as exc:  # noqa: BLE001
                with controller.lock:
                    controller.fail += 1
                    controller.last_error = str(exc)
                log_fn(f"[!] worker 异常: {exc}")


def run_batch(
    *,
    mode: str,
    count: int,
    controller: JobController,
    log_buffer: LogBuffer,
    ezsolver_overrides: Optional[dict] = None,
    concurrent: int = 1,
) -> None:
    reg = _import_reg()
    mode = (mode or "legacy").strip().lower()
    if mode in ("essolver", "ezsolver", "ez", "api"):
        mode = "ezsolver"
    if mode in ("proto", "protocol_hybrid", "http"):
        mode = "protocol"
    # Independent menu: pure-HTTP + Captcha Gateway (not mixed into local turnstile modes)
    if mode in ("gateway", "captcha_gateway", "cloud_gateway", "aixiangshu"):
        mode = "gateway"
    if mode not in ("legacy", "ezsolver", "protocol", "gateway"):
        mode = "legacy"
    count = max(1, int(count or 1))
    # resolve concurrent from arg or overrides/config
    if concurrent is None or int(concurrent or 0) <= 0:
        ov = ezsolver_overrides or {}
        concurrent = ov.get("concurrent_count") or ov.get("concurrent")
        if concurrent is None and isinstance(getattr(reg, "config", None), dict):
            concurrent = reg.config.get("protocol_concurrent") or reg.config.get(
                "concurrent_count", 1
            )
    concurrent = _clamp_concurrent(mode, int(concurrent or 1), count)

    def log_fn(msg: str) -> None:
        text = str(msg)
        log_buffer.append(text)
        print(text, flush=True)

    accounts_output_file = os.path.join(
        str(PROJECT_ROOT),
        f"accounts_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
    )
    controller.mode = mode
    controller.target = count
    controller.concurrent = concurrent
    controller.active_workers = 0
    controller.success = 0
    controller.fail = 0
    controller.stop_requested = False
    controller.running = True
    controller.started_at = time.time()
    controller.finished_at = 0.0
    controller.last_error = ""
    controller.accounts_file = accounts_output_file

    settings = resolve_ezsolver_settings(ezsolver_overrides)
    if mode == "gateway":
        # Force cloud gateway; do not use local auto/http/embedded for this menu.
        settings = dict(settings)
        settings["turnstile_mode"] = "gateway"
        if ezsolver_overrides:
            for k in (
                "captcha_gateway_api_base",
                "captcha_gateway_api_key",
                "captcha_gateway_timeout_sec",
                "ezsolver_sitekey",
                "protocol_fallback_browser",
            ):
                if k in ezsolver_overrides and ezsolver_overrides[k] is not None:
                    settings[k] = ezsolver_overrides[k]
        # protocol runner reads same override bag
        if ezsolver_overrides is None:
            ezsolver_overrides = {}
        else:
            ezsolver_overrides = dict(ezsolver_overrides)
        ezsolver_overrides["turnstile_mode"] = "gateway"
        ezsolver_overrides["captcha_gateway_api_base"] = settings.get(
            "captcha_gateway_api_base"
        )
        ezsolver_overrides["captcha_gateway_api_key"] = settings.get(
            "captcha_gateway_api_key"
        )
        ezsolver_overrides["captcha_gateway_timeout_sec"] = settings.get(
            "captcha_gateway_timeout_sec"
        )
    # Sync UI/config turnstile mode into env for captcha resolver
    try:
        import os as _os
        _tm = str(settings.get("turnstile_mode") or "auto")
        _os.environ["TURNSTILE_MODE"] = _tm
        # Gateway settings for protocol_register.captcha (gateway mode)
        if settings.get("captcha_gateway_api_base"):
            _os.environ["CAPTCHA_GATEWAY_API_BASE"] = str(
                settings.get("captcha_gateway_api_base")
            )
        if settings.get("captcha_gateway_api_key") is not None:
            _os.environ["CAPTCHA_GATEWAY_API_KEY"] = str(
                settings.get("captcha_gateway_api_key") or ""
            )
        if settings.get("captcha_gateway_timeout_sec") is not None:
            _os.environ["CAPTCHA_GATEWAY_TIMEOUT_SEC"] = str(
                settings.get("captcha_gateway_timeout_sec")
            )
        if settings.get("captcha_gateway_ssl_verify") is not None:
            _os.environ["CAPTCHA_GATEWAY_SSL_VERIFY"] = (
                "1" if settings.get("captcha_gateway_ssl_verify") else "0"
            )
    except Exception:
        pass
    log_fn(f"[*] Web 注册任务启动 mode={mode} count={count} concurrent={concurrent}")
    log_fn(f"[*] 打码路由 TURNSTILE_MODE={settings.get('turnstile_mode') or 'auto'}")
    log_fn(f"[*] 账号输出: {accounts_output_file}")
    if mode == "ezsolver":
        _tm = str(settings.get("turnstile_mode") or "auto")
        if _tm == "gateway":
            log_fn(
                f"[*] Captcha Gateway base={settings.get('captcha_gateway_api_base')} "
                f"timeout={settings.get('captcha_gateway_timeout_sec')}s "
                f"key={'set' if settings.get('captcha_gateway_api_key') else 'missing'}"
            )
            try:
                from protocol_register.gateway_client import CaptchaGatewayClient

                gwh = CaptchaGatewayClient(
                    base_url=str(settings.get("captcha_gateway_api_base") or ""),
                    api_key=str(settings.get("captcha_gateway_api_key") or ""),
                    timeout_sec=float(settings.get("captcha_gateway_timeout_sec") or 120),
                    log=log_fn,
                    ssl_verify=bool(settings.get("captcha_gateway_ssl_verify", True)),
                ).health(request_timeout=5.0)
                if gwh.get("ok"):
                    log_fn(
                        f"[*] Captcha Gateway 就绪 status={gwh.get('status')} "
                        f"base={gwh.get('base_url')}"
                    )
                else:
                    log_fn(f"[!] Captcha Gateway 未就绪: {gwh.get('error') or gwh}")
            except Exception as exc:  # noqa: BLE001
                log_fn(f"[!] Captcha Gateway 检测失败: {exc}")
        else:
            log_fn(
                f"[*] EzSolver base={settings['ezsolver_api_base']} "
                f"timeout={settings['ezsolver_timeout_sec']}s "
                f"confirm_legacy={settings.get('ezsolver_confirm_with_legacy', True)}"
            )
            from .client import EzSolverClient

            health = EzSolverClient(
                base_url=settings["ezsolver_api_base"],
                timeout_sec=settings["ezsolver_timeout_sec"],
                log=log_fn,
            ).health()
            if not health.get("ok"):
                log_fn(
                    f"[!] EzSolver HTTP 服务不可用: {health.get('error') or health}"
                    f"将按 TURNSTILE_MODE={_tm} 路由"
                )
            else:
                log_fn(
                    f"[*] EzSolver 在线 workers={health.get('workers')} "
                    f"active={health.get('active')} queued={health.get('queued')}"
                )

    protocol_settings = None
    if mode in ("protocol", "gateway"):
        from protocol_register.flow import resolve_protocol_settings

        protocol_settings = resolve_protocol_settings(ezsolver_overrides)
        log_fn(
            f"[*] 协议模式 pure_api_ready={protocol_settings.get('pure_api_ready')} "
            f"浏览器回退={protocol_settings.get('protocol_fallback_browser')} "
            f"ez={protocol_settings.get('ezsolver_api_base')} "
            f"打码={protocol_settings.get('turnstile_mode') or settings.get('turnstile_mode') or 'auto'} "
            f"sitekey={str(protocol_settings.get('default_sitekey') or '')[:28]}"
        )
        _ptm = str(
            protocol_settings.get("turnstile_mode")
            or settings.get("turnstile_mode")
            or "auto"
        )
        if _ptm == "gateway":
            try:
                from protocol_register.gateway_client import CaptchaGatewayClient

                gwh = CaptchaGatewayClient(
                    base_url=str(
                        protocol_settings.get("captcha_gateway_api_base")
                        or settings.get("captcha_gateway_api_base")
                        or ""
                    ),
                    api_key=str(
                        protocol_settings.get("captcha_gateway_api_key")
                        or settings.get("captcha_gateway_api_key")
                        or ""
                    ),
                    timeout_sec=float(
                        protocol_settings.get("captcha_gateway_timeout_sec")
                        or settings.get("captcha_gateway_timeout_sec")
                        or 120
                    ),
                    log=log_fn,
                    ssl_verify=bool(
                        protocol_settings.get("captcha_gateway_ssl_verify")
                        if protocol_settings.get("captcha_gateway_ssl_verify") is not None
                        else settings.get("captcha_gateway_ssl_verify", True)
                    ),
                ).health(request_timeout=5.0)
                if gwh.get("ok"):
                    log_fn(
                        f"[*] 协议打码 Captcha Gateway 就绪 status={gwh.get('status')}"
                    )
                else:
                    log_fn(
                        f"[!] 协议打码 Captcha Gateway 未就绪: "
                        f"{gwh.get('error') or gwh}"
                    )
            except Exception as exc:  # noqa: BLE001
                log_fn(f"[!] Captcha Gateway 检测失败: {exc}")
        else:
            from .client import EzSolverClient as _Ez

            health = _Ez(
                base_url=protocol_settings["ezsolver_api_base"],
                timeout_sec=protocol_settings["ezsolver_timeout_sec"],
                log=log_fn,
            ).health()
            if not health.get("ok"):
                log_fn(
                    f"[!] EzSolver HTTP 服务不可用: {health.get('error') or health}"
                    f"协议模式将按 TURNSTILE_MODE={_ptm} 路由"
                )
            else:
                log_fn(
                    f"[*] EzSolver 在线 workers={health.get('workers')} "
                    f"active={health.get('active')} queued={health.get('queued')}"
                )

    patch_cm = None
    if mode == "ezsolver":
        _solve_client = None
        _tm = str(settings.get("turnstile_mode") or "auto")
        if _tm == "gateway":
            from protocol_register.gateway_client import CaptchaGatewayClient

            _solve_client = CaptchaGatewayClient(
                base_url=str(settings.get("captcha_gateway_api_base") or ""),
                api_key=str(settings.get("captcha_gateway_api_key") or ""),
                timeout_sec=float(settings.get("captcha_gateway_timeout_sec") or 120),
                log=log_fn,
                ssl_verify=bool(settings.get("captcha_gateway_ssl_verify", True)),
            )
            log_fn("[*] 浏览器链路打码：Captcha Gateway（未改动原注册文件）")
        patch_cm = ezsolver_turnstile_patch(
            base_url=settings["ezsolver_api_base"],
            timeout_sec=settings["ezsolver_timeout_sec"],
            prefer_existing=bool(settings["ezsolver_prefer_existing"]),
            fixed_sitekey=str(settings.get("ezsolver_sitekey") or ""),
            confirm_with_legacy=bool(settings.get("ezsolver_confirm_with_legacy", True)),
            log=log_fn,
            solve_client=_solve_client,
        )
        patch_cm.__enter__()
        if _tm != "gateway":
            log_fn("[*] 已启用 EzSolver Turnstile 链路（未改动原注册文件）")

    try:
        reg._set_worker_id(0)
        # Protocol mode is pure HTTP by default: never open a browser unless
        # the operator explicitly enables emergency browser fallback.
        need_browser = mode not in ("protocol", "gateway")
        if mode in ("protocol", "gateway") and protocol_settings is not None:
            if protocol_settings.get("protocol_fallback_browser", False):
                need_browser = True
                log_fn("[*] 协议模式紧急浏览器回退已开启")
            else:
                need_browser = False
        if need_browser:
            try:
                reg.start_browser(log_callback=log_fn)
                log_fn("[*] browser started")
            except Exception as e:  # noqa: BLE001
                if mode in ("protocol", "gateway"):
                    log_fn(f"[!] 浏览器启动失败，继续纯 HTTP: {e}")
                    need_browser = False
                else:
                    controller.last_error = str(e)
                    log_fn(f"[!] browser start failed: {e}")
                    return
        else:
            log_fn("[*] 协议纯 HTTP：跳过浏览器")

        # Protocol multi-worker path (pure HTTP, no shared browser)
        if mode in ("protocol", "gateway") and concurrent > 1 and not need_browser:
            _run_protocol_concurrent(
                count=count,
                concurrent=concurrent,
                controller=controller,
                log_fn=log_fn,
                accounts_output_file=accounts_output_file,
                protocol_settings=protocol_settings or {},
            )
            return

        restart_every = int(reg.config.get("browser_restart_every", 10) or 0)
        i = 0
        retry_count_for_slot = 0
        max_slot_retry = 3
        while i < count and not controller.should_stop():
            log_fn(f"--- 开始第 {i + 1}/{count} 个账号 ---")
            try:
                if mode in ("protocol", "gateway"):
                    from protocol_register.flow import register_one_protocol

                    register_one_protocol(
                        log_fn=log_fn,
                        stop_fn=controller.should_stop,
                        accounts_output_file=accounts_output_file,
                        settings=protocol_settings,
                    )
                else:
                    register_one_account(
                        log_fn=log_fn,
                        stop_fn=controller.should_stop,
                        accounts_output_file=accounts_output_file,
                    )
                with controller.lock:
                    controller.success += 1
                retry_count_for_slot = 0
                i += 1
            except reg.RegistrationCancelled:
                log_fn("[!] 注册被用户停止")
                break
            except reg.AccountRetryNeeded as exc:
                retry_count_for_slot += 1
                if retry_count_for_slot <= max_slot_retry:
                    log_fn(
                        f"[!] 当前账号流程卡住，重试第 {retry_count_for_slot}/{max_slot_retry} 次: {exc}"
                    )
                    reg.restart_browser(log_callback=log_fn)
                    continue
                with controller.lock:
                    controller.fail += 1
                log_fn(f"[-] 当前账号已达到最大重试次数，跳过: {exc}")
                retry_count_for_slot = 0
                i += 1
            except Exception as exc:  # noqa: BLE001
                with controller.lock:
                    controller.fail += 1
                controller.last_error = str(exc)
                retry_count_for_slot = 0
                i += 1
                log_fn(f"[-] 注册失败: {exc}")
            finally:
                # browser recycle only for browser modes
                if need_browser:
                    try:
                        if reg._get_browser() is None:
                            try:
                                reg.start_browser(log_callback=log_fn)
                            except Exception as be:  # noqa: BLE001
                                log_fn(f"[!] 重启浏览器失败: {be}")
                        else:
                            if restart_every > 0 and i > 0 and i % restart_every == 0:
                                log_fn(f"[*] 已处理 {i} 个账号，周期重启浏览器")
                            reg.restart_browser(log_callback=log_fn)
                        reg.sleep_with_cancel(1, controller.should_stop)
                    except Exception:
                        pass
            if controller.should_stop():
                break
    finally:
        try:
            reg.stop_browser()
        except Exception:
            pass
        if patch_cm is not None:
            try:
                patch_cm.__exit__(None, None, None)
                log_fn("[*] 已恢复原 Turnstile 实现")
            except Exception:
                pass
        controller.running = False
        controller.finished_at = time.time()
        snap = controller.snapshot()
        log_fn(
            f"[*] 任务结束 success={snap['success']} fail={snap['fail']} "
            f"mode={snap['mode']}"
        )


def start_job_async(
    *,
    mode: str,
    count: int,
    controller: JobController,
    log_buffer: LogBuffer,
    ezsolver_overrides: Optional[dict] = None,
    concurrent: int = 1,
) -> bool:
    if controller.running:
        return False

    def _target():
        try:
            run_batch(
                mode=mode,
                count=count,
                controller=controller,
                log_buffer=log_buffer,
                ezsolver_overrides=ezsolver_overrides,
                concurrent=concurrent,
            )
        except Exception as exc:  # noqa: BLE001
            controller.running = False
            controller.last_error = str(exc)
            log_buffer.append(f"[!] 任务线程异常: {exc}")

    t = threading.Thread(target=_target, name="ezsolver-register-job", daemon=True)
    controller.thread = t
    t.start()
    return True
