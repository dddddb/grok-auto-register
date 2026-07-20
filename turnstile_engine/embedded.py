# -*- coding: utf-8 -*-
"""进程内 Turnstile 打码 for protocol registration.

Modes:
  - embedded: call solver.solve() in this process (no HTTP)
  - http:     POST external http://127.0.0.1:8191/solve
  - auto:     prefer healthy HTTP service, else embedded
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Callable, Optional

LogFn = Callable[[str], None]

_ENGINE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _ENGINE_DIR.parent
_DEFAULT_PROFILE = _PROJECT_ROOT / "data" / "turnstile_profiles"

# Cap concurrent Chrome instances when using embedded mode.
_MAX_WORKERS = max(1, min(int(os.environ.get("MAX_WORKERS", "2") or 2), 8))
_worker_sem = threading.Semaphore(_MAX_WORKERS)
_active = 0
_queued = 0
_lock = threading.Lock()


def _noop(_: str) -> None:
    return None


def _ensure_profile_env() -> None:
    """Isolate Chrome profiles under this project (avoid SingletonLock fights)."""
    if not os.environ.get("TS_PROFILE_DIR"):
        path = str(_DEFAULT_PROFILE)
        os.makedirs(path, exist_ok=True)
        os.environ["TS_PROFILE_DIR"] = path
    # Keep slot count aligned with our semaphore
    os.environ.setdefault("TS_PROFILE_SLOTS", str(_MAX_WORKERS))
    os.environ.setdefault("MAX_WORKERS", str(_MAX_WORKERS))


def embedded_available() -> tuple[bool, str]:
    try:
        import nodriver  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        return False, f"nodriver 未安装: {exc}"
    try:
        from . import solver as _s  # noqa: F401

        chrome = _s._find_chrome()
        return True, f"chrome={chrome}"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def health_embedded() -> dict:
    ok, detail = embedded_available()
    with _lock:
        active, queued = _active, _queued
    return {
        "ok": ok,
        "status": "ok" if ok else "unavailable",
        "mode": "embedded",
        "workers": _MAX_WORKERS,
        "active": active,
        "queued": queued,
        "detail": detail,
        "profile_dir": os.environ.get("TS_PROFILE_DIR") or str(_DEFAULT_PROFILE),
    }


def solve_embedded(
    sitekey: str,
    siteurl: str,
    timeout: float = 90,
    log: Optional[LogFn] = None,
    cancel_callback: Optional[Callable[[], bool]] = None,
) -> str:
    """Solve Turnstile in-process using vendored EzSolver + Chrome."""
    log = log or _noop
    sitekey = str(sitekey or "").strip()
    siteurl = str(siteurl or "").strip()
    if not sitekey or not siteurl:
        raise RuntimeError("sitekey 与 siteurl 不能为空")
    if cancel_callback and cancel_callback():
        raise RuntimeError("已取消")

    ok, detail = embedded_available()
    if not ok:
        raise RuntimeError(f"内置打码 不可用: {detail}")

    _ensure_profile_env()
    wait = max(15, int(timeout or 90))

    global _active, _queued
    with _lock:
        _queued += 1
        q, a = _queued, _active
    log(f"[内置打码] 排队中 sitekey={sitekey[:20]}... (active={a}/{_MAX_WORKERS} queued={q})")

    acquired = _worker_sem.acquire(timeout=wait + 120)
    with _lock:
        _queued = max(0, _queued - 1)
    if not acquired:
        raise RuntimeError("等待内置打码 worker 超时")
    if cancel_callback and cancel_callback():
        _worker_sem.release()
        raise RuntimeError("已取消")

    with _lock:
        _active += 1
        a = _active
    t0 = time.time()
    try:
        log(f"[内置打码] 开始求解 (active={a}/{_MAX_WORKERS}) timeout={wait}s")
        from .solver import solve as _solve

        token = _solve(sitekey, siteurl, timeout=wait)
        token = str(token or "").strip()
        if len(token) < 20:
            raise RuntimeError("内置打码返回 token 过短")
        elapsed = round(time.time() - t0, 2)
        log(f"[内置打码] 成功 token_len={len(token)} elapsed={elapsed}s")
        return token
    except Exception as exc:  # noqa: BLE001
        elapsed = round(time.time() - t0, 2)
        msg = str(exc)
        # Friendly Chinese wrap for common Chrome connect failures
        if "Failed to connect to browser" in msg or "Failed to start/connect Chrome" in msg:
            raise RuntimeError(
                f"内置打码启动 Chrome 失败（{elapsed}s）: {msg}\n"
                "建议: 1) 确认已安装 Google Chrome  2) 关闭残留 ts_profile/Chrome  "
                "3) 删除 data/turnstile_profiles 下 Singleton* 后重试  "
                "4) 或设置环境变量 CHROME_PATH 指向 chrome.exe"
            ) from exc
        raise RuntimeError(f"内置打码失败（{elapsed}s）: {msg}") from exc
    finally:
        with _lock:
            _active = max(0, _active - 1)
        _worker_sem.release()
