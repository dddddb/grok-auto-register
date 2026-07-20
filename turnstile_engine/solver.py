import asyncio
import ctypes
import json
import os
import platform
import random
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

"""
MADE BY ISMOILOFF. GOOD LUCK HAVE FUN, THIS IS JUST PROJECT, USE IT ON UR OWN RISKS!

"""
import nodriver as uc
from nodriver import cdp


def _find_chrome() -> str:
    if os.environ.get("CHROME_PATH"):
        return os.environ["CHROME_PATH"]

    if platform.system() == "Windows":
        candidates = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
        ]
    else:
        candidates = [
            "/usr/bin/google-chrome-stable",
            "/usr/bin/google-chrome",
            "/usr/bin/chromium-browser",
            "/usr/bin/chromium",
        ]

    for path in candidates:
        if os.path.isfile(path):
            return path

    raise FileNotFoundError(
        "Chrome not found in default locations. "
        "Set the CHROME_PATH environment variable to your Chrome executable."
    )


def _profile_root() -> str:
    if os.environ.get("TS_PROFILE_DIR"):
        return os.environ["TS_PROFILE_DIR"]
    if platform.system() == "Windows":
        base = os.environ.get("TEMP") or os.environ.get("TMP") or r"C:\Temp"
        return os.path.join(base, "ts_profile")
    return "/tmp/ts_profile"


# Concurrent Chrome instances cannot share one user-data-dir (SingletonLock).
# Allocate slot dirs: <root>/slot_0 .. slot_N
_profile_slot_lock = threading.Lock()
_profile_slots_busy: set = set()


def _acquire_profile_dir() -> str:
    root = _profile_root()
    os.makedirs(root, exist_ok=True)
    max_slots = int(os.environ.get("MAX_WORKERS", os.environ.get("TS_PROFILE_SLOTS", "4")))
    max_slots = max(1, min(max_slots, 16))

    with _profile_slot_lock:
        for i in range(max_slots):
            if i not in _profile_slots_busy:
                _profile_slots_busy.add(i)
                path = os.path.join(root, f"slot_{i}")
                os.makedirs(path, exist_ok=True)
                print(f"[solver] profile slot={i} path={path}")
                return path
        # Fallback unique dir if all busy (should be rare with service semaphore)
        import uuid
        path = os.path.join(root, f"slot_tmp_{uuid.uuid4().hex[:8]}")
        os.makedirs(path, exist_ok=True)
        print(f"[solver] profile temporary path={path}")
        return path


def _release_profile_dir(profile_dir: str) -> None:
    name = os.path.basename(profile_dir.rstrip("/\\"))
    if name.startswith("slot_") and name[5:].isdigit():
        idx = int(name[5:])
        with _profile_slot_lock:
            _profile_slots_busy.discard(idx)


def _get_profile_dir() -> str:
    """Back-compat: root profile path (not slot). Prefer _acquire_profile_dir()."""
    return _profile_root()


def _clear_profile_singleton_locks(profile_dir: str) -> None:
    """Remove stale Chrome singleton files that block a new instance from starting."""
    for name in (
        "SingletonLock",
        "SingletonCookie",
        "SingletonSocket",
        "lockfile",
    ):
        p = os.path.join(profile_dir, name)
        try:
            if os.path.isfile(p) or os.path.islink(p):
                os.remove(p)
                print(f"[solver] removed stale {name}")
        except Exception as exc:
            print(f"[solver] warn: could not remove {name}: {exc}")


def _hide_window_enabled() -> bool:
    # default on; set TS_HIDE_WINDOW=0 to show Chrome while solving
    v = (os.environ.get("TS_HIDE_WINDOW") or "1").strip().lower()
    return v not in ("0", "false", "no", "off")


def _browser_launch_args() -> List[str]:
    """Flags that reduce restore bubbles / first-run UI that steal focus."""
    args = [
        "--disable-session-crashed-bubble",
        "--hide-crash-restore-bubble",
        "--disable-infobars",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-features=InfiniteSessionRestore,TranslateUI",
        "--disable-restore-session-state",
        "--disable-background-networking",
        "--disable-component-update",
        "--password-store=basic",
        "--use-mock-keychain",
    ]
    if _hide_window_enabled():
        # keep a real window (not headless) but park it off-screen
        args.extend(
            [
                "--window-size=900,700",
                "--window-position=-32000,-32000",
            ]
        )
    else:
        args.extend(["--start-maximized", "--window-position=0,0"])
    return args


def _prepare_chrome_profile(profile_dir: str) -> None:
    """
    Chrome shows "Restore pages? / Chrome didn't shut down correctly" when the
    previous session was killed (browser.stop / kill). That bubble is NOT in the
    page DOM and blocks Turnstile clicks.

    Clear crash markers and mark the last exit as clean before every launch.
    """
    try:
        os.makedirs(profile_dir, exist_ok=True)
    except Exception:
        return

    default_dir = os.path.join(profile_dir, "Default")
    try:
        os.makedirs(default_dir, exist_ok=True)
    except Exception:
        pass

    # Preferences: exit_type Normal + no session restore on startup
    prefs_path = os.path.join(default_dir, "Preferences")
    prefs: Dict[str, Any] = {}
    if os.path.isfile(prefs_path):
        try:
            with open(prefs_path, "r", encoding="utf-8") as f:
                prefs = json.load(f)
            if not isinstance(prefs, dict):
                prefs = {}
        except Exception:
            prefs = {}

    profile = prefs.get("profile")
    if not isinstance(profile, dict):
        profile = {}
    profile["exit_type"] = "Normal"
    profile["exited_cleanly"] = True
    prefs["profile"] = profile

    session = prefs.get("session")
    if not isinstance(session, dict):
        session = {}
    # 5 = Open New Tab page; avoid restoring crashed tabs
    session["restore_on_startup"] = 5
    session["startup_urls"] = []
    prefs["session"] = session

    browser = prefs.get("browser")
    if not isinstance(browser, dict):
        browser = {}
    browser["has_seen_welcome_page"] = True
    browser["should_reset_check_default_browser"] = False
    prefs["browser"] = browser

    try:
        with open(prefs_path, "w", encoding="utf-8") as f:
            json.dump(prefs, f, ensure_ascii=False, separators=(",", ":"))
    except Exception as exc:
        print(f"[solver] warn: could not rewrite Preferences: {exc}")

    # Local State sometimes stores unclean exit too
    local_state_path = os.path.join(profile_dir, "Local State")
    if os.path.isfile(local_state_path):
        try:
            with open(local_state_path, "r", encoding="utf-8") as f:
                local_state = json.load(f)
            if isinstance(local_state, dict):
                profile_ls = local_state.get("profile")
                if not isinstance(profile_ls, dict):
                    profile_ls = {}
                profile_ls["exit_type"] = "Normal"
                profile_ls["exited_cleanly"] = True
                local_state["profile"] = profile_ls
                with open(local_state_path, "w", encoding="utf-8") as f:
                    json.dump(local_state, f, ensure_ascii=False, separators=(",", ":"))
        except Exception:
            pass

    # Drop session files that trigger restore UI
    for name in (
        "Current Session",
        "Current Tabs",
        "Last Session",
        "Last Tabs",
        "Sessions",
    ):
        p = os.path.join(default_dir, name)
        try:
            if os.path.isfile(p):
                os.remove(p)
            elif os.path.isdir(p):
                import shutil
                shutil.rmtree(p, ignore_errors=True)
        except Exception:
            pass

    # First Run marker (avoid first-run dialogs)
    try:
        open(os.path.join(profile_dir, "First Run"), "a", encoding="utf-8").close()
    except Exception:
        pass



def _start_xvfb_if_needed() -> Optional[subprocess.Popen]:
    if platform.system() != "Linux":
        return None
    if os.environ.get("DISPLAY"):
        return None
    proc = subprocess.Popen(
        ["Xvfb", ":99", "-screen", "0", "1280x900x24"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.environ["DISPLAY"] = ":99"
    time.sleep(0.5)
    return proc


def _now() -> float:
    return time.monotonic()


def _remaining(deadline: float) -> float:
    return max(0.0, deadline - _now())


async def _sleep_until(deadline: float, seconds: float) -> bool:
    left = _remaining(deadline)
    if left <= 0:
        return False
    await asyncio.sleep(min(seconds, left))
    return _remaining(deadline) > 0


def _checkbox_score(w: float, h: float) -> float:
    target_w, target_h = 300.0, 65.0
    if w < 20 or h < 20:
        return -1.0
    size_penalty = 0.0
    if h > 120:
        size_penalty += (h - 120) * 2.0
    if w > 400:
        size_penalty += (w - 400) * 0.5
    dist = abs(w - target_w) + abs(h - target_h) * 2.0
    return 1000.0 - dist - size_penalty


def _pick_best_rect(items: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not items:
        return None
    best = None
    best_score = -1e18
    for it in items:
        sc = _checkbox_score(float(it["w"]), float(it["h"]))
        if sc > best_score:
            best_score = sc
            best = it
    return best


def _quad_to_rect(quad) -> Optional[Dict[str, float]]:
    try:
        xs = [float(quad[i]) for i in range(0, 8, 2)]
        ys = [float(quad[i]) for i in range(1, 8, 2)]
    except Exception:
        return None
    x1, x2 = min(xs), max(xs)
    y1, y2 = min(ys), max(ys)
    w, h = x2 - x1, y2 - y1
    if w < 10 or h < 10:
        return None
    return {"x": x1, "y": y1, "w": w, "h": h}


# Only report REAL iframes (never empty #_ts_box containers).

# Solver-owned Chrome PIDs only. Never touch Edge / user's normal Chrome.
_tls_solver = threading.local()


def _solver_pids() -> set:
    pids = getattr(_tls_solver, "pids", None)
    if pids is None:
        pids = set()
        _tls_solver.pids = pids
    return pids


def _register_solver_browser(browser) -> Optional[int]:
    pid = getattr(browser, "_process_pid", None)
    if not pid:
        proc = getattr(browser, "_process", None)
        pid = getattr(proc, "pid", None) if proc is not None else None
    if pid:
        _solver_pids().add(int(pid))
        print(f"[solver] registered Chrome pid={pid}")
    return int(pid) if pid else None


def _unregister_solver_browser(browser) -> None:
    pid = getattr(browser, "_process_pid", None)
    if not pid:
        proc = getattr(browser, "_process", None)
        pid = getattr(proc, "pid", None) if proc is not None else None
    if pid:
        _solver_pids().discard(int(pid))


def _windows_enum_chrome_hwnds(pids: Optional[set] = None) -> List[int]:
    """Top-level windows for solver Chrome PIDs only (never Edge/user Chrome)."""
    if platform.system() != "Windows":
        return []
    if pids is None:
        pids = set(_solver_pids())
    if not pids:
        # refuse to touch any Chromium window without a known solver PID
        return []
    user32 = ctypes.windll.user32
    hwnds: List[int] = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def _enum(hwnd, _lparam):
        if not user32.IsWindowVisible(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        title = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, title, length + 1)
        cls = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, cls, 256)
        # Chrome_WidgetWin_1 is shared by Chrome AND Edge.
        if cls.value != "Chrome_WidgetWin_1" or not title.value:
            return True
        # hard-skip Edge by title (belt even if PID filter fails)
        tlow = title.value.lower()
        if "microsoft" in tlow and "edge" in tlow:
            return True
        if title.value.endswith("— Microsoft​ Edge") or "Microsoft Edge" in title.value:
            return True
        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if int(pid.value) not in pids:
            return True
        hwnds.append(int(hwnd))
        return True

    user32.EnumWindows(_enum, 0)
    return hwnds


def _windows_force_foreground(hwnd: int, park_offscreen: bool = False) -> bool:
    """
    Pull Chrome to the foreground so Turnstile accepts input.

    Background Python processes are often blocked from SetForegroundWindow.
    Use minimize/restore + Alt key + AttachThreadInput workarounds.
    When park_offscreen=True (hide mode), restore off-screen so the user
    barely sees a flash; CDP/OS clicks still hit a real window.
    """
    if platform.system() != "Windows" or not hwnd:
        return False
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    try:
        SW_MINIMIZE = 6
        SW_RESTORE = 9
        SW_SHOW = 5

        # Unlock foreground restriction when possible
        try:
            user32.AllowSetForegroundWindow(-1)  # ASFW_ANY
        except Exception:
            pass
        try:
            user32.LockSetForegroundWindow(2)  # LSFW_UNLOCK
        except Exception:
            pass

        # Minimize then restore — strongest reliable way to steal focus on Win10/11
        user32.ShowWindow(hwnd, SW_MINIMIZE)
        time.sleep(0.08)
        user32.ShowWindow(hwnd, SW_RESTORE)
        time.sleep(0.05)
        user32.ShowWindow(hwnd, SW_SHOW)

        if park_offscreen:
            # keep window real but not on the visible desktop
            SWP_NOSIZE = 0x0001
            SWP_NOZORDER = 0x0004
            SWP_SHOWWINDOW = 0x0040
            user32.SetWindowPos(
                hwnd, 0, -32000, -32000, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_SHOWWINDOW
            )

        foreground = user32.GetForegroundWindow()
        fg_tid = user32.GetWindowThreadProcessId(foreground, None) if foreground else 0
        cur_tid = kernel32.GetCurrentThreadId()
        target_tid = user32.GetWindowThreadProcessId(hwnd, None)

        attached = []
        for tid in (fg_tid, target_tid):
            if tid and tid != cur_tid:
                try:
                    if user32.AttachThreadInput(cur_tid, tid, True):
                        attached.append(tid)
                except Exception:
                    pass

        # Alt key trick: processes that press a key may set foreground
        VK_MENU = 0x12
        KEYEVENTF_KEYUP = 0x0002
        user32.keybd_event(VK_MENU, 0, 0, 0)
        try:
            user32.BringWindowToTop(hwnd)
            try:
                user32.SwitchToThisWindow(hwnd, True)
            except Exception:
                pass
            user32.SetForegroundWindow(hwnd)
            user32.SetActiveWindow(hwnd)
            user32.BringWindowToTop(hwnd)
        finally:
            user32.keybd_event(VK_MENU, 0, KEYEVENTF_KEYUP, 0)

        # TOPMOST flash then clear — forces z-order above other windows
        HWND_TOPMOST = -1
        HWND_NOTOPMOST = -2
        SWP_NOMOVE = 0x0002
        SWP_NOSIZE = 0x0001
        SWP_SHOWWINDOW = 0x0040
        if not park_offscreen:
            user32.SetWindowPos(
                hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW
            )
            time.sleep(0.05)
            user32.SetWindowPos(
                hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW
            )
        user32.SetForegroundWindow(hwnd)

        for tid in attached:
            try:
                user32.AttachThreadInput(cur_tid, tid, False)
            except Exception:
                pass

        fg = user32.GetForegroundWindow()
        ok = fg == hwnd
        print(f"[solver] foreground hwnd={hwnd} ok={ok} actual={fg} park={park_offscreen}")
        return ok
    except Exception as exc:
        print(f"[solver] warn: foreground failed: {exc}")
        return False


def _windows_park_chrome() -> bool:
    """Move Chrome off-screen (keep WS_VISIBLE so CDP clicks still work)."""
    if platform.system() != "Windows" or not _hide_window_enabled():
        return False
    user32 = ctypes.windll.user32
    SWP_NOSIZE = 0x0001
    SWP_NOZORDER = 0x0004
    SWP_NOACTIVATE = 0x0010
    hwnds = _windows_enum_chrome_hwnds()
    if not hwnds:
        return False
    ok = False
    for hwnd in hwnds:
        try:
            user32.SetWindowPos(
                hwnd, 0, -32000, -32000, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE
            )
            ok = True
        except Exception:
            pass
    if ok:
        print(f"[solver] parked Chrome off-screen n={len(hwnds)}")
    return ok


def _windows_unpark_chrome(x: int = 40, y: int = 40) -> bool:
    """Briefly place Chrome on-screen for real OS mouse clicks."""
    if platform.system() != "Windows":
        return False
    user32 = ctypes.windll.user32
    SWP_NOZORDER = 0x0004
    SWP_SHOWWINDOW = 0x0040
    hwnds = _windows_enum_chrome_hwnds()
    if not hwnds:
        return False
    ok = False
    for hwnd in hwnds:
        try:
            user32.SetWindowPos(hwnd, 0, int(x), int(y), 900, 700, SWP_NOZORDER | SWP_SHOWWINDOW)
            ok = True
        except Exception:
            pass
    if ok:
        print(f"[solver] unparked Chrome to ({x},{y}) for OS click")
    return ok


def _windows_focus_chrome(
    prefer_substrings: Optional[List[str]] = None,
    park: Optional[bool] = None,
) -> bool:
    hwnds = _windows_enum_chrome_hwnds()
    if not hwnds:
        print("[solver] warn: no Chrome window found to focus")
        return False

    user32 = ctypes.windll.user32
    prefer_substrings = prefer_substrings or [
        "x.ai", "Grok", "grok", "accounts.x.ai", "Cloudflare", "请验证"
    ]
    if park is None:
        park = _hide_window_enabled()

    def title_of(hwnd: int) -> str:
        n = user32.GetWindowTextLengthW(hwnd)
        buf = ctypes.create_unicode_buffer(n + 1)
        user32.GetWindowTextW(hwnd, buf, n + 1)
        return buf.value or ""

    ranked: List[tuple] = []
    for hwnd in hwnds:
        title = title_of(hwnd)
        score = 0
        low = title.lower()
        for s in prefer_substrings:
            if s.lower() in low:
                score += 10
        # Untitled / new tab less preferred
        if not title or title == "New Tab" or "chrome://" in low:
            score -= 5
        ranked.append((score, hwnd, title))
    ranked.sort(key=lambda t: (t[0], t[1]), reverse=True)

    for score, hwnd, title in ranked:
        print(f"[solver] focusing Chrome hwnd={hwnd} score={score} title={title[:60]!r}")
        if _windows_force_foreground(hwnd, park_offscreen=park):
            return True
    return _windows_force_foreground(ranked[0][1], park_offscreen=park)


def _windows_os_click(screen_x: int, screen_y: int) -> None:
    """Physical mouse click via SendInput — works when CDP clicks are ignored."""
    user32 = ctypes.windll.user32
    try:
        user32.SetProcessDPIAware()
    except Exception:
        pass
    user32.SetCursorPos(int(screen_x), int(screen_y))
    time.sleep(0.04)

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [
            ("dx", ctypes.c_long),
            ("dy", ctypes.c_long),
            ("mouseData", ctypes.c_ulong),
            ("dwFlags", ctypes.c_ulong),
            ("time", ctypes.c_ulong),
            ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong)),
        ]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", ctypes.c_ulong), ("mi", MOUSEINPUT)]

    INPUT_MOUSE = 0
    MOUSEEVENTF_LEFTDOWN = 0x0002
    MOUSEEVENTF_LEFTUP = 0x0004
    extra = ctypes.c_ulong(0)

    def send(flags: int) -> None:
        inp = INPUT()
        inp.type = INPUT_MOUSE
        inp.mi = MOUSEINPUT(0, 0, 0, flags, 0, ctypes.pointer(extra))
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))

    send(MOUSEEVENTF_LEFTDOWN)
    time.sleep(random.uniform(0.045, 0.09))
    send(MOUSEEVENTF_LEFTUP)


async def _js_viewport_screen_origin(page) -> Optional[Dict[str, float]]:
    """
    Map CSS viewport (0,0) to screen coordinates using window.screenX/Y.
    More accurate than guessing toolbar height via Win32.
    """
    raw = await page.evaluate(
        """
        JSON.stringify((() => {
            const sx = window.screenX ?? window.screenLeft ?? 0;
            const sy = window.screenY ?? window.screenTop ?? 0;
            const ow = window.outerWidth || 0;
            const oh = window.outerHeight || 0;
            const iw = window.innerWidth || 0;
            const ih = window.innerHeight || 0;
            const dpr = window.devicePixelRatio || 1;
            // Side border (left/right roughly equal)
            const borderX = Math.max(0, (ow - iw) / 2);
            // Top chrome = outer - inner - bottom border (~borderX)
            const chromeY = Math.max(0, oh - ih - borderX);
            return {
                originX: sx + borderX,
                originY: sy + chromeY,
                dpr, sx, sy, ow, oh, iw, ih, borderX, chromeY
            };
        })())
        """
    )
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    return data



_JS_FIND_IFRAMES = r"""
JSON.stringify((() => {
  const out = [];
  const seen = new Set();

  function pushIframe(el, how) {
    if (!el || el.tagName !== 'IFRAME' || seen.has(el)) return;
    const r = el.getBoundingClientRect();
    if (r.width < 15 || r.height < 15) return;
    if (r.bottom < -40 || r.right < -40 || r.top > innerHeight + 40 || r.left > innerWidth + 40) return;
    seen.add(el);
    const src = (el.src || el.getAttribute('src') || '');
    out.push({
      how,
      x: r.x, y: r.y, w: r.width, h: r.height,
      src: String(src).slice(0, 160),
      name: String(el.getAttribute('name') || '').slice(0, 80),
      title: String(el.getAttribute('title') || '').slice(0, 100)
    });
  }

  function looksCf(el) {
    const src = (el.src || el.getAttribute('src') || '').toLowerCase();
    const name = (el.getAttribute('name') || '').toLowerCase();
    const title = (el.getAttribute('title') || '').toLowerCase();
    if (src.includes('challenges.cloudflare.com') || src.includes('turnstile')) return true;
    if (src.includes('cdn-cgi/challenge-platform')) return true;
    if (name.startsWith('cf-') || name.includes('turnstile')) return true;
    if (title.includes('cloudflare') || title.includes('turnstile') || title.includes('security challenge')) return true;
    if (el.closest && el.closest('.cf-turnstile, [data-sitekey], #_ts_box')) return true;
    return false;
  }

  function walk(root, depth) {
    if (!root || depth > 14) return;
    let list;
    try { list = root.querySelectorAll('iframe'); } catch (e) { return; }
    for (const el of list) {
      if (looksCf(el)) pushIframe(el, 'iframe');
    }
    let all;
    try { all = root.querySelectorAll('*'); } catch (e) { return; }
    for (const el of all) {
      if (el.shadowRoot) walk(el.shadowRoot, depth + 1);
    }
  }

  walk(document, 0);

  // Also dump a short summary of ALL iframes for diagnostics (first 12).
  const allInfo = [];
  try {
    document.querySelectorAll('iframe').forEach((el, idx) => {
      if (idx > 11) return;
      const r = el.getBoundingClientRect();
      allInfo.push({
        src: String(el.src || el.getAttribute('src') || '').slice(0, 100),
        name: String(el.getAttribute('name') || '').slice(0, 40),
        title: String(el.getAttribute('title') || '').slice(0, 50),
        w: Math.round(r.width), h: Math.round(r.height),
        x: Math.round(r.x), y: Math.round(r.y)
      });
    });
  } catch (e) {}

  return { matches: out, allIframes: allInfo };
})())
"""


async def _solve(sitekey: str, siteurl: str, timeout: int) -> str:
    if timeout < 10:
        timeout = 10

    deadline = _now() + float(timeout)
    browser = None
    token: Optional[str] = None
    stage = "start"
    profile_dir: Optional[str] = None

    try:
        stage = "browser_start"
        print(
            f"[solver] start sitekey={sitekey[:18]}... url={siteurl} timeout={timeout}s "
            f"hide_window={_hide_window_enabled()}"
        )
        profile_dir = _acquire_profile_dir()
        last_start_err: Optional[BaseException] = None
        browser = None
        for attempt in range(1, 4):
            if _remaining(deadline) < 5:
                break
            try:
                _clear_profile_singleton_locks(profile_dir)
                _prepare_chrome_profile(profile_dir)
                start_budget = max(12.0, min(30.0, _remaining(deadline) * 0.4))
                print(f"[solver] launching Chrome attempt={attempt} budget={start_budget:.1f}s")
                browser = await asyncio.wait_for(
                    uc.start(
                        browser_executable_path=_find_chrome(),
                        headless=False,
                        user_data_dir=profile_dir,
                        browser_args=_browser_launch_args(),
                        sandbox=False,
                    ),
                    timeout=start_budget,
                )
                _register_solver_browser(browser)
                last_start_err = None
                break
            except Exception as exc:
                last_start_err = exc
                print(f"[solver] Chrome start failed attempt={attempt}: {exc}")
                browser = None
                _clear_profile_singleton_locks(profile_dir)
                await asyncio.sleep(0.8 * attempt)

        if browser is None:
            hint = (
                "Failed to start/connect Chrome. Common causes: "
                "(1) another Chrome still using the same profile (SingletonLock); "
                "(2) Chrome crashed on startup; "
                "(3) CHROME_PATH wrong; "
                "(4) previous solver instance not exited. "
                "Try closing all ts_profile Chrome windows, delete %TEMP%\\ts_profile\\slot_*\\Singleton*, then retry."
            )
            raise RuntimeError(f"{hint} Last error: {last_start_err}")

        if _remaining(deadline) <= 0:
            raise TimeoutError(
                f"Turnstile token not obtained within {timeout}s (browser start)"
            )

        # Turnstile / CF often ignore synthetic clicks until the real Chrome
        # window is foreground. Taskbar icon alone is not enough.
        # Hide mode: still focus, but park off-screen so user barely sees a flash.
        if platform.system() == "Windows":
            await asyncio.sleep(0.4)
            _windows_focus_chrome()
            _windows_park_chrome()

        stage = "page_open"
        nav_budget = max(8.0, min(25.0, _remaining(deadline) * 0.4))
        print(f"[solver] opening page (budget {nav_budget:.1f}s)")
        page = await asyncio.wait_for(browser.get(siteurl), timeout=nav_budget)

        try:
            await page.evaluate("window.focus()")
        except Exception:
            pass

        # Let SPA hydrate; native Turnstile may appear without our inject.
        await _sleep_until(deadline, random.uniform(2.0, 3.0))
        if _remaining(deadline) <= 0:
            raise TimeoutError(
                f"Turnstile token not obtained within {timeout}s (after navigation)"
            )

        sk = (
            sitekey.replace("\\", "\\\\")
            .replace("'", "\\'")
            .replace("\n", "")
            .replace("\r", "")
        )

        async def get_token() -> Optional[str]:
            raw = await page.evaluate(
                """
                (() => {
                    const ok = (t) => t && String(t).length > 20;
                    if (ok(window._tsToken)) return String(window._tsToken);

                    try {
                        if (window.turnstile && window.turnstile.getResponse) {
                            if (window._tsWidgetId != null) {
                                const t1 = turnstile.getResponse(window._tsWidgetId);
                                if (ok(t1)) { window._tsToken = t1; return String(t1); }
                            }
                            try {
                                const t2 = turnstile.getResponse();
                                if (ok(t2)) { window._tsToken = t2; return String(t2); }
                            } catch (e) {}
                            try {
                                const t3 = turnstile.getResponse('');
                                if (ok(t3)) { window._tsToken = t3; return String(t3); }
                            } catch (e) {}
                        }
                    } catch (e) {}

                    const nodes = document.querySelectorAll(
                        '[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"], input[name="cf-turnstile-response"]'
                    );
                    for (const inp of nodes) {
                        if (inp && ok(inp.value)) {
                            window._tsToken = inp.value;
                            return String(inp.value);
                        }
                    }
                    return null;
                })()
                """
            )
            if raw and isinstance(raw, str) and len(raw) > 20:
                return raw
            return None

        async def dismiss_blockers():
            """Close cookie banners that steal clicks (Chrome restore UI is not DOM)."""
            try:
                await page.evaluate(
                    """
                    (() => {
                        const labels = [
                            '全部拒绝', '接受所有 Cookie', 'Accept all', 'Reject all',
                            'Reject All', 'Accept All', '同意', 'Accept', 'Got it', 'OK'
                        ];
                        for (const b of document.querySelectorAll('button, [role="button"], a')) {
                            const t = (b.innerText || b.textContent || '').trim();
                            if (!t) continue;
                            for (const lab of labels) {
                                if (t === lab || t.includes(lab)) {
                                    try { b.click(); } catch (e) {}
                                    break;
                                }
                            }
                        }
                        return true;
                    })()
                    """
                )
            except Exception:
                pass

        async def get_debug() -> dict:
            raw = await page.evaluate(
                """
                JSON.stringify((() => {
                    const box = document.getElementById('_ts_box');
                    let boxIframes = 0;
                    if (box) boxIframes = box.querySelectorAll('iframe').length;
                    return {
                        href: location.href,
                        title: document.title || '',
                        hasTurnstile: !!window.turnstile,
                        canRender: !!(window.turnstile && window.turnstile.render),
                        tsError: window._tsError || null,
                        tsRendered: !!window._tsRendered,
                        tsWidgetId: window._tsWidgetId || null,
                        box: !!box,
                        boxIframes: boxIframes,
                        responseFields: document.querySelectorAll('[name="cf-turnstile-response"]').length,
                        iframeTotal: document.querySelectorAll('iframe').length,
                        dpr: window.devicePixelRatio || 1
                    };
                })())
                """
            )
            try:
                return json.loads(raw) if raw else {}
            except Exception:
                return {}

        async def scan_js() -> Dict[str, Any]:
            raw = await page.evaluate(_JS_FIND_IFRAMES)
            if not raw or raw == "null":
                return {"matches": [], "allIframes": []}
            try:
                data = json.loads(raw)
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
            return {"matches": [], "allIframes": []}

        async def scan_cdp(verbose: bool = False) -> List[Dict[str, Any]]:
            found: List[Dict[str, Any]] = []
            try:
                tree = await page.send(cdp.page.get_frame_tree())
            except Exception as exc:
                print(f"[solver] get_frame_tree failed: {exc}")
                return found

            frames = []

            def walk(node):
                if not node:
                    return
                frames.append(node.frame)
                for ch in node.child_frames or []:
                    walk(ch)

            walk(tree)

            if verbose:
                print(f"[solver] CDP frames total={len(frames)}")
                for fr in frames[:15]:
                    print(
                        f"[solver]   frame name={getattr(fr, 'name', None)!r} "
                        f"url={(getattr(fr, 'url', '') or '')[:100]!r}"
                    )

            for fr in frames:
                url = (getattr(fr, "url", None) or "") + (getattr(fr, "url_fragment", None) or "")
                name = getattr(fr, "name", None) or ""
                u = url.lower()
                n = str(name).lower()
                parent = getattr(fr, "parent_id", None)

                is_cf = (
                    "challenges.cloudflare.com" in u
                    or "turnstile" in u
                    or "cdn-cgi/challenge-platform" in u
                    or n.startswith("cf-")
                    or "turnstile" in n
                )
                # Child about:blank under main page sometimes hosts widget before nav
                if not is_cf:
                    continue
                if parent is None and "challenges.cloudflare.com" not in u:
                    continue

                try:
                    owner = await page.send(cdp.dom.get_frame_owner(fr.id_))
                    backend_id = owner[0] if isinstance(owner, tuple) else owner
                    model = await page.send(
                        cdp.dom.get_box_model(backend_node_id=backend_id)
                    )
                    rect = _quad_to_rect(model.border) or _quad_to_rect(model.content)
                    if not rect:
                        continue
                    item = {
                        "x": rect["x"],
                        "y": rect["y"],
                        "w": rect["w"],
                        "h": rect["h"],
                        "how": "cdp-frame",
                        "src": url[:160],
                        "name": str(name)[:80],
                    }
                    found.append(item)
                    print(
                        f"[solver] CDP cf-frame {item['w']:.0f}x{item['h']:.0f} "
                        f"@ ({item['x']:.0f},{item['y']:.0f}) url={url[:80]!r}"
                    )
                except Exception as exc:
                    if verbose:
                        print(f"[solver] CDP box failed url={url[:60]!r}: {exc}")
            return found

        async def get_widget_container_rect() -> Optional[Dict[str, Any]]:
            """
            Turnstile often puts the real iframe in a CLOSED shadow root.
            querySelector cannot see it, but the host widget div is visible and clickable.
            """
            raw = await page.evaluate(
                """
                JSON.stringify((() => {
                    const cands = [];
                    const push = (el, how) => {
                        if (!el) return;
                        const r = el.getBoundingClientRect();
                        if (r.width < 50 || r.height < 40) return;
                        if (r.bottom < 0 || r.right < 0 || r.top > innerHeight || r.left > innerWidth) return;
                        cands.push({
                            how,
                            x: r.x, y: r.y, w: r.width, h: r.height,
                            id: el.id || '',
                            src: ''
                        });
                    };

                    // Host nodes created by turnstile.render (id like cf-chl-widget-xxxxx)
                    document.querySelectorAll('[id^="cf-chl-widget"]').forEach(el => push(el, 'cf-chl-widget'));
                    push(document.getElementById('_ts_box'), 'ts_box');
                    document.querySelectorAll('.cf-turnstile, [data-sitekey]').forEach(el => push(el, 'cf-turnstile'));

                    // Parent of the response field (almost always the widget host)
                    const inp = document.querySelector('[name="cf-turnstile-response"]');
                    if (inp) {
                        push(inp.parentElement, 'response-parent');
                        if (inp.parentElement) push(inp.parentElement.parentElement, 'response-grandparent');
                    }

                    // Prefer checkbox-like sizes
                    cands.sort((a, b) => {
                        const score = (c) => {
                            const tw = 300, th = 65;
                            return -(Math.abs(c.w - tw) + Math.abs(c.h - th) * 2);
                        };
                        return score(b) - score(a);
                    });
                    return cands[0] || null;
                })())
                """
            )
            if not raw or raw == "null":
                return None
            try:
                data = json.loads(raw)
            except Exception:
                return None
            if not data:
                return None
            return {
                "x": float(data["x"]),
                "y": float(data["y"]),
                "w": float(data["w"]),
                "h": float(data["h"]),
                "how": data.get("how") or "container",
                "src": data.get("id") or "",
            }

        async def get_about_blank_frame_rect(verbose: bool = False) -> Optional[Dict[str, Any]]:
            """Child about:blank frames are often the Turnstile iframe before/without exposing src."""
            try:
                tree = await page.send(cdp.page.get_frame_tree())
            except Exception:
                return None
            frames = []

            def walk(node):
                if not node:
                    return
                frames.append(node.frame)
                for ch in node.child_frames or []:
                    walk(ch)

            walk(tree)
            candidates = []
            for fr in frames:
                if getattr(fr, "parent_id", None) is None:
                    continue
                url = (getattr(fr, "url", None) or "").lower()
                # turnstile challenge frames OR opaque about:blank children
                if not (
                    "challenges.cloudflare.com" in url
                    or "turnstile" in url
                    or "cdn-cgi/challenge-platform" in url
                    or url in ("about:blank", "about:srcdoc", "")
                ):
                    continue
                try:
                    owner = await page.send(cdp.dom.get_frame_owner(fr.id_))
                    backend_id = owner[0] if isinstance(owner, tuple) else owner
                    model = await page.send(cdp.dom.get_box_model(backend_node_id=backend_id))
                    rect = _quad_to_rect(model.border) or _quad_to_rect(model.content)
                    if not rect:
                        continue
                    # Ignore tiny frames
                    if rect["w"] < 40 or rect["h"] < 30:
                        continue
                    item = {
                        "x": rect["x"], "y": rect["y"], "w": rect["w"], "h": rect["h"],
                        "how": "cdp-child-frame",
                        "src": (getattr(fr, "url", None) or "")[:120],
                    }
                    candidates.append(item)
                    if verbose:
                        print(
                            f"[solver] child-frame {item['w']:.0f}x{item['h']:.0f} "
                            f"@ ({item['x']:.0f},{item['y']:.0f}) url={item['src']!r}"
                        )
                except Exception as exc:
                    # about:blank owners often have no layout yet; not fatal.
                    if verbose and "Could not compute box model" not in str(exc):
                        print(f"[solver] child-frame box failed: {exc}")
            return _pick_best_rect(candidates)

        async def get_click_target(verbose: bool = False) -> Optional[Dict[str, Any]]:
            """Prefer real iframe; fall back to widget host / about:blank child frame."""
            js = await scan_js()
            matches = js.get("matches") or []
            best = _pick_best_rect(matches)
            if best:
                return {
                    "x": float(best["x"]),
                    "y": float(best["y"]),
                    "w": float(best["w"]),
                    "h": float(best["h"]),
                    "how": best.get("how") or "iframe",
                    "src": best.get("src") or "",
                }

            cdp_items = await scan_cdp(verbose=verbose)
            best = _pick_best_rect(cdp_items)
            if best:
                return {
                    "x": float(best["x"]),
                    "y": float(best["y"]),
                    "w": float(best["w"]),
                    "h": float(best["h"]),
                    "how": best.get("how") or "cdp-frame",
                    "src": best.get("src") or "",
                }

            blank = await get_about_blank_frame_rect(verbose=verbose)
            if blank:
                return blank

            host = await get_widget_container_rect()
            if host:
                if verbose:
                    print(
                        f"[solver] using widget host how={host.get('how')} "
                        f"{host['w']:.0f}x{host['h']:.0f} @ ({host['x']:.0f},{host['y']:.0f}) "
                        f"id={host.get('src')!r}"
                    )
                return host

            if verbose:
                print(f"[solver] no click target yet; allIframes={js.get('allIframes')}")
            return None

        # Back-compat alias used by older call sites in this file
        async def get_cf_iframe_rect(verbose: bool = False) -> Optional[Dict[str, Any]]:
            return await get_click_target(verbose=verbose)

        async def inject_or_rerender(force: bool = False) -> str:
            return await page.evaluate(
                f"""
                (() => {{
                    window._tsToken = window._tsToken || null;
                    window._tsError = null;

                    let box = document.getElementById('_ts_box');
                    if (!box) {{
                        box = document.createElement('div');
                        box.id = '_ts_box';
                        box.style.cssText = 'position:fixed;top:20px;left:20px;z-index:2147483647;width:300px;min-height:65px;background:transparent;outline:2px solid rgba(13,122,95,.35);';
                        document.documentElement.appendChild(box);
                    }}

                    // If an iframe already lives in the box, keep it.
                    if (!{str(force).lower()} && box.querySelector('iframe')) {{
                        window._tsRendered = true;
                        return 'box_has_iframe';
                    }}

                    // Clear previous failed render.
                    if ({str(force).lower()}) {{
                        try {{
                            if (window.turnstile && window._tsWidgetId != null) {{
                                turnstile.remove(window._tsWidgetId);
                            }}
                        }} catch (e) {{}}
                        box.innerHTML = '';
                        window._tsRendered = false;
                        window._tsWidgetId = null;
                    }}

                    function doRender() {{
                        if (!window.turnstile || !window.turnstile.render) {{
                            window._tsError = 'turnstile_global_missing';
                            return 'no_global';
                        }}
                        try {{
                            const wid = turnstile.render(box, {{
                                sitekey: '{sk}',
                                theme: 'light',
                                size: 'normal',
                                appearance: 'always',
                                callback: function(token) {{ window._tsToken = token; }},
                                'error-callback': function(code) {{
                                    window._tsError = 'error-callback:' + code;
                                }},
                                'expired-callback': function() {{ window._tsToken = null; }},
                                'timeout-callback': function() {{
                                    window._tsError = 'timeout-callback';
                                }},
                                'before-interactive-callback': function() {{
                                    window._tsInteractive = true;
                                }},
                                'after-interactive-callback': function() {{
                                    window._tsInteractive = true;
                                }}
                            }});
                            window._tsWidgetId = wid;
                            window._tsRendered = true;
                            return 'rendered:' + String(wid);
                        }} catch (e) {{
                            window._tsError = 'render_throw:' + String(e);
                            return 'render_throw';
                        }}
                    }}

                    if (window.turnstile && window.turnstile.render) {{
                        return doRender();
                    }}

                    // Load api.js ourselves.
                    if (!document.getElementById('_ts_api_js')) {{
                        window._tsLoad = function() {{ doRender(); }};
                        const s = document.createElement('script');
                        s.id = '_ts_api_js';
                        s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?onload=_tsLoad&render=explicit';
                        s.async = true;
                        s.onerror = function() {{ window._tsError = 'api_js_load_failed'; }};
                        (document.head || document.documentElement).appendChild(s);
                        return 'script_injected';
                    }}

                    window._tsLoad = function() {{ doRender(); }};
                    return 'waiting_api';
                }})();
                """
            )

        async def prepare_for_click():
            try:
                await page.send(cdp.page.bring_to_front())
            except Exception:
                pass
            try:
                await page.evaluate("window.focus()")
            except Exception:
                pass
            if platform.system() == "Windows":
                _windows_focus_chrome()
                # stay off-screen after focus dance when hide mode is on
                _windows_park_chrome()
            await page.evaluate(
                """
                (() => {
                    const box = document.getElementById('_ts_box');
                    if (box) {
                        box.style.zIndex = '2147483647';
                        box.style.pointerEvents = 'auto';
                        box.style.opacity = '1';
                        box.style.visibility = 'visible';
                        // Keep widget at fixed top-left so clicks stay stable.
                        box.style.position = 'fixed';
                        box.style.top = '20px';
                        box.style.left = '20px';
                        try { box.scrollIntoView({block:'nearest', inline:'nearest', behavior:'instant'}); } catch (e) {}
                    }
                    // Host widget node
                    document.querySelectorAll('[id^="cf-chl-widget"]').forEach(el => {
                        try {
                            el.style.pointerEvents = 'auto';
                            el.style.visibility = 'visible';
                        } catch (e) {}
                    });
                    for (const sel of [
                        'iframe[src*="challenges.cloudflare.com"]',
                        'iframe[src*="turnstile"]',
                        'iframe[title*="Cloudflare"]',
                        '.cf-turnstile iframe',
                        '#_ts_box iframe'
                    ]) {
                        const el = document.querySelector(sel);
                        if (el) {
                            try { el.scrollIntoView({block:'nearest', inline:'nearest', behavior:'instant'}); } catch (e) {}
                            break;
                        }
                    }
                    // Soften large fixed overlays that steal clicks (cookie walls etc).
                    for (const el of document.querySelectorAll('div,section,aside')) {
                        const st = getComputedStyle(el);
                        if (st.position !== 'fixed' && st.position !== 'sticky') continue;
                        const r = el.getBoundingClientRect();
                        if (r.width < innerWidth * 0.85 || r.height < innerHeight * 0.85) continue;
                        if (el.id === '_ts_box') continue;
                        if (el.id && String(el.id).startsWith('cf-chl-widget')) continue;
                        if (el.querySelector && el.querySelector('iframe, .cf-turnstile, [data-sitekey], #_ts_box')) continue;
                        if (st.pointerEvents === 'none') continue;
                        el.style.pointerEvents = 'none';
                    }
                    try { window.focus(); } catch (e) {}
                    try { document.body && document.body.focus(); } catch (e) {}
                })()
                """
            )

        async def cdp_move(x: float, y: float):
            await page.send(
                cdp.input_.dispatch_mouse_event(
                    "mouseMoved",
                    x=x,
                    y=y,
                    button=cdp.input_.MouseButton("none"),
                    buttons=0,
                )
            )

        async def cdp_click(x: float, y: float, hold_ms: float = 60.0):
            x, y = float(x), float(y)
            # Keep path short so we do not drift off the small checkbox.
            sx = x + random.uniform(-35, -12)
            sy = y + random.uniform(-18, 18)
            steps = random.randint(6, 10)
            for i in range(1, steps + 1):
                t = i / steps
                e = 1 - (1 - t) * (1 - t)
                await cdp_move(
                    sx + (x - sx) * e + random.uniform(-0.4, 0.4),
                    sy + (y - sy) * e + random.uniform(-0.4, 0.4),
                )
                await asyncio.sleep(random.uniform(0.008, 0.016))
            await cdp_move(x, y)
            await asyncio.sleep(random.uniform(0.06, 0.12))
            for _ in range(2):  # press/release once, then a quick second tap
                await page.send(
                    cdp.input_.dispatch_mouse_event(
                        "mousePressed",
                        x=x,
                        y=y,
                        button=cdp.input_.MouseButton("left"),
                        buttons=1,
                        click_count=1,
                        pointer_type="mouse",
                    )
                )
                await asyncio.sleep(hold_ms / 1000.0)
                await page.send(
                    cdp.input_.dispatch_mouse_event(
                        "mouseReleased",
                        x=x,
                        y=y,
                        button=cdp.input_.MouseButton("left"),
                        buttons=0,
                        click_count=1,
                        pointer_type="mouse",
                    )
                )
                await asyncio.sleep(random.uniform(0.08, 0.15))
                hold_ms = random.uniform(40, 70)

        async def post_click_debug() -> dict:
            raw = await page.evaluate(
                """
                JSON.stringify((() => {
                    let gr = null;
                    try {
                        if (window.turnstile && window.turnstile.getResponse && window._tsWidgetId != null) {
                            gr = turnstile.getResponse(window._tsWidgetId) || null;
                            if (gr) gr = String(gr).slice(0, 24) + '...len=' + String(gr).length;
                        }
                    } catch (e) { gr = 'err:' + String(e); }
                    const inp = document.querySelector('[name="cf-turnstile-response"]');
                    return {
                        tsToken: window._tsToken ? ('yes:' + String(window._tsToken).length) : null,
                        tsError: window._tsError || null,
                        tsInteractive: !!window._tsInteractive,
                        tsWidgetId: window._tsWidgetId || null,
                        responseLen: inp && inp.value ? inp.value.length : 0,
                        getResponse: gr,
                    };
                })())
                """
            )
            try:
                return json.loads(raw) if raw else {}
            except Exception:
                return {}

        async def click_rect(rect: Dict[str, Any], attempt: int) -> Optional[str]:
            if attempt == 0:
                await dismiss_blockers()
            # Always re-assert foreground before click sequences.
            if platform.system() == "Windows":
                _windows_focus_chrome()
            await prepare_for_click()
            # re-locate after scroll
            live = await get_click_target() or rect
            x, y, w, h = float(live["x"]), float(live["y"]), float(live["w"]), float(live["h"])
            # Turnstile checkbox is a ~28px square on the left of the 300x65 widget.
            points = [
                (x + 28 + random.uniform(-1.5, 1.5), y + h * 0.50 + random.uniform(-1.5, 1.5), "checkbox-left"),
                (x + 34 + random.uniform(-1.5, 1.5), y + h * 0.48 + random.uniform(-1.5, 1.5), "checkbox-left2"),
                (x + 24 + random.uniform(-1.0, 1.0), y + h * 0.55 + random.uniform(-1.0, 1.0), "checkbox-left3"),
                (x + min(40.0, max(22.0, w * 0.10)), y + h * 0.5, "checkbox-ratio"),
                (x + w * 0.5, y + h * 0.5, "center"),
            ]
            rot = attempt % len(points)
            points = points[rot:] + points[:rot]
            print(
                f"[solver] target how={live.get('how')} {w:.0f}x{h:.0f} "
                f"@ ({x:.0f},{y:.0f}) src={str(live.get('src') or '')[:70]!r}"
            )
            for cx, cy, label in points[:3]:
                print(f"[solver] CDP click #{attempt+1} {label} at ({cx:.0f}, {cy:.0f})")
                try:
                    await cdp_click(cx, cy, hold_ms=random.uniform(55, 100))
                except Exception as exc:
                    print(f"[solver] click failed: {exc}")
                # Token often arrives 1-4s after a valid checkbox click.
                for _ in range(8):
                    tok = await get_token()
                    if tok:
                        return tok
                    await asyncio.sleep(0.35)
            try:
                await page.evaluate(
                    """
                    (() => {
                        try {
                            if (window.turnstile && window._tsWidgetId != null && turnstile.execute) {
                                turnstile.execute(window._tsWidgetId);
                            }
                        } catch (e) {}
                        return true;
                    })()
                    """
                )
            except Exception:
                pass
            dbg = await post_click_debug()
            print(f"[solver] post-click status: {dbg}")

            # If CDP click did nothing, forcibly foreground Chrome and use a real
            # OS mouse click. Users previously had to click the taskbar icon first.
            # Hide mode: briefly unpark on-screen so SendInput hits the widget, then re-park.
            if platform.system() == "Windows":
                print("[solver] forcing Chrome foreground + OS click fallback")
                if _hide_window_enabled():
                    _windows_unpark_chrome(40, 40)
                _windows_focus_chrome(park=False)
                await asyncio.sleep(0.25)
                try:
                    await page.send(cdp.page.bring_to_front())
                except Exception:
                    pass
                geo = await _js_viewport_screen_origin(page)
                if geo:
                    css_x = x + 28
                    css_y = y + h * 0.50
                    dpr = float(geo.get("dpr") or 1.0)
                    # screenX/Y from Chrome are typically already in pixel space matching SetCursorPos
                    # when process is DPI-aware; apply dpr only when dpr!=1 and coords look CSS-scaled.
                    ox, oy = float(geo["originX"]), float(geo["originY"])
                    sx = int(round(ox + css_x))
                    sy = int(round(oy + css_y))
                    # If DPI scaled display and click is systematically short, optional physical scale:
                    if dpr and dpr != 1.0 and os.environ.get("TS_OS_CLICK_USE_DPR", "0") == "1":
                        sx = int(round(ox * dpr + css_x * dpr))
                        sy = int(round(oy * dpr + css_y * dpr))
                    print(
                        f"[solver] OS click screen=({sx},{sy}) css=({css_x:.0f},{css_y:.0f}) "
                        f"origin=({ox:.0f},{oy:.0f}) chromeY={geo.get('chromeY')} dpr={dpr}"
                    )
                    for ox_off, oy_off, tag in (
                        (0, 0, "os1"),
                        (6, 0, "os2"),
                        (0, 4, "os3"),
                        (-4, 2, "os4"),
                    ):
                        try:
                            print(f"[solver] {tag} click at ({sx+ox_off},{sy+oy_off})")
                            if _hide_window_enabled():
                                _windows_unpark_chrome(40, 40)
                            _windows_focus_chrome(park=False)
                            _windows_os_click(sx + ox_off, sy + oy_off)
                        except Exception as exc:
                            print(f"[solver] OS click failed: {exc}")
                        for _ in range(10):
                            tok = await get_token()
                            if tok:
                                _windows_park_chrome()
                                return tok
                            await asyncio.sleep(0.3)
                    # After OS clicks, also re-try CDP now that window is foreground
                    try:
                        await cdp_click(x + 28, y + h * 0.5, hold_ms=80)
                    except Exception:
                        pass
                    for _ in range(10):
                        tok = await get_token()
                        if tok:
                            _windows_park_chrome()
                            return tok
                        await asyncio.sleep(0.3)
                    dbg = await post_click_debug()
                    print(f"[solver] post-OS-click status: {dbg}")
                else:
                    print("[solver] OS click skipped: no viewport geometry")
                _windows_park_chrome()

            await asyncio.sleep(0.5)
            return await get_token()

        # ---------- Phase 1: wait briefly for NATIVE widget (no inject yet) ----------
        stage = "wait_native"
        await dismiss_blockers()
        print("[solver] phase1: wait for native Turnstile iframe")
        print("[solver] note: injected widget is fixed at top-left (20,20); clicks target that box")
        native_wait_rounds = 0
        rect = None
        while _remaining(deadline) > 0 and native_wait_rounds < 12:
            token = await get_token()
            if token:
                print("[solver] token ready (native/auto)")
                return token
            rect = await get_cf_iframe_rect(verbose=(native_wait_rounds == 5))
            if rect:
                print(
                    f"[solver] native iframe found how={rect.get('how')} "
                    f"{rect['w']:.0f}x{rect['h']:.0f}"
                )
                break
            native_wait_rounds += 1
            await _sleep_until(deadline, 0.45)

        # ---------- Phase 2: inject / render our widget if no target yet ----------
        if rect is None:
            stage = "inject_widget"
            status = await inject_or_rerender(force=False)
            print(f"[solver] inject/render status: {status}")
            await _sleep_until(deadline, 2.0)

            # Wait for iframe OR widget host (closed-shadow hosts have no visible iframe node)
            stage = "wait_injected_target"
            wait_i = 0
            while _remaining(deadline) > 0 and wait_i < 16:
                token = await get_token()
                if token:
                    print("[solver] token ready after inject (invisible/auto)")
                    return token
                rect = await get_click_target(verbose=(wait_i in (0, 4, 10)))
                dbg = await get_debug()
                if rect:
                    print(
                        f"[solver] click target ready how={rect.get('how')} "
                        f"{rect['w']:.0f}x{rect['h']:.0f} @ ({rect['x']:.0f},{rect['y']:.0f}) "
                        f"boxIframes={dbg.get('boxIframes')} responseFields={dbg.get('responseFields')} "
                        f"widgetId={dbg.get('tsWidgetId')}"
                    )
                    break
                # Closed shadow: render succeeds but no open DOM iframe. Click fixed host box.
                if dbg.get("tsRendered") or (dbg.get("responseFields") or 0) > 0:
                    rect = {
                        "x": 20.0,
                        "y": 20.0,
                        "w": 300.0,
                        "h": 65.0,
                        "how": "fixed-ts-box-early",
                        "src": str(dbg.get("tsWidgetId") or ""),
                    }
                    print(
                        f"[solver] render ok but no measurable iframe (closed shadow); "
                        f"use fixed box 20,20 300x65 widgetId={dbg.get('tsWidgetId')}"
                    )
                    break
                if wait_i == 6 and not dbg.get("tsRendered"):
                    print(f"[solver] still no target; debug={dbg} - force re-render once")
                    status = await inject_or_rerender(force=True)
                    print(f"[solver] re-render status: {status}")
                wait_i += 1
                await _sleep_until(deadline, 0.45)

        # Last resort: if render claimed success, click fixed top-left widget area.
        if rect is None:
            dbg = await get_debug()
            print(f"[solver] no measured target; debug={dbg}")
            if dbg.get("tsRendered") or dbg.get("box") or dbg.get("responseFields"):
                rect = {"x": 20.0, "y": 20.0, "w": 300.0, "h": 65.0, "how": "fixed-ts-box", "src": ""}
                print("[solver] falling back to fixed #_ts_box coordinates (20,20 300x65)")
            else:
                js = await scan_js()
                await scan_cdp(verbose=True)
                raise TimeoutError(
                    f"Turnstile widget never appeared (debug={dbg}, allIframes={js.get('allIframes')})"
                )

        # ---------- Phase 3: click widget (iframe or closed-shadow host) ----------
        # Fresh render needs a short settle; clicking too early often does nothing.
        stage = "widget_settle"
        print(f"[solver] settle before click how={rect.get('how')} @ ({rect.get('x')},{rect.get('y')})")
        settle_until = _now() + 2.2
        while _now() < settle_until and _remaining(deadline) > 0:
            token = await get_token()
            if token:
                print("[solver] token ready during settle (auto)")
                return token
            await asyncio.sleep(0.25)

        stage = "click_loop"
        click_attempt = 0
        while _remaining(deadline) > 0:
            token = await get_token()
            if token:
                break

            if click_attempt < 12:
                token = await click_rect(rect, click_attempt)
                click_attempt += 1
                if token:
                    break
                # allow CF to verify (managed challenge can take several seconds)
                end_wait = _now() + (5.0 if click_attempt <= 3 else 2.5)
                while _now() < end_wait and _remaining(deadline) > 0:
                    token = await get_token()
                    if token:
                        break
                    await asyncio.sleep(0.3)
                if token:
                    break
                rect = await get_click_target() or rect
                continue

            # keep probing
            if click_attempt % 3 == 0:
                dbg = await get_debug()
                print(f"[solver] still waiting token left={_remaining(deadline):.1f}s debug={dbg}")
            token = await click_rect(rect, click_attempt)
            click_attempt += 1
            if token:
                break
            if not await _sleep_until(deadline, 0.4):
                break

        if not token:
            dbg = await get_debug()
            raise TimeoutError(
                f"Turnstile token not obtained within {timeout}s "
                f"(stage={stage}, debug={dbg}, last_rect={rect})"
            )

        print(f"[solver] token ok len={len(token)} left={_remaining(deadline):.1f}s")
        return token

    except asyncio.TimeoutError as exc:
        raise TimeoutError(
            f"Turnstile token not obtained within {timeout}s "
            f"(asyncio timeout at {stage}: {exc})"
        ) from exc
    finally:
        if browser is not None:
            try:
                _unregister_solver_browser(browser)
            except Exception:
                pass
            try:
                browser.stop()
            except Exception:
                pass
        if profile_dir:
            try:
                _prepare_chrome_profile(profile_dir)
            except Exception:
                pass
            try:
                _clear_profile_singleton_locks(profile_dir)
            except Exception:
                pass
            try:
                _release_profile_dir(profile_dir)
            except Exception:
                pass


def solve(sitekey: str, siteurl: str, timeout: int = 45) -> str:
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return asyncio.run(_solve(sitekey, siteurl, timeout))


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("Usage: python solver.py <sitekey> <siteurl> [timeout]")
        sys.exit(1)

    xvfb = _start_xvfb_if_needed()
    try:
        to = int(sys.argv[3]) if len(sys.argv) > 3 else 45
        token = solve(sys.argv[1], sys.argv[2], timeout=to)
        print(token)
    finally:
        if xvfb:
            xvfb.terminate()
