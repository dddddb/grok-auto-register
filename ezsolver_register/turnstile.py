# -*- coding: utf-8 -*-
"""Turnstile helpers for EzSolver path (page extract + inject + fallback)."""

from __future__ import annotations

import re
import time
from typing import Any, Callable, Optional
from urllib.parse import unquote, urlparse

from .client import EzSolverClient, EzSolverError

LogFn = Callable[[str], None]
TokenFn = Callable[..., str]

_MIN_SITEKEY_LEN = 20
_SITEKEY_RE = re.compile(r"0x[0-9A-Za-z_-]{18,}")
_GOOD_SITEKEY_RE = re.compile(r"^0x4[0-9A-Za-z_-]{18,}$")
_QUERY_SITEKEY_RE = re.compile(
    r"[?&#](?:sitekey|k)=([0-9A-Za-z_-]{20,}|0x[0-9A-Za-z_-]{18,})",
    re.I,
)
# Cloudflare Turnstile tokens are usually long and start with "0."
_TOKEN_RE = re.compile(r"^0\.[A-Za-z0-9_\-+/=]{50,}$")


def _noop_log(_: str) -> None:
    return None


def is_plausible_sitekey(value: str) -> bool:
    s = str(value or "").strip()
    if len(s) < _MIN_SITEKEY_LEN:
        return False
    if s.startswith("0x"):
        return bool(_SITEKEY_RE.fullmatch(s))
    return bool(re.fullmatch(r"[0-9A-Za-z_-]{20,}", s))


def sitekey_score(value: str) -> int:
    s = str(value or "").strip()
    if not is_plausible_sitekey(s):
        return 0
    score = 10
    if _GOOD_SITEKEY_RE.match(s):
        score += 50
    if s.startswith("0x4"):
        score += 20
    if len(s) >= 30:
        score += 10
    if len(s) >= 40:
        score += 5
    if len(s) < 24:
        score -= 15
    return score


def is_plausible_token(token: str) -> bool:
    t = str(token or "").strip()
    if len(t) < 80:
        return False
    if _TOKEN_RE.match(t):
        return True
    # some enterprise tokens differ; still require length + printable
    if len(t) >= 100 and all(32 <= ord(c) < 127 for c in t[:200]):
        return True
    return False


EXTRACT_SITEKEY_JS = r"""
const out = { candidates: [], siteurl: location.href || '' };
const MIN_LEN = 20;

function plausible(v) {
  const s = String(v || '').trim();
  if (s.length < MIN_LEN) return false;
  if (s.startsWith('0x')) return /^0x[0-9A-Za-z_-]{18,}$/.test(s);
  return /^[0-9A-Za-z_-]{20,}$/.test(s);
}

function score(v) {
  const s = String(v || '').trim();
  if (!plausible(s)) return 0;
  let sc = 10;
  if (/^0x4[0-9A-Za-z_-]{18,}$/.test(s)) sc += 50;
  if (s.startsWith('0x4')) sc += 20;
  if (s.length >= 30) sc += 10;
  if (s.length >= 40) sc += 5;
  if (s.length < 24) sc -= 15;
  return sc;
}

function add(k, source, extraScore) {
  const s = String(k || '').trim();
  if (!plausible(s)) return;
  out.candidates.push({
    sitekey: s,
    source: source,
    score: score(s) + (extraScore || 0),
  });
}

function fromUrl(u, sourceBase, extra) {
  try {
    const s = String(u || '');
    let m = s.match(/[?&#](?:sitekey|k)=([^&#]+)/i);
    if (m && m[1]) {
      let k = m[1];
      try { k = decodeURIComponent(k); } catch (e) {}
      add(k, sourceBase + '-query', (extra || 0) + 40);
      return;
    }
    m = s.match(/(0x4[0-9A-Za-z_-]{18,})/);
    if (m) add(m[1], sourceBase + '-0x4', (extra || 0) + 5);
  } catch (e) {}
}

function walk(root, depth) {
  if (!root || depth > 8) return;
  try {
    if (root.getAttribute) {
      for (const a of ['data-sitekey', 'data-site-key', 'sitekey', 'data-key']) {
        add(root.getAttribute(a), 'data-sitekey', 80);
      }
    }
  } catch (e) {}
  let kids = [];
  try {
    if (root.querySelectorAll) kids = Array.from(root.querySelectorAll('*'));
  } catch (e) {}
  for (const n of kids) {
    try {
      for (const a of ['data-sitekey', 'data-site-key', 'sitekey', 'data-key']) {
        const v = n.getAttribute && n.getAttribute(a);
        if (v) add(v, 'data-sitekey', 80);
      }
      if (n.tagName === 'IFRAME' || n.tagName === 'iframe') {
        fromUrl(n.getAttribute('src') || n.src || '', 'iframe', 30);
      }
      if (n.shadowRoot) walk(n.shadowRoot, depth + 1);
    } catch (e) {}
  }
}

walk(document, 0);

try {
  const iframes = Array.from(document.querySelectorAll(
    'iframe[src*="turnstile"], iframe[src*="challenges.cloudflare"], iframe[src*="cf-chl"]'
  ));
  for (const f of iframes) fromUrl(f.getAttribute('src') || f.src || '', 'iframe', 35);
} catch (e) {}

try {
  if (window.__ezsolver_sitekey) add(window.__ezsolver_sitekey, 'render-hook', 90);
} catch (e) {}

try {
  if (window.turnstile) {
    const t = window.turnstile;
    for (const key of Object.keys(t || {})) {
      try {
        const val = t[key];
        if (typeof val === 'string') add(val, 'turnstile-global', 40);
        else if (val && typeof val === 'object') {
          add(val.sitekey || val.siteKey, 'turnstile-widget', 70);
          if (val.params) add(val.params.sitekey || val.params.siteKey, 'turnstile-params', 70);
        }
      } catch (e2) {}
    }
  }
} catch (e) {}

try {
  const entries = performance.getEntriesByType('resource') || [];
  for (const e of entries) {
    const name = e.name || '';
    if (!/turnstile|challenges\.cloudflare|cf-chl|cdn-cgi\/challenge/i.test(name)) continue;
    let m = name.match(/[?&#](?:sitekey|k)=([^&#]+)/i);
    if (m && m[1]) {
      let k = m[1];
      try { k = decodeURIComponent(k); } catch (e3) {}
      add(k, 'performance-query', 25);
    } else {
      m = name.match(/(0x4[0-9A-Za-z_-]{18,})/);
      if (m) add(m[1], 'performance-0x4', 5);
    }
  }
} catch (e) {}

try {
  const scripts = Array.from(document.querySelectorAll('script'));
  for (const s of scripts) {
    const txt = String(s.textContent || s.innerText || '');
    if (!txt || txt.length > 500000) continue;
    let m = txt.match(/sitekey\s*[:=]\s*['"]([^'"]+)['"]/i)
      || txt.match(/['"]sitekey['"]\s*:\s*['"]([^'"]+)['"]/i)
      || txt.match(/data-sitekey\s*=\s*['"]([^'"]+)['"]/i);
    if (m) add(m[1], 'script-regex', 60);
    m = txt.match(/(0x4[0-9A-Za-z_-]{18,})/);
    if (m) add(m[1], 'script-0x4', 20);
  }
} catch (e) {}

try {
  const html = document.documentElement ? document.documentElement.innerHTML : '';
  let m = html.match(/data-sitekey=["']([^"']+)["']/i)
    || html.match(/sitekey["'\s:=]+["']?(0x4[0-9A-Za-z_-]{18,})/i)
    || html.match(/["']sitekey['"]\s*:\s*["']([^"']+)["']/i);
  if (m) add(m[1], 'html-regex', 50);
} catch (e) {}

out.candidates.sort((a, b) => (b.score || 0) - (a.score || 0));
if (out.candidates.length) {
  out.sitekey = out.candidates[0].sitekey;
  out.source = out.candidates[0].source;
  out.score = out.candidates[0].score;
} else {
  out.sitekey = '';
  out.source = '';
  out.score = 0;
}
return out;
"""


INSTALL_RENDER_HOOK_JS = r"""
try {
  if (!window.__ezsolver_callbacks) window.__ezsolver_callbacks = [];
  if (!window.__ezsolver_sitekey) window.__ezsolver_sitekey = '';

  function capture(opts) {
    try {
      if (!opts || typeof opts !== 'object') return;
      const sk = opts.sitekey || opts.siteKey || '';
      if (sk && String(sk).length >= 20) window.__ezsolver_sitekey = String(sk).trim();
      if (typeof opts.callback === 'function') {
        window.__ezsolver_callbacks.push(opts.callback);
        // keep last callback as primary
        window.__ezsolver_primary_callback = opts.callback;
      }
    } catch (e) {}
  }

  function patch(obj) {
    if (!obj || typeof obj.render !== 'function' || obj.__ezsolver_patched) return false;
    const orig = obj.render.bind(obj);
    obj.render = function(a, b) {
      try {
        if (b && typeof b === 'object') capture(b);
        else if (a && typeof a === 'object' && !a.nodeType) capture(a);
      } catch (e) {}
      return orig(a, b);
    };
    try {
      if (typeof obj.getResponse === 'function' && !obj.__ezsolver_get_patched) {
        const origGet = obj.getResponse.bind(obj);
        obj.getResponse = function(widgetId) {
          if (window.__ezsolver_forced_token) return window.__ezsolver_forced_token;
          try { return origGet(widgetId); } catch (e) { return window.__ezsolver_forced_token || ''; }
        };
        obj.__ezsolver_get_patched = true;
      }
    } catch (e) {}
    obj.__ezsolver_patched = true;
    return true;
  }

  if (window.turnstile) patch(window.turnstile);
  if (window.__ezsolver_hook_installed) return 'already';
  window.__ezsolver_hook_installed = true;

  let n = 0;
  const t = setInterval(function() {
    n += 1;
    if (window.turnstile && patch(window.turnstile)) { /* keep patching late loads */ }
    if (n > 60) clearInterval(t);
  }, 250);
  return 'installed';
} catch (e) {
  return 'error:' + String(e);
}
"""


READ_TOKEN_JS = r"""
try {
  const nodes = document.querySelectorAll(
    'input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"], [name="cf-turnstile-response"]'
  );
  for (const n of nodes) {
    const v = String((n && n.value) || '').trim();
    if (v.length >= 80) return v;
  }
  if (window.__ezsolver_forced_token && String(window.__ezsolver_forced_token).length >= 80) {
    return String(window.__ezsolver_forced_token);
  }
  if (window.turnstile && typeof turnstile.getResponse === 'function') {
    const r = String(turnstile.getResponse() || '').trim();
    if (r.length >= 80) return r;
  }
} catch (e) {}
return '';
"""


# Deep inject: fill all fields, force getResponse, fire captured callbacks, notify listeners.
INJECT_TOKEN_JS = r"""
const token = String(arguments[0] || '').trim();
if (!token) return { ok: 0, reason: 'empty' };

window.__ezsolver_forced_token = token;

function setNativeValue(el, value) {
  try {
    const proto = el.tagName === 'TEXTAREA'
      ? window.HTMLTextAreaElement.prototype
      : window.HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && desc.set) desc.set.call(el, value);
    else el.value = value;
  } catch (e) {
    try { el.value = value; } catch (e2) {}
  }
  try {
    el.setAttribute('value', value);
  } catch (e) {}
  try {
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    if (typeof InputEvent === 'function') {
      el.dispatchEvent(new InputEvent('input', { bubbles: true, data: value, inputType: 'insertText' }));
    }
  } catch (e) {}
}

let filled = 0;
const nodes = Array.from(document.querySelectorAll(
  'input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"], [name="cf-turnstile-response"]'
));
for (const el of nodes) {
  setNativeValue(el, token);
  filled += 1;
}

// also set any empty hidden captcha-like fields nearby
try {
  const extras = Array.from(document.querySelectorAll('input[type="hidden"]')).filter((el) => {
    const n = String(el.name || el.id || '').toLowerCase();
    return n.includes('turnstile') || n.includes('cf-') || n.includes('captcha');
  });
  for (const el of extras) {
    if (!String(el.value || '').trim() || el.name === 'cf-turnstile-response') {
      setNativeValue(el, token);
      filled += 1;
    }
  }
} catch (e) {}

// Patch turnstile.getResponse if present
try {
  if (window.turnstile) {
    if (typeof turnstile.getResponse === 'function') {
      turnstile.getResponse = function() { return token; };
    }
    // some builds keep widget map
    for (const k of Object.keys(turnstile)) {
      try {
        const w = turnstile[k];
        if (w && typeof w === 'object') {
          if ('response' in w) w.response = token;
          if (w.params && typeof w.params === 'object') {
            // no-op
          }
        }
      } catch (e2) {}
    }
  }
} catch (e) {}

// Fire page callbacks captured from turnstile.render
let cbCount = 0;
try {
  const cbs = [];
  if (typeof window.__ezsolver_primary_callback === 'function') {
    cbs.push(window.__ezsolver_primary_callback);
  }
  if (Array.isArray(window.__ezsolver_callbacks)) {
    for (const c of window.__ezsolver_callbacks) {
      if (typeof c === 'function' && cbs.indexOf(c) < 0) cbs.push(c);
    }
  }
  for (const cb of cbs) {
    try { cb(token); cbCount += 1; } catch (e) {}
  }
} catch (e) {}

// Dispatch a custom event some apps listen for
try {
  window.dispatchEvent(new CustomEvent('ezsolver-turnstile-token', { detail: { token } }));
  document.dispatchEvent(new CustomEvent('turnstile-callback', { detail: { token } }));
} catch (e) {}

const finalLen = (() => {
  try {
    const el = document.querySelector('[name="cf-turnstile-response"]');
    return String((el && el.value) || token || '').trim().length;
  } catch (e) { return token.length; }
})();

return {
  ok: finalLen >= 80 ? 1 : 0,
  filled: filled,
  callbacks: cbCount,
  len: finalLen,
  hasInput: nodes.length > 0 ? 1 : 0,
};
"""


def _run_js(page: Any, script: str, *args: Any) -> Any:
    if page is None:
        raise EzSolverError("page not ready")
    return page.run_js(script, *args)


def install_render_hook(page: Any) -> str:
    try:
        return str(_run_js(page, INSTALL_RENDER_HOOK_JS) or "")
    except Exception as exc:  # noqa: BLE001
        return f"hook-fail:{exc}"


def _normalize_info(data: Any) -> dict[str, str]:
    if not isinstance(data, dict):
        return {"sitekey": "", "siteurl": "", "source": "", "score": "0"}
    sitekey = str(data.get("sitekey") or "").strip()
    source = str(data.get("source") or "").strip()
    score = str(data.get("score") or "0")
    if sitekey and not is_plausible_sitekey(sitekey):
        cands = data.get("candidates") or []
        best = ""
        best_score = 0
        best_src = ""
        if isinstance(cands, list):
            for c in cands:
                if not isinstance(c, dict):
                    continue
                k = str(c.get("sitekey") or "").strip()
                sc = sitekey_score(k) + int(c.get("score") or 0)
                if sc > best_score:
                    best_score = sc
                    best = k
                    best_src = str(c.get("source") or "")
        sitekey = best if best_score > 0 else ""
        source = best_src
        score = str(best_score)
    else:
        try:
            score = str(max(int(float(score or 0)), sitekey_score(sitekey)))
        except Exception:
            score = str(sitekey_score(sitekey))
    return {
        "sitekey": sitekey,
        "siteurl": str(data.get("siteurl") or "").strip(),
        "source": source,
        "score": score,
    }


def extract_sitekey_js(page: Any) -> dict[str, str]:
    data = _run_js(page, EXTRACT_SITEKEY_JS)
    return _normalize_info(data)


def extract_sitekey_drission(page: Any) -> dict[str, str]:
    out = {"sitekey": "", "siteurl": "", "source": "", "score": "0"}
    try:
        out["siteurl"] = str(getattr(page, "url", "") or "")
    except Exception:
        pass
    try:
        challenge_input = page.ele("@name=cf-turnstile-response", timeout=0.5)
    except Exception:
        challenge_input = None
    if not challenge_input:
        try:
            challenge_input = page.ele(
                "css:input[name='cf-turnstile-response']", timeout=0.5
            )
        except Exception:
            challenge_input = None
    if not challenge_input:
        return out

    nodes = [challenge_input]
    try:
        p = challenge_input.parent()
        if p:
            nodes.append(p)
            try:
                gp = p.parent()
                if gp:
                    nodes.append(gp)
            except Exception:
                pass
    except Exception:
        pass

    for node in nodes:
        try:
            sr = getattr(node, "shadow_root", None)
            if sr is None:
                continue
            iframe = None
            try:
                iframe = sr.ele("tag:iframe", timeout=0.3)
            except Exception:
                iframe = None
            if iframe is None:
                continue
            src = ""
            try:
                src = str(iframe.attr("src") or "")
            except Exception:
                try:
                    src = str(
                        iframe.run_js(
                            "return this.src || this.getAttribute('src') || '';"
                        )
                        or ""
                    )
                except Exception:
                    src = ""
            m = _QUERY_SITEKEY_RE.search(src or "")
            if m:
                key = unquote(m.group(1)).strip()
                if is_plausible_sitekey(key):
                    out["sitekey"] = key
                    out["source"] = "shadow-iframe-query"
                    out["score"] = str(sitekey_score(key) + 70)
                    return out
            m2 = re.search(r"(0x4[0-9A-Za-z_-]{18,})", src or "")
            if m2 and is_plausible_sitekey(m2.group(1)):
                out["sitekey"] = m2.group(1)
                out["source"] = "shadow-iframe-0x4"
                out["score"] = str(sitekey_score(m2.group(1)) + 40)
                return out
        except Exception:
            continue
    return out


def extract_sitekey(page: Any, *, install_hook: bool = True) -> dict[str, str]:
    if install_hook:
        install_render_hook(page)
    infos: list[dict[str, str]] = []
    try:
        infos.append(extract_sitekey_js(page))
    except Exception:
        pass
    try:
        infos.append(extract_sitekey_drission(page))
    except Exception:
        pass
    try:
        infos.append(extract_sitekey_js(page))
    except Exception:
        pass

    best: dict[str, str] = {"sitekey": "", "siteurl": "", "source": "", "score": "0"}
    best_sc = -1
    for info in infos:
        if not info:
            continue
        sk = str(info.get("sitekey") or "").strip()
        sc = sitekey_score(sk)
        try:
            sc = max(sc, int(float(info.get("score") or 0)))
        except Exception:
            pass
        if sc > best_sc and sk:
            best = {
                "sitekey": sk,
                "siteurl": str(info.get("siteurl") or best.get("siteurl") or ""),
                "source": str(info.get("source") or ""),
                "score": str(sc),
            }
            best_sc = sc
        elif not best.get("siteurl") and info.get("siteurl"):
            best["siteurl"] = str(info.get("siteurl") or "")
    return best


def normalize_siteurl(siteurl: str) -> str:
    s = str(siteurl or "").strip()
    if not s:
        return s
    try:
        p = urlparse(s)
        if p.scheme in ("http", "https") and p.netloc:
            path = p.path or "/"
            q = f"?{p.query}" if p.query else ""
            return f"{p.scheme}://{p.netloc}{path}{q}"
    except Exception:
        pass
    return s



def siteurl_variants(siteurl: str) -> list[str]:
    """Generate a few siteurl candidates; CF sometimes prefers path-only or origin."""
    s = normalize_siteurl(siteurl)
    out: list[str] = []
    def add(u: str) -> None:
        u = str(u or "").strip()
        if u and u not in out:
            out.append(u)
    add(s)
    try:
        p = urlparse(s)
        if p.scheme and p.netloc:
            add(f"{p.scheme}://{p.netloc}{p.path or '/'}")
            add(f"{p.scheme}://{p.netloc}/")
            add(f"{p.scheme}://{p.netloc}")
    except Exception:
        pass
    return out


def read_existing_token(page: Any) -> str:
    try:
        token = _run_js(page, READ_TOKEN_JS)
        return str(token or "").strip()
    except Exception:
        return ""


def inject_token(page: Any, token: str) -> dict[str, Any]:
    try:
        raw = _run_js(page, INJECT_TOKEN_JS, token)
        if isinstance(raw, dict):
            return raw
        # backward: numeric length
        try:
            n = int(raw or 0)
            return {"ok": 1 if n >= 80 else 0, "len": n, "filled": 1 if n > 0 else 0, "callbacks": 0}
        except Exception:
            return {"ok": 0, "reason": str(raw)}
    except Exception as exc:  # noqa: BLE001
        raise EzSolverError(f"inject token failed: {exc}") from exc


def make_get_turnstile_token(
    client: EzSolverClient,
    get_page: Callable[[], Any],
    *,
    prefer_existing: bool = True,
    log: Optional[LogFn] = None,
    fallback_fn: Optional[TokenFn] = None,
    fixed_sitekey: str = "",
    extract_retries: int = 5,
    extract_retry_delay: float = 1.0,
    confirm_with_legacy: bool = True,
) -> TokenFn:
    """Drop-in replacement for grok_register_ttk.getTurnstileToken.

    EzSolver solves in a *separate* browser. Many sites (incl. stricter CF setups)
    reject off-session tokens when only the hidden input is filled. Strategy:
      1) remote solve + deep inject (fields + getResponse + render callbacks)
      2) optional in-page legacy click confirm (same browser as registration)
      3) hard fallback to legacy if remote fails / token looks invalid
    """

    log = log or _noop_log
    fixed_sitekey = str(fixed_sitekey or "").strip()
    extract_retries = max(1, int(extract_retries or 5))

    def getTurnstileToken(log_callback=None, cancel_callback=None):  # noqa: N802
        def _log(msg: str) -> None:
            if log_callback:
                log_callback(msg)
            else:
                log(msg)

        def _fallback(reason: str) -> str:
            if fallback_fn is None:
                raise EzSolverError(reason)
            _log(f"[!] EzSolver path failed ({reason}); fallback to legacy Turnstile click")
            return fallback_fn(log_callback=log_callback, cancel_callback=cancel_callback)

        if cancel_callback and cancel_callback():
            raise EzSolverError("cancelled")

        page = get_page()
        if page is None:
            raise EzSolverError("page not ready for Turnstile (EzSolver)")

        # Install hook ASAP so later page render() callbacks are captured.
        try:
            install_render_hook(page)
        except Exception:
            pass

        if prefer_existing:
            existing = read_existing_token(page)
            if is_plausible_token(existing):
                _log(f"[*] Turnstile already has token len={len(existing)} (skip EzSolver)")
                return existing

        sitekey = fixed_sitekey
        siteurl = ""
        source = "fixed" if sitekey else ""
        info: dict[str, str] = {}

        if not sitekey:
            for attempt in range(1, extract_retries + 1):
                if cancel_callback and cancel_callback():
                    raise EzSolverError("cancelled")
                try:
                    info = extract_sitekey(page, install_hook=(attempt == 1))
                except Exception as exc:  # noqa: BLE001
                    _log(f"[Debug] sitekey extract error attempt={attempt}: {exc}")
                    info = {"sitekey": "", "siteurl": "", "source": "", "score": "0"}
                sitekey = str(info.get("sitekey") or "").strip()
                siteurl = str(info.get("siteurl") or "").strip()
                source = str(info.get("source") or "").strip()
                if sitekey and is_plausible_sitekey(sitekey):
                    break
                if sitekey and not is_plausible_sitekey(sitekey):
                    _log(
                        f"[Debug] rejected weak sitekey attempt={attempt} "
                        f"len={len(sitekey)} source={source} key={sitekey[:24]}"
                    )
                    sitekey = ""
                else:
                    _log(f"[Debug] sitekey not found attempt={attempt}/{extract_retries}")
                if attempt < extract_retries:
                    time.sleep(extract_retry_delay)

        if not siteurl:
            try:
                siteurl = str(getattr(page, "url", "") or "")
            except Exception:
                siteurl = ""
            if not siteurl and info.get("siteurl"):
                siteurl = str(info.get("siteurl") or "")
        siteurl = normalize_siteurl(siteurl)

        remote_token = ""
        if sitekey and siteurl:
            client.log = _log
            urls = siteurl_variants(siteurl)
            last_err = ""
            for i, try_url in enumerate(urls, 1):
                if cancel_callback and cancel_callback():
                    raise EzSolverError("cancelled")
                _log(
                    f"[*] EzSolver solving Turnstile source={source or '?'} "
                    f"try={i}/{len(urls)} sitekey_len={len(sitekey)} "
                    f"sitekey={sitekey[:24]}... url={try_url[:90]}"
                )
                try:
                    remote_token = client.solve(
                        sitekey=sitekey,
                        siteurl=try_url,
                        cancel_callback=cancel_callback,
                    )
                except Exception as exc:  # noqa: BLE001
                    last_err = str(exc)
                    _log(f"[!] EzSolver solve error try={i}: {exc}")
                    remote_token = ""
                if remote_token and not is_plausible_token(remote_token):
                    _log(
                        f"[!] EzSolver token looks invalid len={len(remote_token)} "
                        f"prefix={remote_token[:12]!r}"
                    )
                    remote_token = ""
                if remote_token:
                    break
            if not remote_token and last_err:
                _log(f"[!] all EzSolver url variants failed; last={last_err}")

            if remote_token:
                try:
                    install_render_hook(page)
                    inj = inject_token(page, remote_token)
                    _log(
                        f"[*] EzSolver deep-inject ok={inj.get('ok')} "
                        f"filled={inj.get('filled')} callbacks={inj.get('callbacks')} "
                        f"len={inj.get('len')}"
                    )
                    if not inj.get("callbacks"):
                        _log(
                            "[!] no page turnstile callback captured; "
                            "SPA may ignore input-only token"
                        )
                except Exception as exc:  # noqa: BLE001
                    _log(f"[!] inject failed: {exc}")
        else:
            _log("[!] skip remote solve: missing sitekey or siteurl")

        # Confirm on the *registration* browser widget. Off-session tokens often
        # fail server-side for xAI/CF managed challenges; same-page click is reliable.
        if confirm_with_legacy and fallback_fn is not None:
            _log("[*] EzSolver confirm: run legacy in-page Turnstile click")
            try:
                legacy_token = fallback_fn(
                    log_callback=log_callback, cancel_callback=cancel_callback
                )
                legacy_token = str(legacy_token or "").strip()
                if is_plausible_token(legacy_token):
                    try:
                        inject_token(page, legacy_token)
                    except Exception:
                        pass
                    _log(
                        f"[*] legacy confirm token accepted len={len(legacy_token)} "
                        f"(prefer over remote for pass-rate)"
                    )
                    return legacy_token
                _log("[!] legacy confirm returned empty/invalid token")
            except Exception as exc:  # noqa: BLE001
                _log(f"[!] legacy confirm failed: {exc}")

        if remote_token and is_plausible_token(remote_token):
            # Re-apply remote token if legacy did not produce a better one.
            try:
                inject_token(page, remote_token)
            except Exception:
                pass
            page_token = read_existing_token(page)
            if is_plausible_token(page_token):
                return page_token
            return remote_token

        return _fallback("no usable Turnstile token from EzSolver")

    return getTurnstileToken
