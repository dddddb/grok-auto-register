"""CPA remote health server.

List / probe / refresh / delete auth files on a remote CLIProxyAPI (CPA)
instance via management API:

  GET    /v0/management/auth-files
  GET    /v0/management/auth-files/download?name=
  DELETE /v0/management/auth-files?name=
  POST   /v0/management/auth-files?name=   (upload raw JSON body)

UI: http://127.0.0.1:8765/
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import mimetypes
import ssl
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# Allow `python scripts/cpa_health_server.py` from repo root
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from cpa_xai.probe import probe_mini_response, probe_models  # noqa: E402
from cpa_xai.schema import (  # noqa: E402
    CLIENT_ID,
    DEFAULT_BASE_URL,
    DEFAULT_TOKEN_ENDPOINT,
    expired_from_access_token,
)

DEFAULT_HOST = "127.0.0.1"
# 8765 在部分 Windows 上被输入法/系统占用，改用更高端口
DEFAULT_PORT = 18765
DEFAULT_CPA_BASE = "http://127.0.0.1:8317"
STATIC_DIR = Path(__file__).resolve().parent / "cpa_health_static"

_STATE_LOCK = threading.Lock()
_LAST_PROBE: dict[str, Any] = {
    "started_at": None,
    "finished_at": None,
    "running": False,
    "total": 0,
    "done": 0,
    "results": {},
}
_CONFIG: dict[str, Any] = {
    "cpa_base": DEFAULT_CPA_BASE,
    "management_key": "",
    "host": DEFAULT_HOST,
    "port": DEFAULT_PORT,
    "insecure_tls": False,
    "timeout": 30.0,
}


def _now_iso() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cpa_base() -> str:
    return str(_CONFIG.get("cpa_base") or DEFAULT_CPA_BASE).rstrip("/")


def _mgmt_key() -> str:
    return str(_CONFIG.get("management_key") or "").strip()


def _safe_name(name: str) -> str | None:
    if not name or "/" in name or "\\" in name or ".." in name:
        return None
    base = Path(name).name
    if not base or not base.endswith(".json"):
        return None
    return base


def _ssl_context() -> ssl.SSLContext | None:
    if not _CONFIG.get("insecure_tls"):
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _mgmt_headers(*, content_type: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "cpa-health/2.0",
    }
    key = _mgmt_key()
    if key:
        headers["Authorization"] = f"Bearer {key}"
        headers["X-Management-Key"] = key
    if content_type:
        headers["Content-Type"] = content_type
    return headers


def _http_json(
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float | None = None,
    expect_json: bool = True,
) -> dict[str, Any]:
    timeout = float(timeout if timeout is not None else _CONFIG.get("timeout") or 30.0)
    req = urllib.request.Request(
        url,
        data=body,
        headers=headers or {},
        method=method.upper(),
    )
    ctx = _ssl_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read()
            status = getattr(resp, "status", 200) or 200
            text = raw.decode("utf-8", errors="replace")
            if not expect_json:
                return {"ok": True, "status": status, "raw": text, "data": text}
            if not text.strip():
                return {"ok": True, "status": status, "data": {}, "raw": text}
            try:
                data = json.loads(text)
            except Exception:
                return {
                    "ok": False,
                    "status": status,
                    "error": f"non-json response: {text[:300]}",
                    "raw": text[:500],
                }
            return {"ok": True, "status": status, "data": data, "raw": text}
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        parsed: Any = None
        try:
            parsed = json.loads(err_body) if err_body.strip() else None
        except Exception:
            parsed = None
        msg = ""
        if isinstance(parsed, dict):
            msg = str(parsed.get("error") or parsed.get("message") or "")
        return {
            "ok": False,
            "status": e.code,
            "error": msg or err_body[:500] or f"HTTP {e.code}",
            "data": parsed if isinstance(parsed, dict) else None,
            "raw": err_body[:800],
        }
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "status": 0, "error": str(e)}


def _mgmt_url(path: str, query: dict[str, str] | None = None) -> str:
    base = _cpa_base()
    if not path.startswith("/"):
        path = "/" + path
    url = f"{base}{path}"
    if query:
        url += "?" + urllib.parse.urlencode(query)
    return url


def cpa_list_auth_files() -> dict[str, Any]:
    url = _mgmt_url("/v0/management/auth-files")
    return _http_json("GET", url, headers=_mgmt_headers())


def cpa_download_auth_file(name: str) -> dict[str, Any]:
    url = _mgmt_url("/v0/management/auth-files/download", {"name": name})
    r = _http_json("GET", url, headers=_mgmt_headers())
    if not r.get("ok"):
        return r
    data = r.get("data")
    if isinstance(data, dict):
        return {"ok": True, "status": r.get("status"), "payload": data}
    return {"ok": False, "status": r.get("status"), "error": "download is not a JSON object"}


def cpa_delete_auth_file(name: str) -> dict[str, Any]:
    url = _mgmt_url("/v0/management/auth-files", {"name": name})
    return _http_json("DELETE", url, headers=_mgmt_headers())


def cpa_upload_auth_file(name: str, payload: dict[str, Any]) -> dict[str, Any]:
    url = _mgmt_url("/v0/management/auth-files", {"name": name})
    body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    return _http_json(
        "POST",
        url,
        body=body,
        headers=_mgmt_headers(content_type="application/json"),
    )


def cpa_ping() -> dict[str, Any]:
    r = cpa_list_auth_files()
    if r.get("ok"):
        data = r.get("data") or {}
        files = data.get("files") if isinstance(data, dict) else None
        n = len(files) if isinstance(files, list) else 0
        return {
            "ok": True,
            "cpa_base": _cpa_base(),
            "account_count": n,
            "status": r.get("status"),
        }
    return {
        "ok": False,
        "cpa_base": _cpa_base(),
        "error": r.get("error") or "unreachable",
        "status": r.get("status") or 0,
    }


def _file_entry_to_account(entry: dict[str, Any], probe_map: dict[str, Any]) -> dict[str, Any]:
    name = str(entry.get("name") or entry.get("filename") or "").strip()
    email = str(entry.get("email") or "").strip()
    if not email and name.startswith("xai-") and name.endswith(".json"):
        email = name[len("xai-") : -len(".json")]
    provider = str(entry.get("provider") or entry.get("type") or "").strip()
    status = str(entry.get("status") or "").strip()
    status_message = str(entry.get("status_message") or entry.get("error") or "").strip()
    unavailable = bool(entry.get("unavailable"))
    disabled = bool(entry.get("disabled"))
    modtime = str(entry.get("modtime") or entry.get("mtime") or entry.get("updated_at") or "")
    size = entry.get("size") or 0
    try:
        size = int(size)
    except (TypeError, ValueError):
        size = 0

    runtime_alive: bool | None = None
    if disabled:
        runtime_alive = False
    elif unavailable or status.lower() in {"error", "fail", "failed", "dead"}:
        runtime_alive = False
    elif status.lower() in {"ok", "ready", "active", "healthy"}:
        runtime_alive = True

    pr = probe_map.get(name) or {}
    return {
        "filename": name,
        "email": email,
        "type": provider or "unknown",
        "provider": provider,
        "disabled": disabled,
        "unavailable": unavailable,
        "runtime_status": status,
        "runtime_message": status_message,
        "runtime_alive": runtime_alive,
        "source": str(entry.get("source") or ""),
        "expired": str(entry.get("expired") or ""),
        "last_refresh": str(entry.get("last_refresh") or ""),
        "sub": str(entry.get("sub") or ""),
        "base_url": str(entry.get("base_url") or DEFAULT_BASE_URL),
        "has_access_token": True,
        "has_refresh_token": True,
        "size": size,
        "mtime": modtime,
        "probe": pr or None,
    }


def list_accounts() -> dict[str, Any]:
    """List accounts from remote CPA management API."""
    r = cpa_list_auth_files()
    if not r.get("ok"):
        return {
            "ok": False,
            "error": r.get("error") or "list auth-files failed",
            "status": r.get("status") or 0,
            "cpa_base": _cpa_base(),
            "count": 0,
            "accounts": [],
        }

    data = r.get("data")
    files: list[Any] = []
    if isinstance(data, dict):
        files = data.get("files") or data.get("data") or data.get("items") or []
    elif isinstance(data, list):
        files = data
    if not isinstance(files, list):
        files = []

    with _STATE_LOCK:
        probe_map = dict(_LAST_PROBE.get("results") or {})

    items: list[dict[str, Any]] = []
    for ent in files:
        if not isinstance(ent, dict):
            continue
        name = str(ent.get("name") or ent.get("filename") or "")
        if not _safe_name(name):
            continue
        items.append(_file_entry_to_account(ent, probe_map))

    items.sort(key=lambda x: (x.get("email") or x.get("filename") or "").lower())
    return {
        "ok": True,
        "cpa_base": _cpa_base(),
        "count": len(items),
        "accounts": items,
    }


def refresh_token_payload(payload: dict[str, Any], *, proxy: str | None = None) -> dict[str, Any]:
    rt = str(payload.get("refresh_token") or "").strip()
    if not rt:
        return {"ok": False, "error": "missing refresh_token"}

    endpoint = str(payload.get("token_endpoint") or DEFAULT_TOKEN_ENDPOINT).strip()
    form = urllib.parse.urlencode(
        {
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "client_id": CLIENT_ID,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=form,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "cpa-health/2.0",
        },
        method="POST",
    )
    handlers: list[Any] = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers) if handlers else urllib.request.build_opener()
    try:
        with opener.open(req, timeout=30.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err = e.read().decode("utf-8", errors="replace")[:500]
        return {"ok": False, "status": e.code, "error": err}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "status": 0, "error": str(e)}

    access = str(body.get("access_token") or "").strip()
    if not access:
        return {"ok": False, "error": "no access_token in refresh response", "body": body}

    new_payload = dict(payload)
    new_payload["access_token"] = access
    if body.get("refresh_token"):
        new_payload["refresh_token"] = str(body["refresh_token"]).strip()
    if body.get("id_token"):
        new_payload["id_token"] = str(body["id_token"]).strip()
    if body.get("expires_in") is not None:
        try:
            new_payload["expires_in"] = int(body["expires_in"])
        except (TypeError, ValueError):
            pass
    try:
        exp_s, exp_in, sub = expired_from_access_token(access)
        if exp_s:
            new_payload["expired"] = exp_s
        if exp_in:
            new_payload["expires_in"] = exp_in
        if sub and not new_payload.get("sub"):
            new_payload["sub"] = sub
    except Exception:
        pass
    new_payload["last_refresh"] = _now_iso()
    return {"ok": True, "payload": new_payload, "raw": body}


def _classify_error(raw: str, status: int = 0) -> str:
    s = (raw or "").strip()
    low = s.lower()
    if "permission-denied" in low or "access to the chat endpoint is denied" in low:
        return "聊天权限被拒（permission-denied），账号已不可用"
    if "invalid_grant" in low or ("refresh_token" in low and "invalid" in low):
        return "刷新令牌失效，需要重新登录授权"
    if status in (401, 403) and not s:
        return f"HTTP {status} 未授权/拒绝"
    if not s and status:
        return f"HTTP {status}"
    return s or "未知错误"


def _err_kind(raw: str, status: int = 0) -> str:
    """permanent | transient | unknown — only permanent counts as 失效."""
    low = (raw or "").lower()
    st = int(status or 0)
    if (
        "permission-denied" in low
        or "chat endpoint is denied" in low
        or "invalid_grant" in low
        or ("refresh_token" in low and "invalid" in low)
        or "revoked" in low
        or "token has been expired or revoked" in low
    ):
        return "permanent"
    if st in (401, 403):
        return "permanent"
    if st in (0, 408, 425, 429, 500, 502, 503, 504):
        return "transient"
    if any(
        x in low
        for x in (
            "timeout",
            "timed out",
            "temporarily",
            "connection",
            "reset by peer",
            "broken pipe",
            "rate limit",
            "too many requests",
            "overloaded",
            "unavailable",
            "try again",
            "eof",
        )
    ):
        return "transient"
    return "unknown"


def _set_verdict(result: dict[str, Any], verdict: str, *, reason: str, error: str = "") -> dict[str, Any]:
    # alive only when confirmed working; dead only when permanently unusable
    result["verdict"] = verdict
    result["reason"] = reason
    result["ok"] = verdict == "alive"
    result["alive"] = verdict == "alive"
    result["dead"] = verdict == "dead"
    result["error"] = error if verdict != "alive" else ""
    return result


def _probe_with_retry(
    fn: Any,
    *args: Any,
    retries: int = 1,
    **kwargs: Any,
) -> dict[str, Any]:
    last: dict[str, Any] = {"ok": False, "status": 0, "error": "no attempt"}
    for i in range(retries + 1):
        last = fn(*args, **kwargs)
        if last.get("ok"):
            return last
        kind = _err_kind(str(last.get("error") or ""), int(last.get("status") or 0))
        if kind != "transient" or i >= retries:
            return last
        time.sleep(0.6 * (i + 1))
    return last


def probe_one(
    filename: str,
    *,
    auto_refresh: bool = True,
    deep: bool = True,
    write_back: bool = True,
    proxy: str | None = None,
) -> dict[str, Any]:
    """Probe one auth file on remote CPA.

    Verdict:
      alive     — confirmed usable (chat ok, or models ok when deep=False)
      dead      — permanently unusable (auth revoked / permission-denied / invalid_grant)
      uncertain — transient/unknown failure; do NOT treat as 失效 for bulk delete
    """
    name = _safe_name(filename)
    if not name:
        return {
            "ok": False,
            "filename": filename,
            "alive": False,
            "dead": False,
            "verdict": "uncertain",
            "error": "无效文件名",
            "reason": "bad_name",
        }

    result: dict[str, Any] = {
        "filename": name,
        "email": name,
        "ok": False,
        "alive": False,
        "dead": False,
        "verdict": "uncertain",
        "refreshed": False,
        "status": 0,
        "error": "",
        "model_ids": [],
        "has_grok_45": False,
        "probe_at": _now_iso(),
        "deep": None,
        "reason": "",
        "cpa_base": _cpa_base(),
    }

    dl = cpa_download_auth_file(name)
    if not dl.get("ok"):
        st = int(dl.get("status") or 0)
        err = f"下载认证失败: {dl.get('error') or st}"
        result["status"] = st
        # 404 = file gone on CPA → permanent; else network/mgmt glitch
        if st == 404:
            return _set_verdict(result, "dead", reason="download_404", error=err)
        return _set_verdict(result, "uncertain", reason="download_failed", error=err)

    payload = dl.get("payload") or {}
    if not isinstance(payload, dict):
        return _set_verdict(result, "dead", reason="bad_payload", error="认证文件不是 JSON 对象")

    email = str(payload.get("email") or name)
    result["email"] = email
    base_url = str(payload.get("base_url") or DEFAULT_BASE_URL).rstrip("/")
    access = str(payload.get("access_token") or "").strip()
    refresh_tok = str(payload.get("refresh_token") or "").strip()
    acc_type = str(payload.get("type") or payload.get("provider") or "").lower()
    result["type"] = acc_type or "unknown"
    result["has_access_token"] = bool(access)
    result["has_refresh_token"] = bool(refresh_tok)
    result["expired"] = str(payload.get("expired") or "")
    result["last_refresh"] = str(payload.get("last_refresh") or "")

    if not access and not refresh_tok:
        return _set_verdict(result, "dead", reason="no_token", error="缺少 access_token 与 refresh_token")

    is_xai = acc_type in {"", "xai"} or name.startswith("xai-")
    refresh_permanent_fail = False

    def _maybe_refresh() -> bool:
        """Try refresh. Returns True if got a new access token."""
        nonlocal access, payload, refresh_permanent_fail
        if not auto_refresh:
            return False
        if not str(payload.get("refresh_token") or "").strip():
            return False
        rr = refresh_token_payload(payload, proxy=proxy)
        if not rr.get("ok"):
            raw = str(rr.get("error") or "")
            st = int(rr.get("status") or 0)
            result["refresh_error"] = _classify_error(raw, st)
            if _err_kind(raw, st) == "permanent":
                refresh_permanent_fail = True
            return False
        new_payload = rr["payload"]
        access = str(new_payload.get("access_token") or "").strip()
        payload = new_payload
        result["refreshed"] = True
        result["last_refresh"] = str(new_payload.get("last_refresh") or "")
        result["expired"] = str(new_payload.get("expired") or "")
        if write_back:
            up = cpa_upload_auth_file(name, new_payload)
            if up.get("ok"):
                result["written"] = True
            else:
                result["write_error"] = str(up.get("error") or up.get("status") or "upload failed")
        return bool(access)

    # No access but have refresh → must refresh first
    if not access:
        if not _maybe_refresh() or not access:
            if refresh_permanent_fail:
                return _set_verdict(
                    result,
                    "dead",
                    reason="invalid_grant",
                    error=str(result.get("refresh_error") or "刷新令牌失效"),
                )
            return _set_verdict(
                result,
                "uncertain",
                reason="refresh_failed",
                error=str(result.get("refresh_error") or "缺少 access_token 且刷新失败"),
            )

    pr = _probe_with_retry(probe_models, access, base_url=base_url, proxy=proxy)
    if auto_refresh and (not pr.get("ok")) and _err_kind(str(pr.get("error") or ""), int(pr.get("status") or 0)) == "permanent":
        if _maybe_refresh():
            pr = _probe_with_retry(probe_models, access, base_url=base_url, proxy=proxy)

    result["model_ids"] = pr.get("model_ids") or []
    result["has_grok_45"] = bool(pr.get("has_grok_45"))
    result["models_ok"] = bool(pr.get("ok"))
    result["models_status"] = pr.get("status") or 0

    if deep and is_xai:
        ch = _probe_with_retry(probe_mini_response, access, base_url=base_url, proxy=proxy)
        ch_err = str(ch.get("error") or "")
        ch_kind = _err_kind(ch_err, int(ch.get("status") or 0))
        # Auth fail and not yet refreshed → refresh once, re-probe
        if (
            auto_refresh
            and not result.get("refreshed")
            and not ch.get("ok")
            and ch_kind == "permanent"
            and "permission-denied" not in ch_err.lower()
            and "chat endpoint is denied" not in ch_err.lower()
        ):
            if _maybe_refresh():
                ch = _probe_with_retry(probe_mini_response, access, base_url=base_url, proxy=proxy)
                ch_err = str(ch.get("error") or "")
                ch_kind = _err_kind(ch_err, int(ch.get("status") or 0))

        result["deep"] = {
            "ok": bool(ch.get("ok")),
            "status": ch.get("status"),
            "model": ch.get("model"),
            "text": (ch.get("text") or "")[:200],
            "error": ch.get("error") or "",
        }
        result["status"] = ch.get("status") or pr.get("status") or 0

        if ch.get("ok"):
            return _set_verdict(result, "alive", reason="chat_ok")

        # Refresh token itself is dead
        if refresh_permanent_fail:
            return _set_verdict(
                result,
                "dead",
                reason="invalid_grant",
                error=str(result.get("refresh_error") or _classify_error(ch_err, int(ch.get("status") or 0))),
            )

        low = ch_err.lower()
        if "permission-denied" in low or "chat endpoint is denied" in low:
            msg = _classify_error(ch_err, int(ch.get("status") or 0))
            if pr.get("ok"):
                msg = "聊天权限被拒（permission-denied），账号已不可用（/models 仍可用）"
            return _set_verdict(result, "dead", reason="permission_denied", error=msg)

        if ch_kind == "permanent":
            return _set_verdict(
                result,
                "dead",
                reason="auth_failed",
                error=_classify_error(ch_err, int(ch.get("status") or 0)),
            )

        # Transient / unknown: NOT dead — avoid false 失效 deletes
        reason = "chat_transient" if ch_kind == "transient" else "chat_failed"
        return _set_verdict(
            result,
            "uncertain",
            reason=reason,
            error=_classify_error(ch_err, int(ch.get("status") or 0)),
        )

    result["status"] = pr.get("status") or 0
    result["deep"] = None
    if pr.get("ok"):
        return _set_verdict(result, "alive", reason="models_ok")

    if refresh_permanent_fail:
        return _set_verdict(
            result,
            "dead",
            reason="invalid_grant",
            error=str(result.get("refresh_error") or _classify_error(str(pr.get("error") or ""), int(pr.get("status") or 0))),
        )

    pr_err = str(pr.get("error") or "")
    pr_kind = _err_kind(pr_err, int(pr.get("status") or 0))
    if pr_kind == "permanent":
        return _set_verdict(
            result,
            "dead",
            reason="auth_failed",
            error=_classify_error(pr_err, int(pr.get("status") or 0)),
        )
    reason = "models_transient" if pr_kind == "transient" else "models_failed"
    return _set_verdict(
        result,
        "uncertain",
        reason=reason,
        error=_classify_error(pr_err, int(pr.get("status") or 0)),
    )


def delete_files(filenames: list[str]) -> dict[str, Any]:
    deleted: list[str] = []
    missing: list[str] = []
    errors: list[dict[str, str]] = []
    for raw in filenames:
        name = _safe_name(raw)
        if not name:
            errors.append({"filename": raw, "error": "invalid filename"})
            continue
        r = cpa_delete_auth_file(name)
        if r.get("ok"):
            deleted.append(name)
            with _STATE_LOCK:
                _LAST_PROBE.get("results", {}).pop(name, None)
            continue
        status = int(r.get("status") or 0)
        err = str(r.get("error") or f"HTTP {status}")
        if status == 404:
            missing.append(name)
        else:
            errors.append({"filename": name, "error": err})
    return {"ok": not errors, "deleted": deleted, "missing": missing, "errors": errors}


def run_probe_batch(
    filenames: list[str] | None,
    *,
    auto_refresh: bool = True,
    deep: bool = True,
    write_back: bool = True,
    workers: int = 8,
    proxy: str | None = None,
) -> dict[str, Any]:
    if filenames is None:
        listed = list_accounts()
        if not listed.get("ok"):
            return {
                "ok": False,
                "error": listed.get("error") or "list accounts failed",
                "status": listed.get("status") or 0,
            }
        names = [a["filename"] for a in listed.get("accounts") or [] if a.get("filename")]
    else:
        names = []
        for f in filenames:
            n = _safe_name(f)
            if n:
                names.append(n)

    with _STATE_LOCK:
        if _LAST_PROBE.get("running"):
            return {"ok": False, "error": "probe already running", "running": True}
        _LAST_PROBE["running"] = True
        _LAST_PROBE["started_at"] = _now_iso()
        _LAST_PROBE["finished_at"] = None
        _LAST_PROBE["total"] = len(names)
        _LAST_PROBE["done"] = 0

    workers = max(1, min(int(workers or 8), 32))
    results: dict[str, Any] = {}

    def _work(name: str) -> dict[str, Any]:
        try:
            r = probe_one(
                name,
                auto_refresh=auto_refresh,
                deep=deep,
                write_back=write_back,
                proxy=proxy,
            )
        except Exception as e:  # noqa: BLE001
            r = {
                "filename": name,
                "ok": False,
                "alive": False,
                "dead": False,
                "verdict": "uncertain",
                "error": str(e),
                "reason": "exception",
                "probe_at": _now_iso(),
            }
        with _STATE_LOCK:
            _LAST_PROBE["results"][name] = r
            _LAST_PROBE["done"] = int(_LAST_PROBE.get("done") or 0) + 1
        return r

    t0 = time.time()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(_work, n): n for n in names}
            for fut in concurrent.futures.as_completed(futs):
                name = futs[fut]
                try:
                    results[name] = fut.result()
                except Exception as e:  # noqa: BLE001
                    results[name] = {
                        "filename": name,
                        "ok": False,
                        "alive": False,
                        "dead": False,
                        "verdict": "uncertain",
                        "error": str(e),
                        "reason": "exception",
                        "probe_at": _now_iso(),
                    }
    finally:
        with _STATE_LOCK:
            _LAST_PROBE["running"] = False
            _LAST_PROBE["finished_at"] = _now_iso()

    alive_n = sum(1 for r in results.values() if r.get("verdict") == "alive" or r.get("alive"))
    dead_n = sum(1 for r in results.values() if r.get("verdict") == "dead" or r.get("dead"))
    uncertain_n = len(results) - alive_n - dead_n
    return {
        "ok": True,
        "total": len(results),
        "alive": alive_n,
        "dead": dead_n,
        "uncertain": uncertain_n,
        "elapsed_sec": round(time.time() - t0, 2),
        "cpa_base": _cpa_base(),
        "results": results,
    }


def _json_response(handler: BaseHTTPRequestHandler, code: int, obj: Any) -> None:
    data = json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.end_headers()
    handler.wfile.write(data)


def _read_body(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    length = int(handler.headers.get("Content-Length") or 0)
    if length <= 0:
        return {}
    raw = handler.rfile.read(length)
    if not raw:
        return {}
    try:
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _apply_body_config(body: dict[str, Any]) -> None:
    if body.get("cpa_base") is not None:
        _CONFIG["cpa_base"] = str(body["cpa_base"]).strip().rstrip("/")
    if body.get("cpa_url") is not None:
        _CONFIG["cpa_base"] = str(body["cpa_url"]).strip().rstrip("/")
    if body.get("base_url") is not None and not body.get("cpa_base") and not body.get("cpa_url"):
        v = str(body["base_url"]).strip().rstrip("/")
        if v and "cli-chat-proxy" not in v:
            _CONFIG["cpa_base"] = v
    if body.get("management_key") is not None:
        _CONFIG["management_key"] = str(body["management_key"]).strip()
    if body.get("api_key") is not None and body.get("management_key") is None:
        _CONFIG["management_key"] = str(body["api_key"]).strip()
    if "insecure_tls" in body:
        _CONFIG["insecure_tls"] = bool(body.get("insecure_tls"))


def _serve_static(handler: BaseHTTPRequestHandler, rel: str) -> None:
    if rel in ("", "/"):
        rel = "/index.html"
    name = rel.lstrip("/").replace("\\", "/")
    if ".." in name or name.startswith("/"):
        handler.send_error(400, "bad path")
        return
    path = (STATIC_DIR / name).resolve()
    try:
        path.relative_to(STATIC_DIR.resolve())
    except ValueError:
        handler.send_error(403, "forbidden")
        return
    if not path.is_file():
        handler.send_error(404, "not found")
        return
    data = path.read_bytes()
    ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
    if path.suffix == ".html":
        ctype = "text/html; charset=utf-8"
    elif path.suffix == ".js":
        ctype = "application/javascript; charset=utf-8"
    elif path.suffix == ".css":
        ctype = "text/css; charset=utf-8"
    handler.send_response(200)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(data)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path or "/"
        try:
            if path == "/api/config":
                ping = cpa_ping()
                _json_response(
                    self,
                    200,
                    {
                        "cpa_base": _cpa_base(),
                        "has_management_key": bool(_mgmt_key()),
                        "management_key_set": bool(_mgmt_key()),
                        "insecure_tls": bool(_CONFIG.get("insecure_tls")),
                        "account_count": int(ping.get("account_count") or 0) if ping.get("ok") else 0,
                        "reachable": bool(ping.get("ok")),
                        "reach_error": ping.get("error") or "",
                        "host": _CONFIG["host"],
                        "port": _CONFIG["port"],
                        "static_dir": str(STATIC_DIR),
                    },
                )
                return
            if path == "/api/ping":
                out = cpa_ping()
                code = 200 if out.get("ok") else 502
                _json_response(self, code, out)
                return
            if path == "/api/last-probe":
                with _STATE_LOCK:
                    snap = {
                        "started_at": _LAST_PROBE.get("started_at"),
                        "finished_at": _LAST_PROBE.get("finished_at"),
                        "running": bool(_LAST_PROBE.get("running")),
                        "total": int(_LAST_PROBE.get("total") or 0),
                        "done": int(_LAST_PROBE.get("done") or 0),
                        "results": dict(_LAST_PROBE.get("results") or {}),
                    }
                _json_response(self, 200, snap)
                return
            if path == "/api/accounts":
                out = list_accounts()
                code = 200 if out.get("ok") else 502
                _json_response(self, code, out)
                return
            if path.startswith("/api/"):
                _json_response(self, 404, {"ok": False, "error": "not found"})
                return
            _serve_static(self, path)
        except Exception as e:  # noqa: BLE001
            _json_response(
                self,
                500,
                {"ok": False, "error": str(e), "trace": traceback.format_exc()[-800:]},
            )

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path or "/"
        body = _read_body(self)
        try:
            if path in ("/api/config", "/api/accounts", "/api/probe", "/api/delete", "/api/ping"):
                _apply_body_config(body)

            if path == "/api/ping":
                out = cpa_ping()
                code = 200 if out.get("ok") else 502
                _json_response(self, code, out)
                return

            if path == "/api/accounts":
                out = list_accounts()
                code = 200 if out.get("ok") else 502
                _json_response(self, code, out)
                return

            if path == "/api/probe":
                filenames = body.get("filenames")
                if filenames is not None and not isinstance(filenames, list):
                    _json_response(self, 400, {"ok": False, "error": "filenames must be list"})
                    return
                out = run_probe_batch(
                    filenames,
                    auto_refresh=bool(body.get("auto_refresh", True)),
                    deep=bool(body.get("deep", True)),
                    write_back=bool(body.get("write_back", True)),
                    workers=int(body.get("workers") or 8),
                    proxy=(str(body["proxy"]).strip() if body.get("proxy") else None),
                )
                code = 200 if out.get("ok") else (409 if out.get("running") else 502)
                _json_response(self, code, out)
                return

            if path == "/api/delete":
                filenames = body.get("filenames")
                if not isinstance(filenames, list) or not filenames:
                    _json_response(
                        self, 400, {"ok": False, "error": "filenames list required"}
                    )
                    return
                out = delete_files([str(x) for x in filenames])
                _json_response(self, 200, out)
                return

            if path == "/api/config":
                ping = cpa_ping()
                _json_response(
                    self,
                    200,
                    {
                        "ok": True,
                        "cpa_base": _cpa_base(),
                        "has_management_key": bool(_mgmt_key()),
                        "insecure_tls": bool(_CONFIG.get("insecure_tls")),
                        "account_count": int(ping.get("account_count") or 0) if ping.get("ok") else 0,
                        "reachable": bool(ping.get("ok")),
                        "reach_error": ping.get("error") or "",
                    },
                )
                return

            _json_response(self, 404, {"ok": False, "error": "not found"})
        except Exception as e:  # noqa: BLE001
            _json_response(
                self,
                500,
                {"ok": False, "error": str(e), "trace": traceback.format_exc()[-800:]},
            )


def main() -> None:
    ap = argparse.ArgumentParser(description="Remote CPA account health UI server")
    ap.add_argument(
        "--cpa-url",
        "--cpa-base",
        dest="cpa_base",
        default=DEFAULT_CPA_BASE,
        help="CPA base URL (default: http://127.0.0.1:8317)",
    )
    ap.add_argument(
        "--management-key",
        "--api-key",
        dest="management_key",
        default="",
        help="CPA management key (Authorization / X-Management-Key)",
    )
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument(
        "--insecure",
        action="store_true",
        help="Skip TLS certificate verification for CPA HTTPS",
    )
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args()

    _CONFIG["cpa_base"] = str(args.cpa_base).strip().rstrip("/")
    _CONFIG["management_key"] = str(args.management_key or "").strip()
    _CONFIG["host"] = args.host
    _CONFIG["port"] = args.port
    _CONFIG["insecure_tls"] = bool(args.insecure)
    _CONFIG["timeout"] = float(args.timeout)

    print("CPA health server (remote management API)")
    print(f"  cpa_base : {_cpa_base()}")
    print(f"  mgmt_key : {'(set)' if _mgmt_key() else '(empty)'}")
    print(f"  insecure : {_CONFIG['insecure_tls']}")
    print(f"  ui       : http://{args.host}:{args.port}/")
    print(f"  static   : {STATIC_DIR}")
    if not STATIC_DIR.is_dir():
        print(f"WARNING: static dir missing: {STATIC_DIR}", file=sys.stderr)

    ping = cpa_ping()
    if ping.get("ok"):
        print(f"  reachable: yes ({ping.get('account_count')} auth files)")
    else:
        print(f"  reachable: no - {ping.get('error') or ping.get('status')}")

    ThreadingHTTPServer.allow_reuse_address = True
    port = int(args.port)
    httpd = None
    last_err: BaseException | None = None
    for try_port in (port, port + 1, port + 2, 28765, 38765):
        try:
            httpd = ThreadingHTTPServer((args.host, try_port), Handler)
            if try_port != port:
                print(f"  port {port} busy, using {try_port}")
            port = try_port
            break
        except OSError as exc:
            last_err = exc
            httpd = None
    if httpd is None:
        raise SystemExit(f"bind failed on {args.host}:{args.port} (+fallback): {last_err}")
    print(f"  open     : http://{args.host}:{port}/")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
