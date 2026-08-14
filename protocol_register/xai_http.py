# -*- coding: utf-8 -*-
"""Pure HTTP clients for accounts.x.ai signup (no browser)."""

from __future__ import annotations

import base64
import html as html_lib
import json
import re
import secrets
import string
import uuid
from typing import Any, Callable, Optional
from urllib.parse import unquote, urljoin, urlparse

from .captcha import DEFAULT_SIGNUP_SITEKEY, DEFAULT_SIGNUP_URL, solve_turnstile
from .proto_util import (
    grpc_web_frame,
    parse_grpc_web_response,
    pb_string,
    pb_varint_field,
)
from .session import ProtocolSession

LogFn = Callable[[str], None]
CancelFn = Callable[[], bool]

AUTH_BASE = "https://accounts.x.ai/auth_mgmt.AuthManagement"
SIGNUP_URL = DEFAULT_SIGNUP_URL
SIGNUP_POST_URL = "https://accounts.x.ai/sign-up"
DEFAULT_SERVER_ACTION_ID = "7fc2b8594721621ae445b209ec87508cecb5db8f47"
EMAIL_TEMPLATE_SIGN_UP = 0
TOS_ACCEPTED_VERSION = 1

GRPC_HEADERS = {
    "content-type": "application/grpc-web+proto",
    "x-grpc-web": "1",
    "x-user-agent": "connect-es/2.1.1",
    "origin": "https://accounts.x.ai",
    "referer": SIGNUP_URL,
    "accept": "*/*",
}


def _noop(_: str) -> None:
    return None


def _raise_if_cancelled(stop_fn: Optional[CancelFn]) -> None:
    if stop_fn and stop_fn():
        raise RuntimeError("已取消")


def _gen_password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "Aa1!" + "".join(secrets.choice(alphabet) for _ in range(12))


def _gen_name() -> tuple[str, str]:
    first = [
        "Alex", "Jordan", "Taylor", "Casey", "Riley", "Morgan", "Avery", "Quinn",
        "Jamie", "Skyler",
    ]
    last = [
        "River", "Brooks", "Hayes", "Reed", "Blake", "Cole", "Drew", "Lane",
        "West", "Stone",
    ]
    return secrets.choice(first), secrets.choice(last)


def _b64url_json(segment: str) -> dict[str, Any]:
    pad = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(segment + pad)
    data = json.loads(raw.decode("utf-8"))
    return data if isinstance(data, dict) else {}


def extract_sso_from_set_cookie_url(url: str) -> str:
    """Decode auth.*. /set-cookie?q=JWT and return config.token (sso value)."""
    try:
        q = urlparse(url).query
        # q=<jwt>
        token_param = ""
        for part in q.split("&"):
            if part.startswith("q="):
                token_param = unquote(part[2:])
                break
        if not token_param:
            return ""
        parts = token_param.split(".")
        if len(parts) < 2:
            return ""
        payload = _b64url_json(parts[1])
        cfg = payload.get("config") if isinstance(payload.get("config"), dict) else {}
        tok = str(cfg.get("token") or "").strip()
        if len(tok) >= 20:
            return tok
        # nested success_url may hold next hop JWT with same token pattern
        success = str(cfg.get("success_url") or "")
        if "set-cookie?q=" in success:
            return extract_sso_from_set_cookie_url(success)
    except Exception:
        return ""
    return ""


def extract_set_cookie_urls(text: str) -> list[str]:
    if not text:
        return []
    return re.findall(
        r"https://auth\.[A-Za-z0-9.-]+/set-cookie\?q=[A-Za-z0-9_\-\.]+",
        text,
    )


def extract_action_error(text: str) -> str:
    """Extract real server-action errors; ignore RSC $undefined noise."""
    if not text:
        return ""
    # Prefer compact flight result objects: 1:{"error":"...","traceId":"..."}
    for m in re.finditer(
        r'(?m)^\d+:\{([^{}\n]{0,800})\}\s*$',
        text,
    ):
        blob = "{" + m.group(1) + "}"
        try:
            obj = json.loads(blob)
        except Exception:
            continue
        if not isinstance(obj, dict) or "error" not in obj:
            continue
        err = obj.get("error")
        if not isinstance(err, str):
            continue
        err = err.strip()
        if not err or err.startswith("$") or err in ("undefined", "null"):
            continue
        if err.startswith("http"):
            continue
        return err
    # Fallback: explicit known failures
    if "Failed to verify Cloudflare turnstile" in text:
        return "Failed to verify Cloudflare turnstile token."
    if "Cannot read properties of undefined (reading 'emailValidationCode')" in text:
        return "Cannot read properties of undefined (reading 'emailValidationCode')"
    return ""


def extract_redirect_string(text: str) -> str:
    """Success path may return a bare string flight line with redirect URL."""
    if not text:
        return ""
    # 1:"https://..."
    for m in re.finditer(r'(?m)^\d+:"(https://[^"]+)"\s*$', text):
        return m.group(1)
    # embedded
    m = re.search(r'"(https://auth\.[^"]+/set-cookie\?q=[^"]+)"', text)
    if m:
        return m.group(1)
    urls = extract_set_cookie_urls(text)
    return urls[0] if urls else ""


class XaiHttpClient:
    """accounts.x.ai pure-HTTP signup client."""

    def __init__(
        self,
        sess: Optional[ProtocolSession] = None,
        *,
        log: Optional[LogFn] = None,
        stop_fn: Optional[CancelFn] = None,
    ) -> None:
        self.sess = sess or ProtocolSession()
        self._owns_session = sess is None
        self.log = log or _noop
        self.stop_fn = stop_fn
        self.sitekey = DEFAULT_SIGNUP_SITEKEY
        self.signup_url = SIGNUP_URL
        self.server_action_id = DEFAULT_SERVER_ACTION_ID
        self.castle_pk = ""
        self.conversion_id = str(uuid.uuid4())

    def close(self) -> None:
        if self._owns_session:
            try:
                self.sess.close()
            except Exception:
                pass

    def __enter__(self) -> "XaiHttpClient":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def bootstrap(self) -> dict[str, Any]:
        _raise_if_cancelled(self.stop_fn)
        self.log(f"[协议] 访问注册页 {self.signup_url}")
        resp = self.sess.get(self.signup_url, timeout=40, allow_redirects=True)
        html = resp.text or ""
        m = re.search(
            r'(?:sitekey|data-sitekey)\s*[:=]\s*["\'](0x[0-9A-Za-z_-]{20,})["\']',
            html,
            re.I,
        )
        if m:
            self.sitekey = m.group(1)
        else:
            m2 = re.search(r"(0x4AAAAA[0-9A-Za-z_-]{10,})", html)
            if m2:
                self.sitekey = m2.group(1)
        m3 = re.search(r"(pk_[A-Za-z0-9]{10,})", html)
        if m3:
            self.castle_pk = m3.group(1)
        try:
            self._refresh_server_action_id(html)
        except Exception as exc:  # noqa: BLE001
            self.log(f"[协议] 抓取 Server Action ID 跳过: {exc}")
        info = {
            "status_code": getattr(resp, "status_code", None),
            "sitekey": self.sitekey,
            "castle_pk": self.castle_pk,
            "server_action_id": self.server_action_id,
            "cookies": self.sess.cookies_dict(),
            "html_len": len(html),
        }
        self.log(
            f"[协议] 预热完成 http={info['status_code']} "
            f"sitekey={self.sitekey[:28]} action={self.server_action_id[:16]}... "
            f"cookies={len(info['cookies'])}"
        )
        return info

    def _refresh_server_action_id(self, html: str) -> bool:
        """Pull live Next.js Server Action id from signup page JS chunks.

        xAI rotates action hashes; never prefer a hard-coded default when a
        better candidate appears near createUserAndSessionRequest.

        Returns True only when a candidate was found. The action can still be
        unchanged when the page confirms the currently configured id.
        """
        html = html_lib.unescape(html or "")
        raw_srcs = re.findall(
            r'''(?:src|href)\s*=\s*["']([^"']*?/_next/static/[^"']+?\.(?:js|txt)(?:\?[^"']*)?)["']''',
            html,
            re.I,
        )
        srcs: list[str] = []
        for raw_src in raw_srcs:
            src = urljoin(self.signup_url, raw_src)
            parsed = urlparse(src)
            if parsed.scheme not in ("http", "https"):
                continue
            if parsed.hostname not in ("accounts.x.ai", "assets.x.ai"):
                continue
            srcs.append(src)
        # de-dupe preserve order
        seen_src: set[str] = set()
        ordered: list[str] = []
        for src in srcs:
            if src in seen_src:
                continue
            seen_src.add(src)
            ordered.append(src)

        # Next emits shared runtime chunks first and route-specific chunks
        # last. Reverse before the stable priority sort so signup code is
        # usually found without downloading the entire deployment.
        ordered.reverse()

        # Prefer likely signup bundles first, then scan the rest.
        def _src_priority(src: str) -> int:
            s = src.lower()
            score = 0
            for key, pts in (
                ("17m2", 50),
                ("sign", 40),
                ("auth", 30),
                ("0zk", 25),
                ("0-kmd", 25),
                ("signup", 40),
                ("credential", 35),
                ("chunks/app", 20),
            ):
                if key in s:
                    score += pts
            return -score  # lower sorts first

        ordered.sort(key=_src_priority)

        scored: list[tuple[int, str, str]] = []  # score, id, src
        patterns = (
            re.compile(r'createServerReference\)?\(\s*"([0-9a-f]{32,64})"'),
            re.compile(r'createServerReference[^"]{0,80}"([0-9a-f]{32,64})"'),
            re.compile(r'\$ACTION_ID_([0-9a-f]{32,64})'),
            re.compile(r'"id"\s*:\s*"([0-9a-f]{40,64})"'),
        )

        def _collect_from_js(js: str, src: str) -> bool:
            if not js:
                return False
            strong = (
                "createUserAndSessionRequest" in js
                or ("turnstileToken" in js and "emailValidationCode" in js)
                or ("clearTextPassword" in js and "tosAcceptedVersion" in js)
            )
            medium = "createServerReference" in js and (
                "turnstileToken" in js or "emailValidationCode" in js
            )
            if not (strong or medium or "createServerReference" in js):
                return False
            ids: list[tuple[str, int]] = []
            for pat in patterns:
                ids.extend((m.group(1), m.start(1)) for m in pat.finditer(js))
            for aid, pos in ids:
                base = 80 if strong else (40 if medium else 10)
                near = js[max(0, pos - 600) : pos + 900]
                if "createUserAndSessionRequest" in near:
                    base += 100
                if "clearTextPassword" in near:
                    base += 35
                if "turnstileToken" in near:
                    base += 25
                if "emailValidationCode" in near:
                    base += 20
                scored.append((base, aid, src))
            return strong and len({aid for aid, _ in ids}) == 1

        # Always scan page HTML / inline scripts first
        _collect_from_js(html, "html")

        # Cap chunk downloads to keep bootstrap snappy
        max_chunks = 96
        fetched = 0
        for src in ordered[:max_chunks]:
            try:
                js = self.sess.get(src, timeout=25).text or ""
                fetched += 1
            except Exception:
                continue
            if _collect_from_js(js, src):
                break

        if not scored:
            self.log(
                f"[协议] 未从 {len(ordered)} 个 chunk 中解析到 Server Action ID "
                f"(已抓取 {fetched})，"
                f"沿用 {self.server_action_id[:16]}..."
            )
            return False

        # Best score wins; break ties by longer/newer-looking hash, skip bare default unless sole hit
        scored.sort(key=lambda x: (x[0], len(x[1])), reverse=True)
        best_score, best_id, best_src = scored[0]
        # If top hit is weak and equals default, try next non-default
        if best_id == DEFAULT_SERVER_ACTION_ID and len(scored) > 1:
            for sc, aid, src in scored[1:]:
                if aid != DEFAULT_SERVER_ACTION_ID and sc >= 40:
                    best_score, best_id, best_src = sc, aid, src
                    break

        prev = self.server_action_id
        self.server_action_id = best_id
        if best_id != prev:
            self.log(
                f"[协议] Server Action ID 已更新: {best_id[:20]}... "
                f"score={best_score} src={best_src[-48:]}"
            )
        else:
            self.log(
                f"[协议] Server Action ID 确认: {best_id[:20]}... score={best_score}"
            )
        return True

    def _grpc(self, method: str, msg: bytes, *, label: str) -> dict[str, Any]:
        _raise_if_cancelled(self.stop_fn)
        url = f"{AUTH_BASE}/{method}"
        self.log(f"[协议] gRPC {method} ({label})")
        resp = self.sess.post(
            url,
            headers=GRPC_HEADERS,
            data=grpc_web_frame(msg),
            timeout=45,
        )
        parsed = parse_grpc_web_response(resp)
        if not parsed.get("ok"):
            gstat = parsed.get("grpc_status")
            gmsg = parsed.get("grpc_message") or ""
            raise RuntimeError(
                f"{method} 失败 grpc={gstat} msg={gmsg} http={parsed.get('http_status')}"
            )
        self.log(
            f"[协议] {method} 成功 grpc={parsed.get('grpc_status') or '0'} "
            f"dlen={len(parsed.get('data') or b'')}"
        )
        return parsed

    def create_email_validation_code(
        self,
        email: str,
        *,
        castle_request_token: Optional[str] = None,
        email_template: int = EMAIL_TEMPLATE_SIGN_UP,
    ) -> dict[str, Any]:
        msg = pb_string(1, email)
        msg += pb_varint_field(2, int(email_template))
        if castle_request_token:
            msg += pb_string(3, castle_request_token)
        return self._grpc(
            "CreateEmailValidationCode",
            msg,
            label=f"email={email} tmpl={email_template}",
        )

    def verify_email_validation_code(self, email: str, code: str) -> dict[str, Any]:
        msg = pb_string(1, email) + pb_string(2, code)
        return self._grpc(
            "VerifyEmailValidationCode",
            msg,
            label=f"email={email} code={code}",
        )

    def solve_turnstile(
        self,
        *,
        ezsolver_base: str,
        timeout_sec: float,
        turnstile_mode: str = "auto",
        gateway_base: str = "",
        gateway_api_key: str = "",
        gateway_timeout_sec: float = 120,
    ) -> str:
        _raise_if_cancelled(self.stop_fn)
        self.log(
            f"[协议] 打码 sitekey={self.sitekey[:24]}... "
            f"url={self.signup_url} mode={turnstile_mode}"
        )
        return solve_turnstile(
            sitekey=self.sitekey,
            siteurl=self.signup_url,
            base_url=ezsolver_base,
            timeout_sec=timeout_sec,
            log=self.log,
            cancel_callback=self.stop_fn,
            mode=turnstile_mode,
            gateway_base=gateway_base or None,
            gateway_api_key=gateway_api_key or None,
            gateway_timeout_sec=gateway_timeout_sec,
        )

    def create_user_via_server_action(
        self,
        *,
        email: str,
        code: str,
        password: str,
        given_name: str,
        family_name: str,
        turnstile_token: str,
        castle_request_token: Optional[str] = None,
        tos_accepted_version: int = TOS_ACCEPTED_VERSION,
    ) -> dict[str, Any]:
        """Final credentials step: Next.js Server Action + set-cookie chain token."""
        _raise_if_cancelled(self.stop_fn)
        payload = {
            "emailValidationCode": code,
            "createUserAndSessionRequest": {
                "email": email,
                "givenName": given_name,
                "familyName": family_name,
                "clearTextPassword": password,
                "tosAcceptedVersion": tos_accepted_version,
            },
            "turnstileToken": turnstile_token,
            "conversionId": self.conversion_id,
            "castleRequestToken": castle_request_token,
        }
        body = json.dumps([payload], ensure_ascii=False, separators=(",", ":"))
        headers = {
            "Next-Action": self.server_action_id,
            "content-type": "text/plain;charset=UTF-8",
            "origin": "https://accounts.x.ai",
            "referer": self.signup_url,
            "accept": "text/x-component",
        }
        self.log(
            f"[协议] 提交注册 Server Action id={self.server_action_id[:16]}... "
            f"url={SIGNUP_POST_URL}"
        )

        def _do_post(action_id: str):
            h = dict(headers)
            h["Next-Action"] = action_id
            return self.sess.post(
                SIGNUP_POST_URL,
                headers=h,
                data=body.encode("utf-8"),
                timeout=60,
                allow_redirects=False,
            )

        resp = _do_post(self.server_action_id)
        text = ""
        try:
            text = resp.text or ""
        except Exception:
            text = ""

        # Action hash rotated — re-bootstrap and retry once
        body_l = (text or "").lower()
        http_st = int(getattr(resp, "status_code", 0) or 0)
        if http_st == 404 or "server action not found" in body_l:
            self.log(
                f"[协议] Server Action 无效 (http={http_st})，重新抓取注册页 JS 后重试"
            )
            stale_action_id = self.server_action_id
            refreshed = False
            try:
                info = self.bootstrap()
                refreshed = bool(self.server_action_id) and self.server_action_id != stale_action_id
            except Exception as exc:  # noqa: BLE001
                self.log(f"[协议] 重新 bootstrap 失败: {exc}")
            if not refreshed:
                raise RuntimeError(
                    "Server Action 已失效，刷新注册页后未发现新的 Action ID"
                )
            self.log(
                f"[协议] 重试 Action id={str(info.get('server_action_id') or self.server_action_id)[:20]}..."
            )
            headers["Next-Action"] = self.server_action_id
            resp = _do_post(self.server_action_id)
            try:
                text = resp.text or ""
            except Exception:
                text = ""

        cookies = self.sess.cookies_dict()
        err = extract_action_error(text)
        # Hard errors from flight payload
        if err and "turnstile" in err.lower():
            raise RuntimeError(f"Server Action 错误: {err}")
        if err and "emailValidationCode" in err:
            raise RuntimeError(f"Server Action 错误: {err}")
        if err and err not in ("$undefined",):
            # Only raise if no success markers
            success_markers = (
                "set-cookie?q=" in text
                or cookies.get("last-logged-in-with") == "EMAIL"
                or raw_header(resp, "x-action-revalidated") == "1"
            )
            if not success_markers:
                raise RuntimeError(f"Server Action 错误: {err}")

        sso = str(cookies.get("sso") or cookies.get("sso-rw") or "").strip()
        redirect = extract_redirect_string(text) or raw_header(resp, "location")
        if not sso:
            for url in extract_set_cookie_urls(text):
                tok = extract_sso_from_set_cookie_url(url)
                if len(tok) >= 20:
                    sso = tok
                    redirect = redirect or url
                    break
        if not sso and redirect:
            sso = extract_sso_from_set_cookie_url(redirect)

        # Follow set-cookie chain: establishes real session SSO cookies on accounts.x.ai
        chain_sso = ""
        if redirect and "set-cookie?q=" in redirect:
            try:
                self._follow_set_cookie_chain(redirect)
                cookies = self.sess.cookies_dict()
                chain_sso = str(cookies.get("sso") or cookies.get("sso-rw") or "").strip()
            except Exception as exc:  # noqa: BLE001
                self.log(f"[协议] 跟随 set-cookie 链跳过: {exc}")
        # Prefer cookie-jar session JWT (works for Grok Build device auth) over
        # the intermediate set-cookie JWT config.token value.
        if chain_sso and len(chain_sso) >= 20:
            if sso and sso != chain_sso:
                self.log(
                    f"[协议] 使用会话 cookie SSO 长度={len(chain_sso)} "
                    f"(原提取 token 长度={len(sso)})"
                )
            sso = chain_sso
        elif not sso:
            sso = str(cookies.get("sso") or cookies.get("sso-rw") or "").strip()

        result = {
            "http_status": getattr(resp, "status_code", None),
            "text_head": text[:1500],
            "error": err,
            "sso": sso,
            "cookies": cookies,
            "redirect": redirect,
            "logged_in_marker": cookies.get("last-logged-in-with"),
        }
        if len(str(result.get("sso") or "")) < 20:
            raise RuntimeError(
                "注册完成但未拿到 SSO；"
                f"http={result.get('http_status')} "
                f"err={err!r} "
                f"marker={result.get('logged_in_marker')} "
                f"body={text[:240]!r}"
            )
        self.log(
            f"[协议] 注册完成 sso_len={len(result.get('sso') or '')} "
            f"marker={result.get('logged_in_marker')}"
        )
        return result

    def _follow_set_cookie_chain(self, start_url: str, max_hops: int = 8) -> None:
        url = start_url
        seen: set[str] = set()
        for _ in range(max_hops):
            if not url or url in seen:
                break
            seen.add(url)
            self.log(f"[协议] 跟随 set-cookie {url[:90]}...")
            resp = self.sess.get(url, timeout=30, allow_redirects=False)
            loc = raw_header(resp, "location")
            if loc:
                if loc.startswith("/"):
                    parsed = urlparse(url)
                    url = f"{parsed.scheme}://{parsed.netloc}{loc}"
                else:
                    url = loc
                continue
            body = ""
            try:
                body = resp.text or ""
            except Exception:
                body = ""
            nxt = extract_set_cookie_urls(body)
            if nxt:
                url = nxt[0]
                continue
            # decode nested success_url from current q=
            nested = extract_sso_from_set_cookie_url(url)
            # try nested success from JWT
            try:
                q = urlparse(url).query
                token_param = ""
                for part in q.split("&"):
                    if part.startswith("q="):
                        token_param = unquote(part[2:])
                        break
                parts = token_param.split(".")
                if len(parts) >= 2:
                    payload = _b64url_json(parts[1])
                    cfg = payload.get("config") if isinstance(payload.get("config"), dict) else {}
                    success = str(cfg.get("success_url") or "")
                    if success.startswith("http"):
                        url = success
                        continue
            except Exception:
                pass
            _ = nested
            break


def raw_header(resp: Any, name: str) -> str:
    try:
        headers = getattr(resp, "headers", {}) or {}
        for k, v in headers.items():
            if str(k).lower() == name.lower():
                return str(v or "")
    except Exception:
        pass
    return ""


def register_account_pure_http(
    *,
    email: str,
    mail_token: str,
    poll_code_fn: Callable[..., str],
    ezsolver_base: str,
    ezsolver_timeout_sec: float,
    turnstile_mode: str = "auto",
    gateway_base: str = "",
    gateway_api_key: str = "",
    gateway_timeout_sec: float = 120,
    log: Optional[LogFn] = None,
    stop_fn: Optional[CancelFn] = None,
    password: Optional[str] = None,
    given_name: Optional[str] = None,
    family_name: Optional[str] = None,
) -> dict[str, Any]:
    """Full pure-HTTP registration once mailbox is ready."""
    log = log or _noop
    password = password or _gen_password()
    if not given_name or not family_name:
        g, f = _gen_name()
        given_name = given_name or g
        family_name = family_name or f

    with XaiHttpClient(log=log, stop_fn=stop_fn) as client:
        client.bootstrap()
        client.create_email_validation_code(email)

        log("[协议] 轮询邮箱验证码（HTTP）")
        code = poll_code_fn(
            mail_token,
            email,
            log_callback=log,
            cancel_callback=stop_fn,
        )
        if not code:
            raise RuntimeError("验证码为空")
        code = str(code).strip()
        log(f"[协议] 已获取验证码={code}")

        client.verify_email_validation_code(email, code)

        turnstile = client.solve_turnstile(
            ezsolver_base=ezsolver_base,
            timeout_sec=ezsolver_timeout_sec,
            turnstile_mode=turnstile_mode,
            gateway_base=gateway_base,
            gateway_api_key=gateway_api_key,
            gateway_timeout_sec=gateway_timeout_sec,
        )
        result = client.create_user_via_server_action(
            email=email,
            code=code,
            password=password,
            given_name=given_name,
            family_name=family_name,
            turnstile_token=turnstile,
            castle_request_token=None,
        )
        sso = str(result.get("sso") or "").strip()
        if len(sso) < 20:
            raise RuntimeError("注册完成但未拿到 SSO")
        return {
            "email": email,
            "password": password,
            "sso": sso,
            "given_name": given_name,
            "family_name": family_name,
            "mode": "pure_http",
            "cookies": result.get("cookies") or {},
            "redirect": result.get("redirect") or "",
        }
