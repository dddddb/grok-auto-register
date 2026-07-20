# -*- coding: utf-8 -*-
"""Capture signup page HTML/cookies/sitekey for HAR reverse engineering."""

from __future__ import annotations

import datetime
import json
import re
from pathlib import Path
from typing import Any

from .session import ProtocolSession, bootstrap_signup_cookies

CAPTURES_DIR = Path(__file__).resolve().parent / "captures"


def _extract_resources(html: str) -> list[str]:
    urls = re.findall(
        r"""(?:src|href)\s*=\s*["']([^"']+)["']""",
        html or "",
        flags=re.I,
    )
    out: list[str] = []
    seen = set()
    for u in urls:
        if u in seen:
            continue
        seen.add(u)
        if any(k in u.lower() for k in ("turnstile", "cloudflare", "challenges", "accounts.x.ai", "x.ai")):
            out.append(u)
    return out[:200]


def capture_signup_page(
    url: str = "https://accounts.x.ai/sign-up?redirect=grok-com",
    out_dir: Path | None = None,
) -> Path:
    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
    target_dir = out_dir or CAPTURES_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base = target_dir / f"signup_{stamp}"

    info = bootstrap_signup_cookies(url=url, timeout=45)
    html = ""
    # re-fetch to keep full html for file dump
    sess = ProtocolSession()
    try:
        resp = sess.get(url, timeout=45, allow_redirects=True)
        html = resp.text or ""
        info["status_code"] = getattr(resp, "status_code", None)
        info["final_url"] = str(getattr(resp, "url", url))
        info["cookies"] = sess.cookies_dict()
        if not info.get("sitekey"):
            m = re.search(
                r'(?:sitekey|data-sitekey)\s*[:=]\s*["\'](0x[0-9A-Za-z_-]{20,})["\']',
                html,
                re.I,
            )
            if m:
                info["sitekey"] = m.group(1)
    except Exception as exc:  # noqa: BLE001
        info.setdefault("error", str(exc))
    finally:
        sess.close()

    html_path = Path(str(base) + ".html")
    meta_path = Path(str(base) + ".json")
    html_path.write_text(html or info.get("html_head") or "", encoding="utf-8", errors="replace")

    meta: dict[str, Any] = {
        "captured_at": stamp,
        "url": url,
        "status_code": info.get("status_code"),
        "final_url": info.get("final_url"),
        "sitekey": info.get("sitekey") or "",
        "cookies": info.get("cookies") or {},
        "html_file": html_path.name,
        "html_len": len(html or ""),
        "resources": _extract_resources(html),
        "error": info.get("error"),
        "hint": (
            "Use browser DevTools Network while completing signup once, "
            "export HAR, then fill protocol_register/specs/signup_endpoints.json."
        ),
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return meta_path
