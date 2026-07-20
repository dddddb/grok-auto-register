# -*- coding: utf-8 -*-
"""Signup endpoint specs loader (pure API steps disabled until HAR filled)."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

SPECS_DIR = Path(__file__).resolve().parent / "specs"
SPECS_FILE = SPECS_DIR / "signup_endpoints.json"

DEFAULT_SPECS: dict[str, Any] = {
    "version": 1,
    "notes": (
        "Pure HTTP path lives in xai_http.py. Specs are documentation; "
        "runtime no longer depends on enabled URL templates."
    ),
    "signup_url": "https://accounts.x.ai/sign-up?redirect=grok-com",
    "default_sitekey": "0x4AAAAAAAhr9JGVDZbrZOo0",
    "protocol_fallback_browser": False,
    "steps": {
        "bootstrap_page": {
            "enabled": True,
            "method": "GET",
            "url": "https://accounts.x.ai/sign-up?redirect=grok-com",
            "turnstile_required": False,
            "description": "Warm cookies / extract sitekey",
        },
        "submit_email": {
            "enabled": True,
            "method": "POST",
            "url": "https://accounts.x.ai/auth_mgmt.AuthManagement/CreateEmailValidationCode",
            "headers": {"content-type": "application/grpc-web+proto", "x-grpc-web": "1"},
            "body_template": {},
            "turnstile_required": False,
            "description": "CreateEmailValidationCode grpc-web",
        },
        "submit_code": {
            "enabled": True,
            "method": "POST",
            "url": "https://accounts.x.ai/auth_mgmt.AuthManagement/VerifyEmailValidationCode",
            "headers": {"content-type": "application/grpc-web+proto", "x-grpc-web": "1"},
            "body_template": {},
            "turnstile_required": False,
            "description": "VerifyEmailValidationCode grpc-web",
        },
        "submit_profile": {
            "enabled": True,
            "method": "POST",
            "url": "https://accounts.x.ai/sign-up",
            "headers": {"Next-Action": "7f50061dd2f5b389a530e4a048d5fdf0c48d1d9259", "content-type": "text/plain;charset=UTF-8"},
            "body_template": {},
            "turnstile_required": True,
            "description": "Next.js server action + turnstile",
        },
        "exchange_sso": {
            "enabled": False,
            "method": "POST",
            "url": "",
            "headers": {},
            "body_template": {},
            "turnstile_required": False,
            "description": "Exchange session for sso cookie/token",
        },
    },
}


def load_specs(path: Path | None = None) -> dict[str, Any]:
    p = path or SPECS_FILE
    if not p.is_file():
        ensure_default_specs(p)
        return deepcopy(DEFAULT_SPECS)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return deepcopy(DEFAULT_SPECS)
    if not isinstance(data, dict):
        return deepcopy(DEFAULT_SPECS)
    # soft-merge defaults so new keys appear
    out = deepcopy(DEFAULT_SPECS)
    out.update({k: v for k, v in data.items() if k != "steps"})
    steps = deepcopy(DEFAULT_SPECS["steps"])
    raw_steps = data.get("steps") if isinstance(data.get("steps"), dict) else {}
    for name, step in raw_steps.items():
        if isinstance(step, dict):
            base = steps.get(name, {})
            merged = dict(base)
            merged.update(step)
            steps[name] = merged
    out["steps"] = steps
    return out


def ensure_default_specs(path: Path | None = None) -> Path:
    p = path or SPECS_FILE
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.is_file():
        p.write_text(
            json.dumps(DEFAULT_SPECS, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    return p


def pure_api_ready(specs: dict[str, Any] | None = None) -> bool:
    """Pure HTTP signup is implemented in xai_http.py (always ready)."""
    return True


def step_enabled(specs: dict[str, Any], name: str) -> bool:
    step = (specs.get("steps") or {}).get(name) or {}
    return bool(step.get("enabled") and str(step.get("url") or "").strip())
