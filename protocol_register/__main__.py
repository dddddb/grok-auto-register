# -*- coding: utf-8 -*-
"""python -m protocol_register [capture|smoke]"""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Grok protocol-register helpers")
    parser.add_argument(
        "cmd",
        nargs="?",
        default="smoke",
        choices=("smoke", "capture"),
        help="smoke: import/compile check; capture: dump signup page artifacts",
    )
    parser.add_argument(
        "--url",
        default="https://accounts.x.ai/sign-up?redirect=grok-com",
        help="signup URL for capture",
    )
    args = parser.parse_args(argv)

    if args.cmd == "smoke":
        from . import flow, session, captcha, endpoints, capture  # noqa: F401

        print("[ok] protocol_register 导入检查通过")
        specs = endpoints.load_specs()
        enabled = [k for k, v in specs.get("steps", {}).items() if v.get("enabled")]
        print(f"[ok] specs steps total={len(specs.get('steps', {}))} enabled={enabled or []}")
        print(f"[ok] pure_api_ready={endpoints.pure_api_ready(specs)} fallback_browser={specs.get('protocol_fallback_browser')}")
        from .flow import resolve_protocol_settings
        st = resolve_protocol_settings()
        print(f"[ok] settings pure_api_ready={st.get('pure_api_ready')} fallback={st.get('protocol_fallback_browser')} ez={st.get('ezsolver_api_base')}")
        return 0

    if args.cmd == "capture":
        from .capture import capture_signup_page

        out = capture_signup_page(args.url)
        print(f"[ok] 抓包结果已写入: {out}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
