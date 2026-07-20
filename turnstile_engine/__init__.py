# -*- coding: utf-8 -*-
"""内置 Turnstile 打码引擎 (Turnstile via real Chrome / nodriver).

Upstream: ismoiloffS/EzSolver (MIT). Vendored for protocol registration so
captcha can run without a separate external service process.
"""

from .solver import solve

__all__ = ["solve"]
