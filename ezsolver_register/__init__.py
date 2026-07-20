# -*- coding: utf-8 -*-
"""Multi-mode registration chain + web console.

Modes:
- legacy: original grok_register_ttk logic (unchanged file)
- ezsolver: browser flow with local EzSolver Turnstile solve
- protocol: hybrid HTTP where possible; captcha-only via EzSolver;
  pure API steps optional via protocol_register/specs/signup_endpoints.json

Does not modify the original grok_register_ttk registration logic.
"""

__version__ = "0.2.0"
