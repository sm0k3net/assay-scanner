"""Tool adapter package.

Adapter modules are imported for their registration side effects. Imports are
defensive so a half-installed or temporarily broken adapter cannot take the
whole application down; ``registry.ERRORS`` records load failures.
"""
from __future__ import annotations

import importlib

_MODULES = [
    "nmap", "subfinder", "whatweb", "ffuf", "nuclei", "nikto",
    "searchsploit", "zap", "sqlmap", "hydra",
]

for _name in _MODULES:
    try:
        importlib.import_module(f"{__name__}.{_name}")
    except Exception as _exc:  # pragma: no cover - defensive
        print(f"[assay] tool adapter {_name} failed to import: {_exc}")

__all__ = _MODULES
