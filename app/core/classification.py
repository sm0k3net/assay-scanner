"""Deterministic OWASP/CWE classification for adapters that only provide prose."""
from __future__ import annotations

import re
from typing import Any

_RULES: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"sql injection|sqli|sqlmap", re.I), "CWE-89", "A03:2021"),
    (re.compile(r"cross[- ]site scripting|xss|script injection", re.I), "CWE-79", "A03:2021"),
    (re.compile(r"local file inclusion|lfi|path traversal|directory traversal", re.I), "CWE-22", "A01:2021"),
    (re.compile(r"remote file inclusion|rfi", re.I), "CWE-98", "A03:2021"),
    (re.compile(r"command injection|os command|remote code execution", re.I), "CWE-78", "A03:2021"),
    (re.compile(r"server[- ]side request forgery|ssrf", re.I), "CWE-918", "A10:2021"),
    (re.compile(r"open redirect|unvalidated redirect", re.I), "CWE-601", "A01:2021"),
    (re.compile(r"cross[- ]site request forgery|csrf", re.I), "CWE-352", "A01:2021"),
    (re.compile(r"authentication bypass|weak credential|default credential|brute", re.I), "CWE-287", "A07:2021"),
    (re.compile(r"missing patch|unpatched|end[- ]of[- ]life|eol|outdated", re.I), "CWE-1104", "A06:2021"),
    (re.compile(r"exposed|information disclosure|directory listing|backup|\.env|\.git", re.I), "CWE-200", "A05:2021"),
    (re.compile(r"header|hsts|csp|x-frame|x-content-type", re.I), "CWE-693", "A05:2021"),
    (re.compile(r"tls|ssl|certificate|cipher", re.I), "CWE-326", "A02:2021"),
    (re.compile(r"deserial|xml external|xxe", re.I), "CWE-502" if "deserial" in "" else "CWE-611", "A08:2021"),
]


def classify(row: dict[str, Any]) -> dict[str, Any]:
    """Fill missing CWE/OWASP fields; never overwrite adapter-provided values."""
    text = f"{row.get('name') or ''} {row.get('description') or ''}".lower()
    cwe = str(row.get("cwe") or "").strip()
    owasp = str(row.get("owasp") or "").strip()
    for pattern, mapped_cwe, mapped_owasp in _RULES:
        if pattern.search(text):
            if not cwe:
                cwe = mapped_cwe
            if not owasp:
                owasp = mapped_owasp
            break
    if not cwe and str(row.get("cve") or ""):
        cwe = "CWE-1104"
    if not owasp:
        owasp = "A06:2021" if row.get("cve") or row.get("eol") else "A05:2021"
    return {**row, "cwe": cwe, "owasp": owasp}


def likelihood(row: dict[str, Any]) -> int:
    """0–100 likelihood estimate from confidence, KEV and EPSS."""
    confidence = str(row.get("confidence") or "likely").lower()
    base = {"confirmed": 85, "likely": 58, "informational": 15}.get(confidence, 50)
    try:
        epss = float(row.get("epss") or 0)
    except (TypeError, ValueError):
        epss = 0.0
    base += round(max(0, min(1, epss)) * 20)
    if int(row.get("kev") or 0):
        base += 8
    if str(row.get("severity") or "").lower() == "critical":
        base += 5
    return max(0, min(100, base))
