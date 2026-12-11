"""Small DNS resolver used by topology; no third-party dependency required."""
from __future__ import annotations

import re
import socket
import subprocess
import time
from typing import Any

_CACHE: dict[str, tuple[float, dict[str, list[str]]]] = {}
_TTL = 300.0
_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


def _dig(name: str, record: str) -> list[str]:
    try:
        result = subprocess.run(
            ["dig", "+short", "+time=2", "+tries=1", name, record],
            capture_output=True, text=True, timeout=4, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    values: list[str] = []
    for line in (result.stdout or "").splitlines():
        value = line.strip().rstrip(".")
        if value and value not in values:
            values.append(value)
    return values


def resolve(host: str, *, fresh: bool = False) -> dict[str, list[str]]:
    """Resolve common DNS records with a five-minute in-process cache."""
    name = str(host or "").strip().rstrip(".").lower()
    if not name or not _HOST_RE.match(name):
        return {}
    now = time.time()
    cached = _CACHE.get(name)
    if cached and not fresh and now - cached[0] < _TTL:
        return cached[1]
    records: dict[str, list[str]] = {}
    for record in ("A", "AAAA", "CNAME", "NS", "MX", "TXT"):
        values = _dig(name, record)
        if values:
            records[record] = values[:12]
    if not records.get("A") and not records.get("AAAA"):
        try:
            infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
            v4 = sorted({item[4][0] for item in infos if item[0] == socket.AF_INET})
            v6 = sorted({item[4][0] for item in infos if item[0] == socket.AF_INET6})
            if v4:
                records["A"] = v4[:12]
            if v6:
                records["AAAA"] = v6[:12]
        except OSError:
            pass
    _CACHE[name] = (now, records)
    return records
