"""Conservative normalization for observed network service identities.

Raw Nmap/banner values remain evidence.  The normalized fields are deliberately
small and deterministic so inventory correlation does not depend on vendor
spelling or capitalization.
"""
from __future__ import annotations

import re
from typing import Any


_ALIASES = {
    "ms-wbt-server": "rdp",
    "microsoft-rdp": "rdp",
    "microsoft-ds": "smb",
    "netbios-ssn": "smb",
    "ms-sql-s": "mssql",
    "msrpc": "rpc",
    "domain": "dns",
    "ipp": "ipp",
    "http-proxy": "http-proxy",
    "ssl/http": "https",
    "https-alt": "https",
    "postgres": "postgresql",
    "mongodb": "mongodb",
    "memcached": "memcached",
}

_PRODUCT_HINTS = (
    ("openssh", "openssh"),
    ("apache httpd", "apache-httpd"),
    ("nginx", "nginx"),
    ("microsoft-iis", "iis"),
    ("iis", "iis"),
    ("proftpd", "proftpd"),
    ("vsftpd", "vsftpd"),
    ("exim", "exim"),
    ("postfix", "postfix"),
    ("redis", "redis"),
    ("elasticsearch", "elasticsearch"),
)


def _text(value: Any, limit: int = 240) -> str:
    return " ".join(str(value or "").split())[:limit]


def normalize_service(service: Any, product: Any = "", version: Any = "",
                      cpe: Any = None, banner: Any = "") -> dict[str, Any]:
    """Return stable identity fields without inventing a product/version.

    ``confidence`` is ``high`` only when Nmap supplies a CPE or product; a
    service-name-only observation remains ``medium`` and is never treated as a
    confirmed product match.
    """
    raw_service = _text(service, 120).lower()
    raw_product = _text(product, 200)
    raw_version = _text(version, 120)
    raw_banner = _text(banner, 500)
    service_key = re.sub(r"[^a-z0-9._/-]+", "-", raw_service).strip("-") or "unknown"
    canonical = _ALIASES.get(service_key, service_key)
    product_key = ""
    product_lower = raw_product.lower()
    for hint, key in _PRODUCT_HINTS:
        if hint in product_lower:
            product_key = key
            break
    if not product_key and canonical in {"redis", "mongodb", "elasticsearch", "memcached"}:
        product_key = canonical
    cpes = cpe if isinstance(cpe, list) else ([cpe] if cpe else [])
    cpes = [_text(item, 200) for item in cpes if _text(item, 200)]
    confidence = "high" if cpes or raw_product else "medium" if canonical != "unknown" else "low"
    return {
        "service_raw": raw_service,
        "service": canonical,
        "product_raw": raw_product,
        "product_key": product_key,
        "version": raw_version,
        "cpe": cpes[:20],
        "banner": raw_banner,
        "identity_confidence": confidence,
    }
