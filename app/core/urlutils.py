"""URL canonicalization helpers shared by discovery, ffuf and reporting."""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

DEFAULT_PORTS = {"http": 80, "https": 443}


def canonical_origin(url: str) -> str:
    """scheme://host[:port] with lower-case scheme/host and default port removed."""
    try:
        parts = urlsplit((url or "").strip())
    except ValueError:
        return (url or "").strip()
    scheme = (parts.scheme or "https").lower()
    host = (parts.hostname or "").lower()
    if not host:
        return (url or "").strip()
    port = parts.port
    if port and port != DEFAULT_PORTS.get(scheme):
        netloc = f"{host}:{port}"
    else:
        netloc = host
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]" + (f":{port}" if port and port != DEFAULT_PORTS.get(scheme) else "")
    return urlunsplit((scheme, netloc, "", "", ""))


def canonical_url(url: str, keep_query: bool = True, keep_fragment: bool = False) -> str:
    """Canonical absolute URL: lower scheme/host, drop default port/fragment/dot-segments."""
    try:
        parts = urlsplit((url or "").strip())
    except ValueError:
        return (url or "").strip()
    scheme = (parts.scheme or "https").lower()
    host = (parts.hostname or "").lower()
    if not host:
        return (url or "").strip()
    port = parts.port
    netloc = host
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]"
    if port and port != DEFAULT_PORTS.get(scheme):
        netloc = f"{netloc}:{port}"

    path = parts.path or "/"
    while "//" in path:
        path = path.replace("//", "/")
    # resolve /./ and /../ without re-encoding
    segments: list[str] = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    path = "/" + "/".join(segments)
    if parts.path.endswith("/") and not path.endswith("/"):
        path += "/"
    query = parts.query if keep_query else ""
    fragment = parts.fragment if keep_fragment else ""
    return urlunsplit((scheme, netloc, path, query, fragment))


def dedupe_urls(urls: list[str]) -> list[str]:
    """Canonicalize and dedupe while preserving the first-seen order."""
    seen: set[str] = set()
    out: list[str] = []
    for url in urls or []:
        if not url:
            continue
        canonical = canonical_url(url)
        key = canonical.rstrip("/") or canonical
        if key in seen:
            continue
        seen.add(key)
        out.append(canonical)
    return out


def same_origin(a: str, b: str) -> bool:
    return canonical_origin(a) == canonical_origin(b)
