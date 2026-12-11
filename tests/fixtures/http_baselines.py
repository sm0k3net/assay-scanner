"""Canned host-side HTTP responses for the offline ffuf quality tests.

The fixtures reproduce the uploaded report: an SPA that answers every path with
the same 200 HTML shell, a WAF that answers 403 to everything, and a lab where
``.git/config``, ``.env`` and ``backup.zip`` are genuinely exposed.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Callable

from app.core.tools.ffuf import HttpProbe

# A single-page-application shell: identical bytes for every requested path.
SPA_SHELL = (
    b"<!doctype html><html><head><title>FinStore</title>"
    b"<script src=\"/static/app.js\"></script></head><body><div id=\"root\">"
    + b"<div class=\"shell\">loading the application shell</div>" * 40
    + b"</div></body></html>"
)

ADMIN_PAGE = (b"<!doctype html><html><head><title>Administration</title></head>"
              b"<body><h1>Administration console</h1><form>Sign in</form></body></html>")

REAL_GIT_CONFIG = (b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
                   b"\tbare = false\n[remote \"origin\"]\n"
                   b"\turl = https://github.com/acme/portal.git\n")

REAL_ENV = (b"# production settings\n"
            b"DB_HOST=db.internal\n"
            b"DB_USER=portal\n"
            b"DB_PASSWORD=s3cr3t-db-password\n"
            b"API_KEY=sk_live_51H8xQ2eZvKYlo2C\n")

REAL_ZIP = b"PK\x03\x04" + b"\x14\x00\x00\x00\x08\x00" + b"backup of the customer database" * 4

REAL_HTACCESS = b"RewriteEngine On\nRewriteRule ^index\\.php$ - [L]\nRequire all denied\n"

REAL_SQL = b"-- MySQL dump 10.13\nCREATE TABLE `users` (id int);\nINSERT INTO `users` VALUES (1);\n"


def response(status: int, body: bytes = b"",
             content_type: str = "text/html; charset=utf-8",
             location: str = "") -> HttpProbe:
    """Build a successful probe result for a canned response."""
    return HttpProbe(url="", ok=True, status=status, content_type=content_type,
                     length=len(body), sha256=hashlib.sha256(body).hexdigest(),
                     location=location, body=body)


def unreachable(error: str = "connect timeout") -> HttpProbe:
    return HttpProbe(url="", ok=False, error=error)


class ProbeMap:
    """Fake ``http_probe``: exact-URL routes with a default for random paths."""

    def __init__(self, default: HttpProbe,
                 routes: dict[str, HttpProbe | Callable[[str], HttpProbe]] | None = None):
        self.default = default
        self.routes = routes or {}
        self.calls: list[str] = []

    def __call__(self, url: str, *, timeout: int = 10, user_agent: str = "",
                 follow_redirects: bool = False) -> HttpProbe:
        self.calls.append(url)
        route = self.routes.get(url)
        if callable(route):
            return route(url)
        if route is not None:
            return route
        result = self.default
        result.url = url
        return result

    def routes_hit(self) -> list[str]:
        return [url for url in self.calls if url in self.routes]


def ffuf_json(rows: list[dict[str, Any]]) -> str:
    """Build an ffuf ``-of json`` document from compact hit rows."""
    results = []
    for row in rows:
        path = str(row["path"])
        results.append({
            "input": {"FUZZ": path},
            "status": int(row.get("status", 200)),
            "length": int(row.get("length", 0)),
            "words": int(row.get("words", 1)),
            "lines": int(row.get("lines", 1)),
            "content-type": row.get("content_type", "text/html"),
            "url": row.get("url", f"http://host.docker.internal:9090/{path.lstrip('/')}"),
            "redirectlocation": row.get("location", ""),
        })
    return json.dumps({"results": results})
