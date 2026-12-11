"""ffuf adapter: verified web content discovery.

Quality contract (CONTRACT-v2.md §1, docs/FALSE-POSITIVE-REVIEW.md):

* origins are canonicalized and deduped through ``app/core/urlutils.py`` so
  ``https://host`` and ``https://host:443`` are fuzzed once;
* every origin is baselined with three random paths **before** fuzzing, using
  host-side httpx (status, content-type, length, SHA-256 and redirect target),
  so a SPA soft-404 shell or a "403 for everything" WAF cannot become a finding;
* ffuf runs with ``-ac`` (auto-calibration), ``-mc 200,206`` and ``-fc 404``;
* a hit is discarded when its signature matches the baseline (same status and
  same body hash, or length within 1.5% with the same content type, or the same
  redirect target), or when a non-HTML resource is served as an HTML page;
* every remaining sensitive candidate is re-fetched and its *content* must
  validate (``[core]`` in ``.git/config``, ``KEY=value`` lines in ``.env``,
  archive magic bytes, ...). Only validated content becomes a ``confirmed``
  finding; page-like paths (``/admin``, ``/graphql``) are context, not evidence;
* generic paths go to ``summary["discovered_paths"]`` (max 250), never findings.

If the baseline cannot be captured (network error, missing httpx) the origin is
fuzzed with ``-ac`` only and **no** sensitive findings are emitted for it.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence
from urllib.parse import urlsplit

from ... import config
from .. import urlutils
from ..executor import ExecResult
from .base import BaseTool, ToolContext, ToolOutcome, make_finding, quote, web_urls
from .registry import register

MAX_FINDINGS = 100
MAX_URLS = 20
MAX_DISCOVERED = 250
MAX_REJECTED = 50
MAX_VERIFY = 30
BASELINE_PROBES = 3
LENGTH_TOLERANCE = 0.015
MAX_BODY = 1024 * 1024
BUNDLED_WORDLIST = Path(config.BASE_DIR) / "app" / "resources" / "wordlists" / "dir-extended.txt"
FALLBACK_WORDLIST = Path(config.BASE_DIR) / "app" / "resources" / "wordlists" / "dir-common.txt"

# path pattern, severity, label, note, validator kind ("" = page class, no proof)
_SENSITIVE: list[tuple[re.Pattern[str], str, str, str, str]] = [
    (re.compile(r"(^|/)\.git(/|$)", re.I), "high", "Exposed Git repository",
     "A reachable .git directory can leak full source history and secrets.", "git"),
    (re.compile(r"(^|/)\.svn(/|$)", re.I), "high", "Exposed Subversion metadata",
     "SVN metadata can leak source code and credentials.", "svn"),
    (re.compile(r"(^|/)\.env(\.|$|/)", re.I), "high", "Exposed environment file",
     "Environment files commonly contain database and API credentials.", "env"),
    (re.compile(r"(^|/)\.htpasswd$", re.I), "high", "Exposed Apache password file",
     "Credential files must never be web readable.", "htpasswd"),
    (re.compile(r"(^|/)\.htaccess$", re.I), "high", "Exposed Apache config",
     "Access-control configuration must never be web readable.", "htaccess"),
    (re.compile(r"(^|/)web\.config$", re.I), "high", "Exposed IIS configuration",
     "web.config can expose connection strings and machine keys.", "config"),
    (re.compile(r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519|id_rsa\.pub)(\.|$)", re.I),
     "high", "Exposed private key",
     "A private key served over HTTP permits impersonation of the service.", "private_key"),
    (re.compile(r"(^|/)(backup|backups|db|dump|dumps|export|exports)(/|\.|$)", re.I),
     "high", "Exposed backup or dump location",
     "Backups and database dumps often contain the full data set and credentials.", "backup"),
    (re.compile(r"\.(sql|bak|old|orig|zip|tar|tgz|gz|7z|rar)$", re.I), "high",
     "Exposed backup or archive file",
     "Archive/backup artefacts can be downloaded and searched for secrets.", "file"),
    (re.compile(r"(^|/)phpinfo\.php$", re.I), "medium", "phpinfo() exposed",
     "phpinfo reveals paths, modules and environment configuration.", "phpinfo"),
    (re.compile(r"(^|/)(server-status|server-info)$", re.I), "medium",
     "Server status page exposed", "Status pages disclose internal request data.",
     "server_status"),
    (re.compile(r"(^|/)actuator(/|$)", re.I), "medium", "Spring Actuator exposed",
     "Actuator endpoints can expose environment values and heap dumps.", "actuator"),
    (re.compile(r"(^|/)(swagger|openapi)(/|\.|$)", re.I), "medium",
     "API documentation exposed",
     "API specifications disclose endpoints and parameter formats.", "openapi"),
    (re.compile(r"(^|/)\.DS_Store$", re.I), "medium", "macOS metadata file exposed",
     ".DS_Store leaks directory listings and file names.", "ds_store"),
    (re.compile(r"(^|/)wp-(login|admin)(\.php|/)?", re.I), "medium",
     "WordPress administrative surface", "Exposed WordPress admin/login endpoint.", ""),
    (re.compile(r"(^|/)(config|configuration)(\.php|\.inc|\.json|\.yml|\.yaml|\.xml)?$",
                re.I), "medium", "Configuration file exposed",
     "Configuration files may contain credentials and internal host names.", "config"),
    (re.compile(r"(^|/)(admin|administrator|manage|manager|console|jenkins|grafana|"
                r"kibana)(/|$)", re.I), "medium", "Administrative interface exposed",
     "Administrative interfaces should be restricted to trusted networks.", ""),
    (re.compile(r"(^|/)graphql(/|$)", re.I), "medium", "GraphQL endpoint exposed",
     "GraphQL endpoints may permit introspection and unauthenticated queries.", ""),
]

# A resource that can never legitimately be served as an HTML page.
_NON_HTML_EXTENSIONS = {
    ".env", ".sql", ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".bak", ".old",
    ".orig", ".htaccess", ".htpasswd", ".config", ".conf", ".ini", ".yml", ".yaml",
    ".json", ".xml", ".pem", ".key", ".ds_store", ".db", ".sqlite", ".dump", ".log",
    ".txt", ".csv", ".sqlite3",
}

_BUILTIN_WORDLIST = """admin
admin/
admin/login
admin/index.php
administrator
login
login.php
logout
dashboard
api
api/v1
api/v2
graphql
swagger
swagger-ui.html
openapi.json
actuator
actuator/health
actuator/env
server-status
phpinfo.php
info.php
test.php
debug
console
manager
jenkins
phpmyadmin
wp-admin
wp-login.php
robots.txt
sitemap.xml
.git/config
.git/HEAD
.svn/entries
.env
.env.local
.env.production
.htaccess
.htpasswd
web.config
config.php
config.inc
config.json
configuration.php
settings.php
.DS_Store
backup
backup.zip
backup.tar.gz
backup.sql
db.sql
dump.sql
database.sql
old
backup/
uploads/
files/
download/
docs/
README.md
CHANGELOG.md
package.json
composer.json
Dockerfile
docker-compose.yml
""".strip().splitlines()


# --------------------------------------------------------------------- probing


@dataclass
class HttpProbe:
    """One host-side GET used for baselining and content verification."""

    url: str = ""
    ok: bool = False
    status: int = 0
    content_type: str = ""
    length: int = 0
    sha256: str = ""
    location: str = ""
    body: bytes = b""
    error: str = ""


def http_probe(url: str, *, timeout: int = 10, user_agent: str = "",
               follow_redirects: bool = False) -> HttpProbe:
    """GET a URL from the host (not the scanner container). Never raises."""
    try:
        import httpx
    except Exception as exc:  # pragma: no cover - httpx is a runtime dependency
        return HttpProbe(url=url, error=f"httpx unavailable: {exc}"[:300])
    headers = {"User-Agent": user_agent} if user_agent else {}
    try:
        with httpx.Client(verify=False, follow_redirects=follow_redirects,
                          timeout=max(1, int(timeout)), headers=headers) as client:
            response = client.get(url)
            body = (response.content or b"")[:MAX_BODY]
            return HttpProbe(
                url=str(response.url) or url,
                ok=True,
                status=int(response.status_code),
                content_type=response.headers.get("content-type", ""),
                length=len(response.content or b""),
                sha256=hashlib.sha256(response.content or b"").hexdigest(),
                location=response.headers.get("location", ""),
                body=body,
            )
    except Exception as exc:  # noqa: BLE001 - a probe failure is data, not a crash
        return HttpProbe(url=url, error=f"{type(exc).__name__}: {exc}"[:300])


def _content_type(value: str) -> str:
    return (value or "").split(";", 1)[0].strip().lower()


def _is_html(content_type: str) -> bool:
    return "html" in _content_type(content_type)


def _looks_html(text: str) -> bool:
    head = (text or "").lstrip()[:512].lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or "<body" in head


def _length_close(hit: int, base: int) -> bool:
    if base <= 0:
        return hit == 0
    return abs(hit - base) <= max(1, int(base * LENGTH_TOLERANCE))


def _is_non_html_resource(path: str) -> bool:
    segments = [s for s in (path or "").split("/") if s]
    if not segments:
        return False
    if any(segment.startswith(".") for segment in segments):
        return True
    base = segments[-1].lower()
    dot = base.rfind(".")
    extension = base[dot:] if dot > 0 else ""
    return extension in _NON_HTML_EXTENSIONS


# ------------------------------------------------------------------ validators
# Each validator returns (valid, marker, redacted_sample). Values are masked:
# evidence must prove the file exists without leaking its secrets.


def _text(body: bytes) -> str:
    return (body or b"")[:262144].decode("utf-8", "replace")


def _first_line(text: str, limit: int = 160) -> str:
    for line in (text or "").splitlines():
        line = " ".join(line.split())
        if line:
            return line[:limit]
    return ""


_MASK_KEY_RE = re.compile(
    r"(?i)((?<![A-Za-z0-9])(?:pass(?:word)?|secret|token|api[_-]?key|private[_-]?key|"
    r"authorization|auth|key)(?![A-Za-z0-9]))\s*[:=]\s*\S+")


def _mask_values(line: str) -> str:
    """Mask secrets in a single evidence line (``KEY=***``)."""
    masked = re.sub(r"(?i)(authorization|cookie|set-cookie)\s*[:=].*", r"\1=***", line)
    masked = _MASK_KEY_RE.sub(r"\1=***", masked)
    masked = re.sub(r"[A-Za-z0-9+/=_-]{32,}", "***", masked)
    return masked[:160]


def _v_git_config(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)
    if _looks_html(text):
        return False, "HTML body, not a git config", ""
    if "[core]" in text and "repositoryformatversion" in text:
        return True, "[core] + repositoryformatversion", _mask_values(_first_line(text))
    return False, "missing [core]/repositoryformatversion", ""


def _v_git_head(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)
    if re.search(r"(?m)^\s*ref:\s+refs/", text):
        return True, "git HEAD ref", _mask_values(_first_line(text))
    return False, "missing 'ref: refs/' HEAD marker", ""


def _v_git(body: bytes, path: str) -> tuple[bool, str, str]:
    valid, marker, sample = _v_git_config(body, path)
    if valid:
        return valid, marker, sample
    return _v_git_head(body, path)


_ENV_LINE_RE = re.compile(r"(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$")


def _v_env(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)
    if _looks_html(text):
        return False, "HTML body, not an environment file", ""
    matches = list(_ENV_LINE_RE.finditer(text))
    if len(matches) >= 2:
        return (True, f"{len(matches)} KEY=value lines",
                f"{matches[0].group(1)}=***")
    return False, "fewer than 2 KEY=value lines", ""


def _v_private_key(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)[:8192]
    match = re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", text)
    if match:
        return True, "PEM private key header", match.group(0)
    return False, "missing '-----BEGIN ... PRIVATE KEY-----'", ""


_HTACCESS_RE = re.compile(
    r"(?m)^\s*(?:<IfModule|<Files|<Directory|RewriteEngine|RewriteRule|RewriteCond|"
    r"Options|Order|Allow|Deny|Require|Header|AddType|DirectoryIndex|ErrorDocument|"
    r"AuthType|AuthUserFile|AuthName|SetEnv|php_value|php_flag)\b", re.I)


def _v_htaccess(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)
    if _looks_html(text):
        return False, "HTML body, not an Apache config", ""
    matches = _HTACCESS_RE.findall(text)
    if matches:
        directive = _first_line(text)
        return True, "Apache directive", _mask_values(directive)
    return False, "no Apache directives", ""


_HTPASSWD_RE = re.compile(
    r"(?m)^\s*([A-Za-z0-9_.@\-]+):(\$apr1\$|\$2[aby]\$|\{SHA\}|[A-Za-z0-9./]{13,})")


def _v_htpasswd(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)
    if _looks_html(text):
        return False, "HTML body, not a password file", ""
    match = _HTPASSWD_RE.search(text)
    if match:
        return True, "user:hash line", f"{match.group(1)}:***"
    return False, "no user:hash lines", ""


def _v_archive(body: bytes, path: str) -> tuple[bool, str, str]:
    data = body or b""
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return True, "ZIP magic PK", "PK (binary archive)"
    if data[:2] == b"\x1f\x8b":
        return True, "gzip magic 1f8b", "1f8b (gzip archive)"
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return True, "7z magic", "7z (binary archive)"
    if data[:4] == b"Rar!":
        return True, "RAR magic", "Rar! (binary archive)"
    if data[:3] == b"BZh":
        return True, "bzip2 magic", "BZh (binary archive)"
    if data[:6] == b"\xfd7zXZ\x00":
        return True, "xz magic", "xz (binary archive)"
    if len(data) > 262 and data[257:262] == b"ustar":
        return True, "tar ustar magic", "ustar (tar archive)"
    return False, "no archive magic bytes", ""


_SQL_STRONG_RE = re.compile(
    r"(?i)(CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE|ALTER\s+TABLE|LOCK\s+TABLES|"
    r"COPY\s+\S+\s+FROM\s+stdin|MySQL\s+dump|PostgreSQL\s+database\s+dump|"
    r"SQLite\s+format)")


def _v_sql(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)
    if _looks_html(text):
        return False, "HTML body, not a SQL dump", ""
    match = _SQL_STRONG_RE.search(text)
    if match:
        return True, f"SQL statement ({match.group(1)})", f"{match.group(1)} statement"
    return False, "no SQL statements", ""


def _v_phpinfo(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)
    match = re.search(r"(?i)(phpinfo\(\)|PHP Version\s*=>|PHP Credits)", text)
    if match:
        return True, f"phpinfo marker ({match.group(1)})", _mask_values(_first_line(text))
    return False, "no phpinfo() markers", ""


def _v_ds_store(body: bytes, path: str) -> tuple[bool, str, str]:
    data = body or b""
    if data[:4] == b"Bud1" or b"Bud1" in data[:8]:
        return True, "Bud1 magic", "Bud1 (binary .DS_Store)"
    return False, "no Bud1 magic", ""


def _v_svn(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)
    first = _first_line(text, 32).lower()
    if re.fullmatch(r"(dir|\d+)", first) or "<entry" in text[:4000].lower():
        return True, "SVN entries marker", _mask_values(_first_line(text))
    return False, "no SVN entries marker", ""


def _v_openapi(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body).strip()
    if not text:
        return False, "empty body", ""
    try:
        data = json.loads(text[:262144])
    except (ValueError, TypeError):
        return False, "body is not valid JSON", ""
    if not isinstance(data, dict):
        return False, "JSON is not an object", ""
    keys = {str(key).lower() for key in data}
    if "openapi" in keys or "swagger" in keys:
        return True, "OpenAPI/Swagger document", _mask_values(_first_line(text))
    return False, "JSON has no openapi/swagger key", ""


_CONFIG_MARKERS = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:password|passwd|secret|token|api[_-]?key|database|"
    r"db[_-]?(?:host|name|user)|connectionstring|driver|debug|app[_-]?key|server|"
    r"hostname)(?![A-Za-z0-9])")


def _v_config(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)
    stripped = text.strip()
    if not stripped:
        return False, "empty body", ""
    if _looks_html(stripped):
        return False, "HTML body, not a configuration file", ""
    if stripped.startswith(("{", "[")):
        try:
            json.loads(stripped[:262144])
            return True, "parseable JSON configuration", _mask_values(_first_line(text))
        except (ValueError, TypeError):
            pass
    if stripped.startswith("<"):
        try:
            import xml.etree.ElementTree as ET

            ET.fromstring(stripped[:262144])
            return True, "parseable XML configuration", _mask_values(_first_line(text))
        except Exception:  # noqa: BLE001 - malformed XML falls through to markers
            pass
    if re.search(r"(?m)^\s*[A-Za-z0-9_.\-]+\s*[:=]\s*\S+", text) and _CONFIG_MARKERS.search(text):
        return True, "configuration key/value markers", _mask_values(_first_line(text))
    markers = {match.group(0).lower() for match in _CONFIG_MARKERS.finditer(text)}
    structured = bool(re.search(r"[=:]", text) or "<?php" in text or "define(" in text
                      or "=>" in text)
    if len(markers) >= 2 and structured:
        return True, "configuration markers", _mask_values(_first_line(text))
    return False, "no parseable configuration or config markers", ""


def _v_server_status(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body)
    if re.search(r"(?i)Apache Server Status|Server uptime|Total accesses", text):
        return True, "Apache server-status page", _mask_values(_first_line(text))
    return False, "no server-status markers", ""


def _v_actuator(body: bytes, path: str) -> tuple[bool, str, str]:
    text = _text(body).strip()
    try:
        data = json.loads(text[:262144])
    except (ValueError, TypeError):
        return False, "actuator body is not JSON", ""
    if not isinstance(data, dict):
        return False, "actuator JSON is not an object", ""
    keys = {str(key).lower() for key in data}
    if keys & {"status", "activeprofiles", "propertysources", "links", "measurements",
               "beans", "environment", "health"}:
        return True, "actuator JSON payload", _mask_values(_first_line(text))
    return False, "JSON has no actuator keys", ""


def _v_backup(body: bytes, path: str) -> tuple[bool, str, str]:
    valid, marker, sample = _v_archive(body, path)
    if valid:
        return valid, marker, sample
    valid, marker, sample = _v_sql(body, path)
    if valid:
        return valid, marker, sample
    return _v_config(body, path)


def _v_file(body: bytes, path: str) -> tuple[bool, str, str]:
    base = (path or "").rstrip("/").rsplit("/", 1)[-1].lower()
    if base.endswith(".sql"):
        return _v_sql(body, path)
    if base.endswith((".zip", ".tar", ".tgz", ".gz", ".7z", ".rar")):
        return _v_archive(body, path)
    return _v_config(body, path)


_VALIDATORS: dict[str, Callable[[bytes, str], tuple[bool, str, str]]] = {
    "git": _v_git,
    "git_config": _v_git_config,
    "git_head": _v_git_head,
    "svn": _v_svn,
    "env": _v_env,
    "private_key": _v_private_key,
    "htaccess": _v_htaccess,
    "htpasswd": _v_htpasswd,
    "archive": _v_archive,
    "sql": _v_sql,
    "phpinfo": _v_phpinfo,
    "ds_store": _v_ds_store,
    "openapi": _v_openapi,
    "config": _v_config,
    "backup": _v_backup,
    "file": _v_file,
    "server_status": _v_server_status,
    "actuator": _v_actuator,
}


def _kind_for(path: str, kind: str) -> str:
    """Refine a rule kind from the concrete path (``.git/config`` vs ``.git``)."""
    base = (path or "").rstrip("/").rsplit("/", 1)[-1].lower()
    if kind == "git":
        if base == "config":
            return "git_config"
        if base == "head":
            return "git_head"
        return "git"
    if kind in {"backup", "file"}:
        if base.endswith(".sql"):
            return "sql"
        if base.endswith((".zip", ".tar", ".tgz", ".gz", ".7z", ".rar")):
            return "archive"
        return "backup" if kind == "backup" else "file"
    return kind


def _classify(path: str) -> tuple[str, str, str, str] | None:
    for pattern, severity, label, note, kind in _SENSITIVE:
        if pattern.search(path):
            return severity, label, note, kind
    return None


# ---------------------------------------------------------------------- helpers


def _exec(ctx: ToolContext, args: Sequence[str], timeout: int,
          on_line=None) -> ExecResult:
    argv = [ctx.binary or "ffuf", *args]
    ctx.log("$ " + " ".join(quote(a) for a in argv))
    return ctx.run(argv, timeout=timeout, on_line=on_line)


def _base_path(url: str) -> str:
    try:
        path = urlsplit(url).path or "/"
    except ValueError:
        path = "/"
    if not path.endswith("/"):
        path += "/"
    return path


def _origin_base(url: str) -> tuple[str, str]:
    """Return (canonical origin, fuzz base path with trailing slash)."""
    origin = urlutils.canonical_origin(url)
    return origin, _base_path(url)


def _join(origin: str, path: str) -> str:
    path = "/" + (path or "").lstrip("/")
    return origin.rstrip("/") + path


def _wordlist_failed(text: str) -> bool:
    low = (text or "").lower()
    return ("no such file or directory" in low or "failed to open" in low
            or ("wordlist" in low and "error" in low))


def _remote_file_exists(ctx: ToolContext, path: str) -> bool | None:
    """Best-effort existence check on the active backend; None when unknown."""
    if not path:
        return False
    try:
        shell = "/bin/sh"
        result = ctx.executor.run(
            shell, [shell, "-c", f"test -f {quote(path)} && echo yes"], timeout=15)
    except Exception:
        return None
    return "yes" in (result.output or "").lower()


def _parse_results(text: str) -> list[dict[str, Any]]:
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(text[start:end + 1])
    except (ValueError, TypeError):
        return []
    results = data.get("results") if isinstance(data, dict) else None
    return [r for r in results or [] if isinstance(r, dict)]


def _bundled_wordlist() -> str:
    try:
        for candidate in (BUNDLED_WORDLIST, FALLBACK_WORDLIST):
            if candidate.is_file():
                text = candidate.read_text(encoding="utf-8", errors="replace")
                if text.strip():
                    return text
    except OSError:
        pass
    return "\n".join(_BUILTIN_WORDLIST) + "\n"


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _baseline_match(status: int, length: int, content_type: str, sha256: str,
                    location: str, signatures: list[dict[str, Any]]) -> str:
    """Return a rejection reason when a hit reproduces a baseline response."""
    for signature in signatures:
        if int(signature.get("status") or 0) != status:
            continue
        if sha256 and signature.get("sha256") and sha256 == signature["sha256"]:
            return "body hash matches the soft-404 baseline"
        if (_content_type(content_type) == _content_type(signature.get("content_type") or "")
                and _length_close(length, int(signature.get("length") or 0))):
            return "length within 1.5% of the soft-404 baseline (same content type)"
        base_location = str(signature.get("location") or "")
        if location and base_location and location.rstrip("/") == base_location.rstrip("/"):
            return "redirect location matches the baseline"
    return ""


@register
class FfufTool(BaseTool):
    name = "ffuf"
    label = "ffuf"
    phase = "enumeration"
    description = ("Web content discovery with per-origin soft-404 baselining and "
                   "content verification. Only files whose body validates become "
                   "findings; discovered paths are reported as scan context.")
    binary = "ffuf"
    intrusive = False
    default_options = {
        "wordlist": config.DEFAULT_DIR_WORDLIST,
        "extensions": ".php,.bak,.old,.zip",
        "recursion": False,
        "recursion_depth": 1,
        "threads": 40,
        "rate": config.DEFAULT_RATE,
        "request_timeout": 10,
        "timeout": 600,
        "max_urls": MAX_URLS,
        "autocalibrate": True,
        "follow_redirects": False,
        "extra_headers": [],
        "exclude_status": "404",
    }

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        findings: list[dict[str, Any]] = []
        artifacts: list[str] = []
        discovered: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        baseline_info: list[dict[str, Any]] = []
        counts = {"hits": 0, "baseline_filtered": 0, "rejected": 0, "sensitive": 0,
                  "verified": 0, "probes": 0, "discovered": 0}
        seen_paths: set[tuple[str, str]] = set()
        seen_rejected: set[str] = set()

        def reject(path: str, status: int, reason: str) -> None:
            counts["rejected"] += 1
            key = f"{path}|{reason}"
            if len(rejected) < MAX_REJECTED and key not in seen_rejected:
                seen_rejected.add(key)
                rejected.append({"path": path, "status": status, "reason": reason})

        urls = [u for u in web_urls(ctx) if u.startswith(("http://", "https://"))]
        try:
            try:
                max_urls = int(ctx.tool_opt("max_urls", MAX_URLS) or MAX_URLS)
            except (TypeError, ValueError):
                max_urls = MAX_URLS
            max_urls = max(1, min(100, max_urls))
            if not urls:
                return ToolOutcome(ok=True, summary={
                    "urls": 0, "origins": 0, "requests": 0, "hits": 0,
                    "baseline_filtered": 0, "rejected": 0, "sensitive": 0,
                    "findings": 0, "baseline": [], "discovered_paths": [],
                    "duration_s": 0.0, "note": "no web URLs supplied"})

            # Canonicalize and collapse origins: host and host:443 are one target.
            origins: dict[str, str] = {}
            for url in urls:
                origin, path = _origin_base(url)
                if not origin:
                    continue
                # Always fuzz from the shallowest path (site root when known):
                # a deep link like /item?id=1 must not replace / as the base.
                if origin not in origins or path == "/" or (
                        origins[origin] != "/" and len(path) < len(origins[origin])):
                    origins[origin] = path
            origin_items = list(origins.items())[:max_urls]

            budget = ctx.timeout(600)
            configured = str(ctx.tool_opt("wordlist", config.DEFAULT_DIR_WORDLIST) or "").strip()
            threads = _int(ctx.tool_opt("threads", 40), 40) or 40
            rate = _int(ctx.tool_opt("rate", config.DEFAULT_RATE), config.DEFAULT_RATE)
            request_timeout = max(3, _int(ctx.tool_opt("request_timeout", 10), 10))
            autocalibrate = bool(ctx.tool_opt("autocalibrate", True))
            follow = bool(ctx.tool_opt("follow_redirects", False))
            extra_headers = ctx.tool_opt("extra_headers", []) or []
            extensions = str(ctx.tool_opt("extensions", "") or "").strip()
            recursion = bool(ctx.tool_opt("recursion", False))
            recursion_depth = _int(ctx.tool_opt("recursion_depth", 1), 1) or 1
            if isinstance(extra_headers, str):
                extra_headers = [extra_headers]
            exclude_status = str(ctx.tool_opt("exclude_status", "404") or "404").strip()
            user_agent = str(ctx.opt("user_agent", "") or "")
            resolved: str | None = None
            wordlist_source = ""

            try:
                ctx.write_remote(".ffuf-keep", "")
            except Exception:
                pass

            if configured and _remote_file_exists(ctx, configured) is not False:
                resolved = configured
                wordlist_source = "configured"
            else:
                try:
                    resolved = ctx.write_remote("wordlist.txt", _bundled_wordlist())
                    wordlist_source = "bundled"
                except Exception as exc:
                    ctx.log(f"ffuf: could not stage bundled wordlist: {exc}")

            for index, (origin, base_path) in enumerate(origin_items):
                if ctx.cancel():
                    ctx.log("ffuf: cancelled")
                    break
                if time.monotonic() - started >= budget - 5:
                    ctx.log("ffuf: time budget exhausted")
                    break

                # ------------------------------------------------ baseline
                signatures: list[dict[str, Any]] = []
                probe_errors: list[str] = []
                attempted = 0
                for _ in range(BASELINE_PROBES):
                    if ctx.cancel():
                        break
                    probe_url = f"{origin}{base_path}{uuid.uuid4().hex}"
                    probe = http_probe(probe_url,
                                       timeout=min(10, request_timeout),
                                       user_agent=user_agent,
                                       follow_redirects=follow)
                    counts["probes"] += 1
                    attempted += 1
                    if probe.ok:
                        signature = {"status": probe.status, "length": probe.length,
                                     "content_type": probe.content_type,
                                     "sha256": probe.sha256, "location": probe.location}
                        if signature not in signatures:
                            signatures.append(signature)
                    else:
                        probe_errors.append(probe.error or "probe failed")
                baseline = {
                    "origin": origin,
                    "available": bool(signatures),
                    "probes": attempted,
                    "status": signatures[0]["status"] if signatures else 0,
                    "length": signatures[0]["length"] if signatures else 0,
                    "content_type": signatures[0]["content_type"] if signatures else "",
                    "sha256": (signatures[0]["sha256"][:16] if signatures else ""),
                    "location": signatures[0]["location"] if signatures else "",
                    "error": "; ".join(dict.fromkeys(probe_errors))[:300] if probe_errors else "",
                }
                baseline_info.append(baseline)
                if not signatures:
                    ctx.log(f"ffuf: no baseline for {origin}; findings suppressed")
                else:
                    ctx.log(f"ffuf: baseline {origin} -> HTTP {baseline['status']} "
                            f"{baseline['length']}B {baseline['content_type']}")

                # ---------------------------------------------------- ffuf run
                if not resolved:
                    return ToolOutcome(ok=False, error="no usable ffuf wordlist available",
                                       findings=findings, artifacts=artifacts,
                                       summary={"urls": len(urls),
                                                "duration_s": round(
                                                    time.monotonic() - started, 2)})
                remaining = max(20, min(_int(ctx.tool_opt("timeout", 600), 600),
                                        int(budget - (time.monotonic() - started))))
                fuzz_url = ctx.map_url(f"{origin}{base_path}FUZZ")
                out_name = f"ffuf-{index:03d}.json"
                out_path = ctx.remote_path(out_name)
                args = self._argv(fuzz_url, resolved, out_path, threads, rate,
                                  request_timeout, autocalibrate, follow, extra_headers,
                                  exclude_status, extensions, recursion, recursion_depth)
                result = _exec(ctx, args, remaining, on_line=ctx.on_line("ffuf: "))
                if _wordlist_failed(result.output or ""):
                    ctx.log(f"ffuf: wordlist unavailable: {resolved}; staging bundled list")
                    try:
                        resolved = ctx.write_remote("wordlist.txt", _bundled_wordlist())
                        wordlist_source = "bundled"
                        args = self._argv(fuzz_url, resolved, out_path, threads, rate,
                                          request_timeout, autocalibrate, follow,
                                          extra_headers, exclude_status, extensions,
                                          recursion, recursion_depth)
                        result = _exec(ctx, args, remaining, on_line=ctx.on_line("ffuf: "))
                    except Exception as exc:
                        ctx.log(f"ffuf: could not stage bundled wordlist: {exc}")
                        return ToolOutcome(ok=False, error="no usable ffuf wordlist available",
                                           findings=findings, artifacts=artifacts,
                                           summary={"urls": len(urls),
                                                    "duration_s": round(
                                                        time.monotonic() - started, 2)})
                if self._is_missing(result):
                    return ToolOutcome(ok=False, error="ffuf is not available",
                                       findings=findings, artifacts=artifacts,
                                       summary={"urls": len(urls),
                                                "duration_s": round(
                                                    time.monotonic() - started, 2)})
                try:
                    text = ctx.read_remote(out_name)
                except Exception:
                    text = ""
                parsed: list[dict[str, Any]] = []
                if text.strip():
                    local = ctx.copy_out(out_name, out_name)
                    if local:
                        artifacts.append(str(local))
                    parsed = _parse_results(text)
                if result.timed_out:
                    ctx.log(f"ffuf: timed out on {origin}")
                counts["hits"] += len(parsed)

                host = urlsplit(origin).netloc or origin
                candidates: list[tuple[str, int, str, str, str, str, str, str]] = []
                for item in parsed:
                    if ctx.cancel():
                        break
                    raw_path = str((item.get("input") or {}).get("FUZZ")
                                   or item.get("url") or "").strip()
                    path = "/" + raw_path.lstrip("/")
                    if not path.strip("/") or ".." in path or "://" in path:
                        continue
                    status = _int(item.get("status"), 0)
                    length = _int(item.get("length"), 0)
                    content_type = str(item.get("content-type") or "")
                    location = str(item.get("redirectlocation") or "")
                    key = (origin, path)
                    if key in seen_paths:
                        continue
                    seen_paths.add(key)

                    if status not in (200, 206):
                        reject(path, status, f"HTTP {status} is not a 200/206 response")
                        continue
                    reason = _baseline_match(status, length, content_type,
                                             str(item.get("hash") or ""), location,
                                             signatures)
                    if reason:
                        counts["baseline_filtered"] += 1
                        reject(path, status, reason)
                        continue
                    if _is_html(content_type) and _is_non_html_resource(path):
                        reject(path, status, "HTML body served for a non-HTML resource "
                                             "(soft-404 shell)")
                        continue
                    classified = _classify(path)
                    kind = (classified[1] if classified else "path")
                    counts["discovered"] += 1
                    if len(discovered) < MAX_DISCOVERED:
                        discovered.append({"path": path, "status": status,
                                           "length": length,
                                           "content_type": _content_type(content_type),
                                           "kind": kind})
                    if classified:
                        severity, label, note, rule_kind = classified
                        counts["sensitive"] += 1
                        candidates.append((path, status, length, content_type,
                                           severity, label, note,
                                           _kind_for(path, rule_kind)))
                    elif "=" in path:
                        shared = ctx.shared.setdefault("urls", [])
                        if isinstance(shared, list):
                            candidate_url = _join(origin, path)
                            if candidate_url not in shared:
                                shared.append(candidate_url)

                # ------------------------------------------- verification GET
                if not signatures:
                    # No baseline: cannot prove the body differs from the shell.
                    for path, status, _length, _ctype, _sev, _label, _note, _kind in candidates:
                        reject(path, status, "baseline unavailable, content cannot be "
                                             "verified")
                    continue
                baseline_hashes = {s["sha256"] for s in signatures if s.get("sha256")}
                for (path, status, length, content_type, severity, label, note,
                     kind) in candidates:
                    if ctx.cancel():
                        break
                    if counts["verified"] >= MAX_VERIFY:
                        reject(path, status, "verification budget exhausted")
                        continue
                    if time.monotonic() - started >= budget - 2:
                        reject(path, status, "time budget exhausted before verification")
                        continue
                    counts["verified"] += 1
                    url = _join(origin, path)
                    probe = http_probe(url, timeout=min(10, request_timeout),
                                       user_agent=user_agent, follow_redirects=follow)
                    counts["probes"] += 1
                    if not probe.ok:
                        reject(path, status, f"verification request failed: {probe.error}")
                        continue
                    if probe.status not in (200, 206):
                        reject(path, status, f"verification returned HTTP {probe.status}")
                        continue
                    if probe.sha256 and probe.sha256 in baseline_hashes:
                        reject(path, status, "verification body identical to the "
                                             "soft-404 baseline")
                        continue
                    if _is_html(probe.content_type) and _is_non_html_resource(path):
                        reject(path, status, "verification body is an HTML page for a "
                                             "non-HTML resource")
                        continue
                    validator = _VALIDATORS.get(kind)
                    if validator is None:
                        reject(path, status, "no content validator for this path class")
                        continue
                    valid, marker, sample = validator(probe.body, path)
                    if not valid:
                        reject(path, status, f"content validation failed: {marker}")
                        continue
                    if len(findings) >= MAX_FINDINGS:
                        reject(path, status, "finding cap reached")
                        continue
                    findings.append(self._finding(
                        origin=origin, host=host, path=path, url=url,
                        status=probe.status, length=probe.length,
                        content_type=probe.content_type, sha256=probe.sha256,
                        marker=marker, sample=sample,
                        label=label, note=note, severity=severity,
                        baseline=baseline,
                    ))
                    shared = ctx.shared.setdefault("urls", [])
                    if isinstance(shared, list) and url not in shared:
                        shared.append(url)

            duration = round(time.monotonic() - started, 2)
            summary = {
                "urls": len(urls),
                "origins": len(origin_items),
                "requests": counts["hits"] + counts["probes"],
                "hits": counts["hits"],
                "baseline_filtered": counts["baseline_filtered"],
                "rejected": counts["rejected"],
                "rejected_paths": rejected,
                "sensitive": counts["sensitive"],
                "verified": counts["verified"],
                "findings": min(len(findings), MAX_FINDINGS),
                "baseline": baseline_info,
                "discovered_paths": discovered[:MAX_DISCOVERED],
                "discovered_paths_total": counts["discovered"],
                "wordlist": wordlist_source or "unknown",
                "duration_s": duration,
            }
            if counts["discovered"] > len(discovered):
                summary["discovered_paths_truncated"] = (counts["discovered"]
                                                         - len(discovered))
            if len(findings) > MAX_FINDINGS:
                summary["findings_truncated"] = len(findings) - MAX_FINDINGS
                findings = findings[:MAX_FINDINGS]
            return ToolOutcome(findings=findings, summary=summary, artifacts=artifacts)
        except Exception as exc:  # noqa: BLE001 - adapters must never raise
            ctx.log(f"ffuf adapter error: {exc}")
            return ToolOutcome(ok=False, error=f"ffuf adapter failed: {exc}",
                               findings=findings, artifacts=artifacts,
                               summary={"duration_s": round(time.monotonic() - started, 2)})

    # ------------------------------------------------------------------ helpers
    def _finding(self, *, origin: str, host: str, path: str, url: str, status: int,
                 length: int, content_type: str, sha256: str, marker: str, sample: str,
                 label: str, note: str, severity: str,
                 baseline: dict[str, Any]) -> dict[str, Any]:
        baseline_text = (f"baseline HTTP {baseline.get('status')} · "
                         f"{baseline.get('length')}B · "
                         f"{baseline.get('content_type') or 'unknown'} · "
                         f"sha256:{baseline.get('sha256') or 'n/a'}")
        evidence = "\n".join(line for line in [
            f"GET {url} -> {status}",
            f"Content-Type: {_content_type(content_type) or 'unknown'}",
            f"Length: {length} bytes · SHA-256: {(sha256 or '')[:16]}",
            f"Validation: {marker}",
            f"First line: {sample}" if sample else "",
            baseline_text,
            "Response differs from the soft-404 baseline and the content validates.",
        ] if line)
        return make_finding(
            name=f"{label}: {path}",
            severity=severity,
            target=url,
            host=host,
            service="http" if origin.startswith("http://") else "https",
            tool=self.name,
            phase=self.phase,
            description=(f"ffuf discovered '{path}' on {origin} (HTTP {status}, "
                         f"{length} bytes, {_content_type(content_type) or 'unknown'}). "
                         f"The response was re-fetched and its content validated "
                         f"({marker}). {note}"),
            evidence=evidence,
            remediation=("Remove the exposed resource or restrict it to trusted "
                         "networks/authenticated users, rotate any credentials it "
                         "contains, and review the deployment for other leaked artefacts."),
            refs=["https://owasp.org/www-project-web-security-testing-guide/latest/"
                  "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_"
                  "Management_Testing/"],
            fingerprint=f"ffuf:{host}:{path}",
            confidence="confirmed",
        )

    def _argv(self, fuzz_url: str, wordlist: str, out_path: str, threads: int, rate: int,
              req_timeout: int, autocalibrate: bool, follow: bool,
              extra_headers: Sequence[str], exclude_status: str,
              extensions: str = "", recursion: bool = False,
              recursion_depth: int = 1) -> list[str]:
        argv = [
            "-u", fuzz_url, "-w", wordlist, "-of", "json", "-o", out_path,
            "-s", "-noninteractive", "-t", str(max(1, threads)),
            "-rate", str(max(0, rate)), "-timeout", str(max(1, req_timeout)),
            "-mc", "200,206",
        ]
        ext = str(extensions or "").strip()
        if ext:
            argv += ["-e", ext]
        if recursion:
            argv += ["-recursion", "-recursion-depth", str(max(1, min(3, recursion_depth)))]
        if exclude_status:
            argv += ["-fc", exclude_status]
        if autocalibrate:
            argv.append("-ac")
        if follow:
            argv.append("-r")
        for header in extra_headers:
            header = str(header or "").strip()
            if header:
                argv += ["-H", header]
        return argv

    @staticmethod
    def _is_missing(result: ExecResult) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        return result.exit_code == 127 or "not installed" in text
