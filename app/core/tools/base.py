"""Adapter contract shared by every scanning tool.

An adapter implements `run(ctx)` and returns a `ToolOutcome`. It must use
`ctx.run()` for external commands so the same code works on the host or inside
the Kali container.
"""
from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, ClassVar, Sequence

from ..executor import ExecResult, ExecutorManager
from ... import config


# --------------------------------------------------------------------------- data


@dataclass
class ToolTarget:
    """One in-scope asset handed to a tool. `host` is always the original value."""
    host: str
    kind: str = "host"
    url: str | None = None
    port: int | None = None
    scheme: str | None = None
    label: str = ""

    def display(self) -> str:
        return self.url or self.host


@dataclass
class ToolContext:
    scan_id: str
    project_id: str
    tool: str
    binary: str
    executor: ExecutorManager
    targets: list[ToolTarget]
    workdir: Path
    remote_dir: str
    options: dict[str, Any] = field(default_factory=dict)
    profile: str = "standard"
    shared: dict[str, Any] = field(default_factory=dict)
    _log: Callable[[str], None] | None = None
    _cancel: Callable[[], bool] | None = None
    command_log: list[str] = field(default_factory=list)

    # ---------------------------------------------------------------- options
    def opt(self, key: str, default: Any = None) -> Any:
        value = self.options.get(key)
        return default if value is None else value

    def tool_opt(self, key: str, default: Any = None) -> Any:
        return self.options.get(f"{self.tool}_{key}", self.opt(key, default))

    def timeout(self, default: int = 600) -> int:
        return int(self.tool_opt("timeout", self.opt("tool_timeout", default)))

    # ---------------------------------------------------------------- runtime
    @property
    def backend_name(self) -> str:
        backend = self.executor.backend_for(self.binary)
        return backend.name if backend else "none"

    def map_host(self, host: str) -> str:
        """Rewrite loopback when the command runs inside Docker."""
        if self.backend_name == "docker":
            return self.executor.docker.map_host(host)
        return host

    def map_url(self, url: str) -> str:
        from urllib.parse import urlsplit, urlunsplit

        if self.backend_name != "docker":
            return url
        parts = urlsplit(url)
        host = parts.hostname or ""
        mapped = self.executor.docker.map_host(host)
        if mapped == host:
            return url
        if ":" in mapped and not mapped.startswith("["):
            mapped = f"[{mapped}]"
        netloc = mapped
        if parts.port:
            netloc = f"{mapped}:{parts.port}"
        if parts.username:
            cred = parts.username + (f":{parts.password}" if parts.password else "")
            netloc = f"{cred}@{netloc}"
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))

    def run(self, argv: Sequence[str], timeout: int | None = None,
            on_line: Callable[[str], bool | None] | None = None,
            stdin: bytes | None = None, env: dict | None = None,
            cwd: str | None = None) -> ExecResult:
        # Nuclei and similar tools accept session headers as command arguments.
        # Keep the diagnostic command useful without persisting secret material.
        displayed: list[str] = []
        redact_next = False
        for value in argv:
            text = str(value)
            if redact_next:
                if ":" in text:
                    name = text.split(":", 1)[0]
                    text = f"{name}: ***"
                else:
                    text = "***"
                redact_next = False
            elif text in {"-H", "--header", "--headers"}:
                redact_next = True
            elif "replacement=" in text:
                # ZAP receives session material as -config replacer...replacement=VALUE
                prefix = text.split("replacement=", 1)[0]
                text = f"{prefix}replacement=***"
            displayed.append(text)
        self.command_log.append(" ".join(displayed))
        return self.executor.run(self.binary, list(argv), timeout or self.timeout(),
                                 on_line=on_line, stdin=stdin, env=env, cwd=cwd,
                                 should_cancel=self._cancel)

    def remote_path(self, name: str) -> str:
        return f"{self.remote_dir}/{name}"

    def write_remote(self, name: str, data: bytes | str) -> str:
        payload = data.encode() if isinstance(data, str) else data
        path = self.remote_path(name)
        self.executor.write_bytes(self.binary, path, payload)
        return path

    def read_remote(self, name: str) -> str:
        return self.executor.read_text(self.binary, self.remote_path(name))

    def copy_out(self, name: str, local_name: str | None = None) -> Path | None:
        local = self.workdir / (local_name or Path(name).name)
        ok = self.executor.copy_out(self.binary, self.remote_path(name), local)
        return local if ok else None

    # ------------------------------------------------------------------- logs
    def log(self, message: str) -> None:
        if self._log:
            try:
                self._log(message)
            except Exception:
                pass

    def cancel(self) -> bool:
        return bool(self._cancel and self._cancel())

    def on_line(self, prefix: str = "") -> Callable[[str], bool]:
        def _cb(line: str) -> bool:
            if line.strip():
                self.log(f"{prefix}{line}" if prefix else line)
            return not self.cancel()
        return _cb


@dataclass
class ToolOutcome:
    findings: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    artifacts: list[str] = field(default_factory=list)
    ok: bool = True
    error: str | None = None
    # Adapters may provide a precise lifecycle status. `None` preserves
    # compatibility with older adapters, whose status is derived from `ok`.
    status: str | None = None


# ----------------------------------------------------------------------- finding

SEVERITY_ALIASES = {
    "critical": "critical", "crit": "critical", "severe": "critical",
    "high": "high", "important": "high", "error": "high",
    "medium": "medium", "moderate": "medium", "warning": "medium", "warn": "medium",
    "low": "low", "minor": "low", "note": "low",
    "info": "info", "informational": "info", "information": "info", "none": "info",
}


def normalize_severity(value: Any) -> str:
    text = str(value or "info").strip().lower()
    for token in ("critical", "high", "medium", "low", "info"):
        if token in text:
            return token
    return SEVERITY_ALIASES.get(text, "info")


def make_finding(name: str, severity: str = "info", *, target: str = "", host: str = "",
                 port: int | None = None, service: str = "", tool: str = "",
                 phase: str = "", template_id: str = "", cvss: float | None = None,
                 cve: str = "", cwe: str = "", owasp: str = "",
                 description: str = "", evidence: str = "", remediation: str = "",
                 refs: list[str] | None = None, fingerprint: str = "",
                 confidence: str = "likely", raw: dict | None = None,
                 validation_status: str = "observed",
                 validation_method: str = "") -> dict:
    finding = {
        "name": (name or "Unnamed finding").strip()[:300],
        "severity": normalize_severity(severity),
        "target": target or host, "host": host or target, "port": port,
        "service": service or "", "tool": tool, "phase": phase,
        "template_id": template_id or "", "cvss": cvss if cvss is not None else None,
        "cve": cve or "", "cwe": cwe or "", "owasp": owasp or "",
        "description": (description or "").strip()[:8000],
        "evidence": (evidence or "").strip()[:8000],
        "remediation": (remediation or "").strip()[:4000],
        "refs": [r for r in (refs or []) if r][:20],
        "status": "open", "fingerprint": fingerprint or "",
        "confidence": (confidence if confidence in {"confirmed", "likely", "informational"}
                       else "likely"),
        "validation_status": (validation_status if validation_status in
                               {"observed", "correlated", "validated", "not_applicable"}
                               else "observed"),
        "validation_method": (validation_method or "")[:160],
    }
    if raw:
        finding["raw"] = raw
    return finding


# ------------------------------------------------------------------------ tools


class BaseTool:
    name: ClassVar[str] = ""
    label: ClassVar[str] = ""
    phase: ClassVar[str] = "vulnerability-analysis"
    description: ClassVar[str] = ""
    binary: ClassVar[str] = ""
    intrusive: ClassVar[bool] = False
    default_options: ClassVar[dict[str, Any]] = {}

    def preflight(self, executor: ExecutorManager) -> tuple[bool, str]:
        if not self.binary:
            return False, "no binary configured"
        backend = executor.backend_for(self.binary)
        if backend is None:
            return False, f"{self.binary} is not available on host or in the container"
        return True, backend.name

    def run(self, ctx: ToolContext) -> ToolOutcome:  # pragma: no cover - interface
        raise NotImplementedError

    # ------------------------------------------------------------------ utils
    def as_catalog(self, executor: ExecutorManager) -> dict:
        ok, detail = self.preflight(executor)
        return {
            "name": self.name, "label": self.label or self.name, "phase": self.phase,
            "description": self.description, "binary": self.binary,
            "intrusive": self.intrusive, "available": ok, "backend": detail,
            "version": executor.version(self.binary) if ok else "",
            "default_options": self.default_options,
        }


def pick_credential(ctx: "ToolContext", protocol: str,
                    host: str = "") -> dict | None:
    """Return the bound credential valid for ``protocol`` (ssh/winrm/aws/http).

    Scans may bind several credentials; an adapter must never use one of the wrong
    transport (a Windows credential driving SSH, or SSH keys sent to AWS).
    """
    from ..credentials import select_credential

    host = host or (ctx.targets[0].host if ctx.targets else "")
    credentials = ctx.options.get("_credentials")
    if isinstance(credentials, list) and credentials:
        return select_credential(credentials, protocol, host)
    single = ctx.options.get("_credential")
    if isinstance(single, dict):
        return select_credential([single], protocol, host)
    return None


def session_headers(credential: Any) -> list[tuple[str, str]]:
    """Convert an HTTP project credential into request headers.

    ``auth_type='http'`` reuses the credential fields: ``username`` names the
    header (or the keywords ``basic``/``bearer``/``cookie``) and ``secret`` holds
    the value. Adapters must never log the returned values.
    """
    import base64

    if not isinstance(credential, dict) or str(credential.get("auth_type")) != "http":
        return []
    name = str(credential.get("username") or "").strip()
    value = str(credential.get("secret") or "")
    if not name or not value:
        return []
    mode = name.lower()
    if mode == "basic":
        pair = value if ":" in value else f":{value}"
        token = base64.b64encode(pair.encode("utf-8")).decode("ascii")
        return [("Authorization", f"Basic {token}")]
    if mode in {"bearer", "token"}:
        return [("Authorization", f"Bearer {value}")]
    if mode in {"cookie", "cookies", "session"}:
        return [("Cookie", value)]
    return [(name, value)]


def quote(value: str) -> str:
    return shlex.quote(value)


def target_hosts(ctx: ToolContext) -> list[str]:
    seen, out = set(), []
    for t in ctx.targets:
        if t.host not in seen:
            seen.add(t.host)
            out.append(t.host)
    return out


def web_urls(ctx: ToolContext) -> list[str]:
    """Shared + target web URLs, canonicalized and deduped in first-seen order.

    ``https://host`` and ``https://host:443`` are the same origin and must not
    be scanned twice (see ``app/core/urlutils.py``).
    """
    from ..urlutils import canonical_origin, dedupe_urls

    from ..targets import parse_target

    hosts = {target.host.lower() for target in ctx.targets if not target.url}
    origins = {canonical_origin(target.url) for target in ctx.targets if target.url}
    urls: list[str] = []
    for url in ctx.shared.get("urls") or []:
        parsed = parse_target(str(url))
        if parsed.valid and parsed.url and (
                parsed.host in hosts or canonical_origin(parsed.url) in origins):
            urls.append(parsed.url)
    urls.extend(t.url for t in ctx.targets if t.url)
    return dedupe_urls(urls)


def severity_rank(value: str) -> int:
    return config.SEVERITY_WEIGHT.get(normalize_severity(value), 1)
