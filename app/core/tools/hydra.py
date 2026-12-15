"""Hydra adapter: authorized credential-strength checks.

This tool is intrusive. It refuses to run unless BOTH
``allow_credential_attacks`` and ``hydra_acknowledge`` options are truthy, and
then only tests services discovered by nmap in the current scan context using
small login lists.
"""
from __future__ import annotations

import hashlib
import re
import time
from typing import Any, Sequence

from ..executor import ExecResult
from .base import BaseTool, ToolContext, ToolOutcome, make_finding, quote
from .registry import register

MAX_FINDINGS = 250
MAX_TARGETS = 12
MAX_CREDENTIALS = 20
MAX_PASSWORD_CHARS = 200

_ALLOWED_SERVICES = {"ssh", "ftp", "telnet", "rdp", "mysql", "mssql", "postgres",
                     "vnc", "http-get", "http-post"}
_SERVICE_ALIASES = {
    "ms-wbt-server": "rdp", "rdp": "rdp",
    "ms-sql-s": "mssql", "mssql": "mssql",
    "postgresql": "postgres", "postgres": "postgres",
    "http": "http-get", "https": "http-get", "http-alt": "http-get",
    "http-proxy": "http-get", "ssl/http": "http-get", "http-get": "http-get",
    "http-post": "http-post",
}
_DEFAULT_USERS = ["admin", "root", "user"]
_DEFAULT_PASSWORDS = ["admin", "password", "123456", "root", "toor", "letmein",
                      "welcome", "changeme"]

_HYDRA_RE = re.compile(
    r"\[(?P<port>\d+)\]\[(?P<service>[^\]]+)\]\s+host:\s*(?P<host>\S+)\s+"
    r"login:\s*(?P<user>\S+)\s+password:\s*(?P<password>.+?)\s*$", re.M)
_HYDRA_RE_NO_PORT = re.compile(
    r"\[(?P<service>[^\]]+)\]\s+host:\s*(?P<host>\S+)\s+"
    r"login:\s*(?P<user>\S+)\s+password:\s*(?P<password>.+?)\s*$", re.M)
_PASSWORD_IN_LOG = re.compile(r"(?i)(password:\s*)\S+")


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [p for p in re.split(r"[\r\n,;]+", value) if p.strip()]
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            out.extend(_as_list(item))
        return out
    return [str(value)]


def _redacted(argv: Sequence[str]) -> str:
    """Command string safe to log; password operands are masked."""
    out: list[str] = []
    mask_next = False
    for token in argv:
        if mask_next:
            out.append("<redacted>")
            mask_next = False
            continue
        out.append(quote(str(token)))
        if token in {"-p", "--password"}:
            mask_next = True
    return " ".join(out)


def _exec(ctx: ToolContext, argv: Sequence[str], timeout: int,
          on_line=None) -> ExecResult:
    """Run hydra; the caller logs a redacted command instead of this argv."""
    return ctx.run(list(argv), timeout=timeout, on_line=on_line)


def secret_marker(secret: str) -> str:
    """Non-reversible, stable identity for a recovered secret.

    Findings and reports are exported and shared, and credentials must never be
    persisted there (CONTRACT: secrets are write-only). A truncated digest keeps
    de-duplication and fingerprint stability without storing the value.
    """
    digest = hashlib.sha256(str(secret or "").encode("utf-8", "replace")).hexdigest()
    return f"sha256:{digest[:12]}"


def _credential_evidence(host, port, service, user, password, match) -> str:
    """Evidence text for a recovered credential, with the secret withheld."""
    marker = secret_marker(password)
    return (f"Target: {host}:{port} ({service})\n"
            f"Login: {user}\n"
            f"Password: {marker} (value withheld from evidence)\n"
            f"Raw: [{match['port']}][{match['service']}] host: {host} "
            f"login: {user} password: {marker}")


@register
class HydraTool(BaseTool):
    name = "hydra"
    label = "Hydra"
    phase = "verification-exploitation"
    description = ("Credential-strength verification against discovered SSH, FTP, "
                   "database and web-login services. Intrusive: requires explicit "
                   "authorization options.")
    binary = "hydra"
    intrusive = True
    default_options = {
        "allow_credential_attacks": False,
        "hydra_acknowledge": False,
        "users": "",
        "passwords": "",
        "target_timeout": 120,
        "timeout": 600,
        "path": "/",
    }

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        findings: list[dict[str, Any]] = []
        try:
            if not (ctx.opt("allow_credential_attacks") and ctx.opt("hydra_acknowledge")):
                ctx.log("hydra: skipped - credential attacks are not authorized")
                return ToolOutcome(ok=True, summary={
                    "skipped": "credential attacks not authorized",
                    "targets": 0, "credentials": 0, "findings": 0,
                    "duration_s": 0.0,
                })

            targets = self._targets(ctx)
            if not targets:
                return ToolOutcome(ok=True, summary={
                    "skipped": "no eligible services in scan context",
                    "targets": 0, "credentials": 0, "findings": 0,
                    "duration_s": 0.0,
                })

            users = _as_list(ctx.opt("hydra_users")) or _as_list(ctx.opt("users")) or list(_DEFAULT_USERS)
            passwords = (_as_list(ctx.opt("hydra_passwords"))
                         or _as_list(ctx.opt("passwords")) or list(_DEFAULT_PASSWORDS))
            users = [u for u in users if u][:50]
            passwords = [p for p in passwords if p][:50]
            try:
                users_path = ctx.write_remote("hydra-users.txt", "\n".join(users) + "\n")
                passwords_path = ctx.write_remote("hydra-passwords.txt",
                                                  "\n".join(passwords) + "\n")
            except Exception as exc:
                return ToolOutcome(ok=False, error=f"could not stage hydra wordlists: {exc}")

            budget = ctx.timeout(600)
            per_target = max(20, min(120, int(ctx.tool_opt("target_timeout", 120) or 120)))
            tested = 0
            seen: set[tuple[str, int, str, str]] = set()
            path_suffix = str(ctx.tool_opt("path", "/") or "/")

            for service, host, port in targets:
                if ctx.cancel():
                    ctx.log("hydra: cancelled")
                    break
                elapsed = time.monotonic() - started
                if elapsed >= budget - 5:
                    ctx.log("hydra: time budget exhausted")
                    break
                remaining = max(20, min(per_target, int(budget - elapsed)))
                mapped = ctx.map_host(host)
                argv = [
                    ctx.binary or "hydra",
                    "-L", users_path, "-P", passwords_path,
                    "-t", "4", "-f", "-I", "-V", "-s", str(port),
                    mapped, service,
                ]
                if service in {"http-get", "http-post"}:
                    argv.append(path_suffix or "/")
                ctx.log("$ " + _redacted(argv))
                result = _exec(ctx, argv, remaining, on_line=self._line_callback(ctx))
                tested += 1

                if self._is_missing(result):
                    ctx.log("hydra: binary is not available; skipping credential checks")
                    return ToolOutcome(ok=True, summary={
                        "skipped": "hydra binary is not available",
                        "targets": len(targets), "tested": tested, "credentials": 0,
                        "findings": 0,
                        "duration_s": round(time.monotonic() - started, 2),
                    })

                for match in self._credentials(result.output or ""):
                    user, password = match["user"], match["password"]
                    key = (host, port, user, password)
                    if key in seen or len(seen) >= MAX_CREDENTIALS:
                        continue
                    seen.add(key)
                    password = password[:MAX_PASSWORD_CHARS]
                    # A recovered password is evidence of compromise, not a
                    # credential to store: findings and reports leave the
                    # instance, so persist a non-reversible marker instead.
                    evidence = _credential_evidence(host, port, service, user, password, match)
                    findings.append(make_finding(
                        name=f"Valid {service} credentials for '{user}' on {host}:{port}",
                        severity="critical",
                        target=f"{host}:{port}",
                        host=host,
                        port=port,
                        service=service,
                        tool=self.name,
                        phase=self.phase,
                        cvss=9.8,
                        cwe="CWE-521",
                        owasp="A07:2021",
                        description=(f"Hydra accepted the credential '{user}' against the "
                                     f"{service} service on {host}:{port}. Weak or default "
                                     "passwords allow direct unauthorized access."),
                        evidence=evidence[:4000],
                        remediation=("Rotate the credential immediately, disable password "
                                     "authentication in favour of keys/MFA where possible, "
                                     "lock out repeated failures and audit access logs."),
                        refs=["https://cwe.mitre.org/data/definitions/521.html",
                              "https://owasp.org/Top10/A07_2021-Identification_and_"
                              "Authentication_Failures/"],
                        fingerprint=f"hydra:{host}:{port}:{user}:{secret_marker(password)}",
                    ))

            duration = round(time.monotonic() - started, 2)
            summary = {
                "targets": len(targets),
                "tested": tested,
                "credentials": len(seen),
                "findings": min(len(findings), MAX_FINDINGS),
                "duration_s": duration,
            }
            if len(findings) > MAX_FINDINGS:
                summary["findings_truncated"] = len(findings) - MAX_FINDINGS
                findings = findings[:MAX_FINDINGS]
            return ToolOutcome(findings=findings, summary=summary)
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"hydra adapter error: {exc}")
            return ToolOutcome(ok=False, error=f"hydra adapter failed: {exc}",
                               findings=findings,
                               summary={"duration_s": round(time.monotonic() - started, 2)})

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _targets(ctx: ToolContext) -> list[tuple[str, str, int]]:
        services = ctx.shared.get("services") or []
        out: list[tuple[str, str, int]] = []
        seen: set[tuple[str, str, int]] = set()
        if not isinstance(services, list):
            return out
        for item in services:
            if not isinstance(item, dict):
                continue
            raw = str(item.get("service") or "").strip().lower()
            service = _SERVICE_ALIASES.get(raw, raw)
            if service not in _ALLOWED_SERVICES:
                continue
            host = str(item.get("host") or "").strip()
            if not host:
                continue
            try:
                port = int(item.get("port") or 0)
            except (TypeError, ValueError):
                continue
            if not port:
                continue
            key = (service, host, port)
            if key in seen:
                continue
            seen.add(key)
            out.append((service, host, port))
            if len(out) >= MAX_TARGETS:
                break
        return out

    @staticmethod
    def _credentials(output: str) -> list[dict[str, str]]:
        matches: list[dict[str, str]] = []
        seen: set[tuple[str, str, str]] = set()
        for regex in (_HYDRA_RE, _HYDRA_RE_NO_PORT):
            for match in regex.finditer(output or ""):
                data = match.groupdict()
                key = (data.get("host", ""), data.get("user", ""), data.get("password", ""))
                if key in seen:
                    continue
                seen.add(key)
                matches.append({
                    "host": data.get("host", ""),
                    "port": data.get("port", ""),
                    "service": data.get("service", ""),
                    "user": data.get("user", ""),
                    "password": data.get("password", "").strip(),
                })
        return matches

    @staticmethod
    def _line_callback(ctx: ToolContext):
        def _cb(line: str) -> bool:
            redacted = _PASSWORD_IN_LOG.sub(r"\1<redacted>", line.rstrip())
            if redacted.strip():
                ctx.log(f"hydra: {redacted}")
            return not ctx.cancel()
        return _cb

    @staticmethod
    def _is_missing(result: ExecResult) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        return (result.exit_code == 127 or "hydra is not installed" in text
                or "binary not found" in text)
