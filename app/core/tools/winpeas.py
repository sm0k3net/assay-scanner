"""WinPEAS privilege-escalation enumeration over WinRM (opt-in, writes a temp file).

Unlike the Linux collector, WinPEAS cannot be streamed: Windows needs a file to
execute. With ``allow_peass`` enabled, Assay base64-stages the operator-supplied
script into ``%TEMP%``, runs it, and removes it in the same command. Nothing is
persisted on the target beyond that single invocation, and the deletion is part of
the command so a crash cannot leave it behind silently.

The script is not bundled (licence). Place ``winpeas.bat`` in ``ASSAY_PEASS_DIR``
or point the ``script`` option at it.
"""
from __future__ import annotations

import base64
import hashlib
import re
import time
from pathlib import Path
from typing import Any

from ... import config
from .. import assurance
from .base import BaseTool, ToolContext, ToolOutcome, make_finding
from .registry import register

MAX_SCRIPT_BYTES = 4 * 1024 * 1024
MAX_OUTPUT = 2_000_000
MAX_FINDINGS = 25
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

MARKERS: tuple[tuple[str, str, str, str], ...] = (
    ("WPEAS-1", "AlwaysInstallElevated policy enabled", "critical",
     r"(?i)AlwaysInstallElevated[^\n]{0,60}(?:1|enabled|true)"),
    ("WPEAS-2", "Impersonation privilege available", "high",
     r"(?i)SeImpersonatePrivilege[^\n]{0,40}(?:Enabled|enabled)"),
    ("WPEAS-3", "Unquoted service path", "high",
     r"(?i)unquoted service path"),
    ("WPEAS-4", "Writable service binary or directory", "high",
     r"(?i)(?:writable|Modifiable)[^\n]{0,80}(?:service|binary|directory)"),
    ("WPEAS-5", "Stored credentials found", "critical",
     r"(?i)(?:password|credential)[^\n]{0,40}(?:found|found in|:)\s*\S"),
    ("WPEAS-6", "Kernel exploit reference", "medium",
     r"CVE-\d{4}-\d{4,}"),
)


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def script_path(ctx: ToolContext) -> Path:
    explicit = str(ctx.tool_opt("script", "") or "").strip()
    if explicit:
        candidate = Path(explicit).expanduser().resolve()
        try:
            candidate.relative_to(Path(config.PEASS_DIR).resolve())
        except ValueError:
            # A script outside the PEASS directory is refused: the content is
            # executed on the target, so the allow-list must stay narrow.
            return Path("/nonexistent/peass-script-outside-peass-dir")
        return candidate
    name = str(ctx.tool_opt("script_name", "winpeas.bat") or "winpeas.bat")
    return Path(config.PEASS_DIR) / name


def stage_command(script: bytes, name: str = "wp.bat") -> str:
    """One PowerShell command that stages, runs and deletes the script."""
    encoded = base64.b64encode(script).decode("ascii")
    return (
        "$ErrorActionPreference='SilentlyContinue';"
        f"$f=Join-Path $env:TEMP '{name}';"
        f"[IO.File]::WriteAllBytes($f,[Convert]::FromBase64String('{encoded}'));"
        "try { & cmd.exe /c $f 2>&1 } finally { Remove-Item $f -Force -ErrorAction SilentlyContinue }"
    )


def parse_markers(output: str, limit: int = MAX_FINDINGS) -> list[dict]:
    text = _ANSI.sub("", str(output or ""))
    found: list[dict] = []
    for marker_id, title, severity, pattern in MARKERS:
        regex = re.compile(pattern, re.MULTILINE)
        line = ""
        for match in regex.finditer(text):
            start = text.rfind("\n", 0, match.start()) + 1
            end = text.find("\n", match.end())
            candidate = re.sub(r"\s+", " ", text[start: end if end != -1 else len(text)]).strip()
            if candidate:
                line = candidate[:300]
                break
        if not line:
            continue
        found.append({"rule": marker_id, "title": title, "severity": severity,
                      "evidence": line, "domain": "privesc", "result": "fail"})
        if len(found) >= limit:
            break
    return found


@register
class WinPeasTool(BaseTool):
    name = "winpeas"
    label = "WinPEAS privilege escalation"
    phase = "verification-exploitation"
    description = ("Runs the operator-supplied WinPEAS script over WinRM (temporary "
                   "file, removed in the same command) and reports bounded markers.")
    binary = "pywinrm"
    intrusive = True
    default_options = {"timeout": 900, "allow_peass": False, "script": "",
                       "transport": "ntlm", "port": 5985}

    def preflight(self, executor: Any = None, options: dict | None = None
                  ) -> tuple[bool, str]:
        try:
            import winrm  # noqa: F401,PLC0415 - optional dependency

            return True, "pywinrm"
        except Exception:
            return False, "pywinrm is not installed"

    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        host = ctx.targets[0].host if ctx.targets else ""
        summary: dict[str, Any] = {
            "authenticated": False, "host": host, "findings": 0, "markers": 0,
            "limitations": [], "duration_s": 0.0,
        }
        limitations: list[str] = summary["limitations"]

        if not _truthy(ctx.tool_opt("allow_peass", False)):
            summary["skipped"] = "privilege escalation enumeration not authorized"
            summary["duration_s"] = round(time.monotonic() - started, 2)
            ctx.log("winpeas: allow_peass is not enabled; skipping")
            return ToolOutcome(ok=True, summary=summary)

        path = script_path(ctx)
        try:
            script = path.read_bytes()
        except OSError:
            summary["skipped"] = f"WinPEAS script not found at {path}"
            limitations.append("place winpeas.bat in ASSAY_PEASS_DIR or set the script option")
            summary["duration_s"] = round(time.monotonic() - started, 2)
            ctx.log(f"winpeas: script missing at {path}")
            return ToolOutcome(ok=True, summary=summary)
        if len(script) > MAX_SCRIPT_BYTES:
            return ToolOutcome(ok=False, error="WinPEAS script exceeds the size limit",
                               summary=summary)

        from .base import pick_credential

        credential = pick_credential(ctx, "winrm")
        if not credential:
            summary["skipped"] = "no credential configured"
            summary["duration_s"] = round(time.monotonic() - started, 2)
            return ToolOutcome(ok=True, summary=summary)
        target = str(credential.get("target") or "").strip()
        if not target or target.lower() not in {t.host.lower() for t in ctx.targets}:
            return ToolOutcome(ok=False, error="credential must match an explicit scan target",
                               summary=summary)
        summary["host"] = target

        try:
            import winrm  # noqa: PLC0415

            port = int(ctx.tool_opt("port", credential.get("port") or 5985) or 5985)
            transport = str(ctx.tool_opt("transport", "ntlm") or "ntlm").lower()
            session = winrm.Session(
                f"http://{target}:{port}/wsman",
                auth=(str(credential.get("username") or ""),
                      str(credential.get("secret") or "")),
                transport=transport)
        except Exception as exc:
            summary["duration_s"] = round(time.monotonic() - started, 2)
            return ToolOutcome(ok=False, error=f"WinRM session failed: {type(exc).__name__}",
                               summary=summary)

        summary["authenticated"] = True
        try:
            result = session.run_ps(stage_command(script))
            raw = getattr(result, "std_out", b"") or b""
            output = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
            status = getattr(result, "status_code", 0)
            if status not in (0, None):
                limitations.append(f"WinPEAS exited with {status}")
        except Exception as exc:
            summary["duration_s"] = round(time.monotonic() - started, 2)
            return ToolOutcome(ok=False, error=f"WinPEAS run failed: {type(exc).__name__}",
                               summary=summary)

        output = output[:MAX_OUTPUT]
        summary["output_bytes"] = len(output)
        markers = parse_markers(output)
        summary["markers"] = len(markers)

        findings = []
        for marker in markers[:MAX_FINDINGS]:
            findings.append(make_finding(
                name=f"[{marker['rule']}] {marker['title']}", severity=marker["severity"],
                target=target, host=target, service="winrm", tool=self.name,
                phase=self.phase, template_id=marker["rule"],
                description=f"WinPEAS reported a privilege-escalation signal: {marker['title']}.",
                evidence=marker["evidence"],
                remediation=("Review the referenced object, remove the escalation path "
                             "and re-run the enumeration to confirm."),
                fingerprint=f"winpeas:{target}:{marker['rule']}",
                validation_status="observed",
                validation_method="authenticated WinPEAS enumeration"))
        summary["findings"] = len(findings)

        results = [{"rule": m["rule"], "title": m["title"], "domain": "privesc",
                    "severity": m["severity"], "result": "fail",
                    "expected": "no escalation path", "actual": m["evidence"],
                    "authority": "PEASS-ng WinPEAS", "fact": m["rule"]}
                   for m in markers]
        evidence_info = assurance.record_check_run(
            ctx, provider="assay-agent", asset_identity=target, host=target,
            facts={"digest_source": "winpeas",
                   "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
                   "markers": [m["rule"] for m in markers]},
            results=results, profile="assay-privesc-winpeas/1",
            engine_version="assay-winpeas/1", schema_version="winpeas/1",
            coverage="complete" if output.strip() else "partial",
            privilege="sufficient", limitations=limitations, summary=summary)
        if evidence_info:
            summary["evidence"] = evidence_info
        summary["duration_s"] = round(time.monotonic() - started, 2)
        return ToolOutcome(findings=findings, summary=summary)
