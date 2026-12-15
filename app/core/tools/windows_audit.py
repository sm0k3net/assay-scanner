"""Authenticated Windows assessment (``windows_audit``).

Read-only credentialed checks over WinRM against the baseline in
:mod:`app.core.checks_windows`. Credentials come from the same project-scoped
credential store as the SSH collector and are never logged or stored in evidence.

The transport is optional: without ``pywinrm`` the step is reported unavailable and
the scan continues. Tests inject a session factory instead of a live host.
"""
from __future__ import annotations

import time
from typing import Any

from .. import checks_windows
from .base import BaseTool, ToolContext, ToolOutcome, make_finding
from .registry import register
from .ssh_inventory import _resolve_credential

MAX_FINDINGS = 100
MAX_OUTPUT = 200_000

# Tests inject a session factory instead of touching pywinrm or a host.
_session_factory = None


def _winrm():
    try:
        import winrm  # noqa: PLC0415 - optional dependency

        return winrm
    except Exception:
        return None


@register
class WindowsAuditTool(BaseTool):
    name = "windows_audit"
    label = "Authenticated Windows audit"
    phase = "enumeration"
    description = ("Read-only authenticated Windows configuration assessment over WinRM "
                   "(SMBv1, RDP, Defender, firewall, password policy, guest account).")
    binary = "pywinrm"
    intrusive = False
    default_options = {"timeout": 300, "transport": "ntlm", "port": 5985}

    # ------------------------------------------------------------------ preflight
    def preflight(self, executor: Any = None, options: dict | None = None
                  ) -> tuple[bool, str]:
        winrm = _winrm()
        if winrm is None and _session_factory is None:
            return False, "pywinrm is not installed"
        detail = "pywinrm" if winrm is not None else "injected session"
        if options is not None:
            credential = options.get("_credential")
            configured = (bool(options.get("credential_id"))
                          or (isinstance(credential, dict)
                              and credential.get("username") and credential.get("secret")))
            if not configured:
                return False, "no credential configured"
        return True, detail

    # ----------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        host = ctx.targets[0].host if ctx.targets else ""
        summary: dict[str, Any] = {
            "authenticated": False, "host": host, "rules": len(checks_windows.RULES),
            "pass": 0, "fail": 0, "unknown": 0, "findings": 0, "coverage": "none",
            "limitations": [], "duration_s": 0.0,
        }
        limitations: list[str] = summary["limitations"]

        from .base import pick_credential

        credential = pick_credential(ctx, "winrm")
        if not credential:
            summary["skipped"] = "no credential configured"
            limitations.append("no Windows credential configured for this project")
            summary["duration_s"] = round(time.monotonic() - started, 2)
            ctx.log("windows_audit: no credential configured; skipping")
            return ToolOutcome(ok=True, summary=summary)

        target = str(credential.get("target") or "").strip()
        if not target or target.lower() not in {t.host.lower() for t in ctx.targets}:
            return ToolOutcome(ok=False, error="credential must match an explicit scan target",
                               summary=summary)
        summary["host"] = target
        username = str(credential.get("username") or "").strip()
        secret = str(credential.get("secret") or "")
        if not username or not secret:
            return ToolOutcome(ok=False, error="credential is incomplete", summary=summary)

        try:
            port = int(ctx.tool_opt("port", credential.get("port") or 5985) or 5985)
        except (TypeError, ValueError):
            port = 5985
        transport = str(ctx.tool_opt("transport", "ntlm") or "ntlm").strip().lower()
        if transport not in {"ntlm", "basic", "kerberos", "credssp"}:
            transport = "ntlm"

        session = None
        if _session_factory is not None:
            session = _session_factory()
        else:
            winrm = _winrm()
            if winrm is None:
                summary["skipped"] = "pywinrm is not installed"
                summary["duration_s"] = round(time.monotonic() - started, 2)
                return ToolOutcome(ok=True, summary=summary)
            try:
                endpoint = f"http://{target}:{port}/wsman"
                session = winrm.Session(endpoint, auth=(username, secret),
                                        transport=transport)
            except Exception as exc:
                summary["duration_s"] = round(time.monotonic() - started, 2)
                return ToolOutcome(ok=False, error=f"WinRM session failed: {type(exc).__name__}",
                                   summary=summary)

        summary["authenticated"] = True
        outputs: dict[str, str] = {}
        for key, command in checks_windows.COMMANDS.items():
            if ctx.cancel():
                limitations.append("cancelled during collection")
                break
            try:
                result = session.run_ps(command)
            except Exception as exc:
                limitations.append(f"{key}: {type(exc).__name__}")
                continue
            raw = getattr(result, "std_out", b"") or b""
            text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
            outputs[key] = text[:MAX_OUTPUT]
            status = getattr(result, "status_code", 0)
            if status not in (0, None):
                limitations.append(f"{key}: exit {status}")

        facts = checks_windows.facts_from_outputs(outputs)
        results = checks_windows.evaluate(facts)
        counts = checks_windows.summary(results)
        summary.update({"pass": counts["pass"], "fail": counts["fail"],
                        "unknown": counts["unknown"],
                        "coverage": "complete" if not counts["unknown"] else "partial"})
        if limitations:
            summary["coverage"] = "partial"

        privilege = "sufficient" if not limitations else "limited"
        findings = []
        for item in results:
            if item["result"] != "fail" or len(findings) >= MAX_FINDINGS:
                continue
            findings.append(make_finding(
                name=f"[{item['rule']}] {item['title']}", severity=item["severity"],
                target=target, host=target, service="winrm", tool=self.name,
                phase=self.phase, template_id=item["rule"],
                description=(f"{item['title']}. Expected {item['expected']!r}, observed "
                             f"{item['actual']!r} on {target}. Authority: {item['authority']}."),
                evidence=f"fact {item['fact']} = {item['actual']!r}",
                remediation=item["remediation"],
                fingerprint=f"windows_audit:{target}:{item['rule']}",
                validation_status="observed",
                validation_method="authenticated read-only WinRM check"))
        summary["findings"] = len(findings)

        from .. import assurance

        evidence_info = assurance.record_check_run(
            ctx, provider="assay-agent", asset_identity=target, host=target,
            facts=facts, results=results, profile=checks_windows.PROFILE,
            engine_version="assay-windows-audit/1", schema_version="windows-baseline/1",
            coverage=summary["coverage"], privilege=privilege,
            limitations=limitations, summary=summary)
        if evidence_info:
            summary["evidence"] = evidence_info
        summary["duration_s"] = round(time.monotonic() - started, 2)
        return ToolOutcome(findings=findings, summary=summary)
