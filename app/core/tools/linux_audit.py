"""Authenticated Linux configuration assessment (``linux_audit``).

Nessus-style credentialed check: connects with the scan's SSH credential, runs the
fixed read-only command set from :mod:`app.core.checks`, evaluates a CIS-aligned
baseline and records the result in the assessment-assurance model.

Safety properties, enforced by construction:

* only ``checks.COMMANDS`` are executed — no sudo, no writes, no arbitrary paths;
* the secret is never logged, summarised or written to evidence;
* output per command is capped by the SSH helper, and the connection is always
  closed in ``finally``;
* evidence persistence is best-effort: a storage failure degrades the step summary,
  it never aborts the scan.
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from .. import checks
from .base import BaseTool, ToolContext, ToolOutcome, make_finding
from .registry import register
from .ssh_inventory import (_exec, _load_paramiko, _load_private_key,
                            _resolve_credential, BANNER_TIMEOUT, CONNECT_TIMEOUT)

MAX_FINDINGS = 100

# Rule outcome -> stored evaluation result (prompt 01 section 7 buckets).
_RESULT_MAP = {"pass": "pass", "fail": "fail", "unknown": "unknown"}


def _facts_digest(facts: dict[str, Any]) -> str:
    canonical = json.dumps(facts, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@register
class LinuxAuditTool(BaseTool):
    name = "linux_audit"
    label = "Authenticated Linux audit"
    phase = "enumeration"
    description = ("Read-only authenticated configuration assessment against a "
                   "CIS-aligned baseline (SSH, kernel, accounts, services, file modes).")
    binary = "paramiko"
    intrusive = False
    default_options = {"timeout": 300}

    # ------------------------------------------------------------------ preflight
    def preflight(self, executor: Any = None, options: dict | None = None
                  ) -> tuple[bool, str]:
        paramiko_module = _load_paramiko()
        if paramiko_module is None:
            return False, "paramiko is not installed"
        detail = f"paramiko {getattr(paramiko_module, '__version__', '')}".strip()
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
            "authenticated": False, "host": host, "rules": len(checks.RULES),
            "pass": 0, "fail": 0, "unknown": 0, "findings": 0,
            "coverage": "none", "limitations": [], "duration_s": 0.0,
        }
        limitations: list[str] = summary["limitations"]

        credential = _resolve_credential(ctx)
        if not credential:
            summary["skipped"] = "no credential configured"
            limitations.append("no SSH credential configured for this project")
            summary["duration_s"] = round(time.monotonic() - started, 2)
            ctx.log("linux_audit: no credential configured; skipping")
            return ToolOutcome(ok=True, summary=summary)

        paramiko_module = _load_paramiko()
        if paramiko_module is None:
            summary["duration_s"] = round(time.monotonic() - started, 2)
            return ToolOutcome(ok=False, error="paramiko is not installed", summary=summary)

        target = str(credential.get("target") or "").strip()
        if not target or target.lower() not in {t.host.lower() for t in ctx.targets}:
            return ToolOutcome(ok=False, error="SSH credential must match an explicit scan target",
                               summary=summary)
        summary["host"] = target
        username = str(credential.get("username") or "").strip()
        secret = str(credential.get("secret") or "")
        passphrase = str(credential.get("passphrase") or "")
        auth_type = str(credential.get("auth_type") or "password").strip().lower()
        if not username or not secret:
            return ToolOutcome(ok=False, error="credential is incomplete", summary=summary)
        try:
            port = int(credential.get("port") or 22)
        except (TypeError, ValueError):
            port = 22

        client = None
        try:
            client = paramiko_module.SSHClient()
            client.load_system_host_keys()
            client.set_missing_host_key_policy(paramiko_module.RejectPolicy())
            kwargs: dict[str, Any] = {
                "hostname": target, "port": port, "username": username,
                "timeout": CONNECT_TIMEOUT, "banner_timeout": BANNER_TIMEOUT,
                "allow_agent": False, "look_for_keys": False,
            }
            if auth_type == "key":
                kwargs["pkey"] = _load_private_key(paramiko_module, secret, passphrase)
            else:
                kwargs["password"] = secret
            ctx.log(f"linux_audit: connecting to {target}:{port} as {username} "
                    f"({auth_type} auth, read-only checks)")
            client.connect(**kwargs)
            summary["authenticated"] = True

            outputs: dict[str, str] = {}
            for key, command in checks.COMMANDS.items():
                if ctx.cancel():
                    limitations.append("cancelled during collection")
                    break
                try:
                    _status, output = _exec(client, command)
                except Exception as exc:
                    limitations.append(f"{key}: {type(exc).__name__}")
                    continue
                outputs[key] = output
                if not output.strip() and key != "uid":
                    limitations.append(f"{key}: no output")
        except Exception as exc:
            summary["duration_s"] = round(time.monotonic() - started, 2)
            return ToolOutcome(ok=False, error=f"SSH connection failed: {type(exc).__name__}",
                               summary=summary)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

        uid = str(outputs.get("uid", "")).strip()
        privilege = "sufficient" if uid == "0" else "limited"
        summary["privilege"] = privilege
        summary["uid"] = uid

        facts = checks.facts_from_outputs(outputs)
        results = checks.evaluate(facts)
        counts = checks.summary(results)
        summary.update({"pass": counts["pass"], "fail": counts["fail"],
                        "unknown": counts["unknown"], "coverage": "complete"})
        if counts["unknown"]:
            summary["coverage"] = "partial"
        if limitations:
            summary["coverage"] = "partial"

        findings = []
        for item in results:
            if item["result"] != "fail" or len(findings) >= MAX_FINDINGS:
                continue
            findings.append(make_finding(
                name=f"[{item['rule']}] {item['title']}", severity=item["severity"],
                target=target, host=target, tool=self.name, phase=self.phase,
                template_id=item["rule"],
                description=(f"{item['title']}. Expected {item['expected']!r}, observed "
                             f"{item['actual']!r} on {target}. Authority: {item['authority']}."),
                evidence=f"fact {item['fact']} = {item['actual']!r}",
                remediation=item["remediation"],
                fingerprint=f"linux_audit:{target}:{item['rule']}",
                validation_status="observed", validation_method="authenticated read-only check"))
        summary["findings"] = len(findings)

        evidence_info = self._persist_evidence(ctx, target, facts, results, outputs,
                                               privilege, summary, limitations)
        if evidence_info:
            summary["evidence"] = evidence_info
        summary["duration_s"] = round(time.monotonic() - started, 2)
        return ToolOutcome(findings=findings, summary=summary)

    # ---------------------------------------------------------------- evidence
    def _persist_evidence(self, ctx: ToolContext, host: str, facts: dict, results: list,
                          outputs: dict, privilege: str, summary: dict,
                          limitations: list[str]) -> dict | None:
        """Record the run as an assessment; never fail the step because of storage."""
        from .. import assurance

        return assurance.record_check_run(
            ctx, provider="assay-agent", asset_identity=host, host=host, facts=facts,
            results=results, profile=checks.PROFILE,
            engine_version="assay-linux-audit/1", schema_version="linux-audit/1",
            coverage=summary["coverage"], privilege=privilege,
            limitations=limitations, summary=summary)

    @staticmethod
    def _asset_id(project_id: str, host: str) -> str:
        try:
            from ... import db
            row = db.query_one("SELECT id FROM assets WHERE project_id = ? AND lower(host) = ?",
                               (project_id, (host or "").lower()))
            return row["id"] if row else ""
        except Exception:
            return ""
