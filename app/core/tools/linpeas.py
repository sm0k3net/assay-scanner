"""LinPEAS privilege-escalation enumeration over SSH (opt-in).

The PEASS-ng scripts are not bundled — their licence is not ours to redistribute.
The operator places ``linpeas.sh`` in ``ASSAY_PEASS_DIR`` (default
``app/resources/peass``) or points the ``script`` option at a file.

Safety posture:

* double opt-in: the scan must set ``allow_peass`` **and** a script must exist;
* the script is streamed to ``bash -s`` over the existing SSH session, so nothing
  is written to the target's disk by Assay itself;
* output is capped, ANSI stripped, and never persisted raw — only a digest and the
  bounded markers become evidence;
* the credential is never logged or written to evidence.
"""
from __future__ import annotations

import hashlib
import re
import time
from pathlib import Path
from typing import Any

from ... import config
from .. import assurance
from .base import BaseTool, ToolContext, ToolOutcome, make_finding
from .registry import register
from .ssh_inventory import (_load_paramiko, _load_private_key, _resolve_credential,
                            BANNER_TIMEOUT, CONNECT_TIMEOUT)

MAX_SCRIPT_BYTES = 4 * 1024 * 1024
MAX_OUTPUT = 3_000_000
MAX_FINDINGS = 25
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# (id, title, severity, pattern) — each marker becomes one bounded finding.
MARKERS: tuple[tuple[str, str, str, str], ...] = (
    ("PEASS-1", "Passwordless sudo rule", "high",
     r"(?i)NOPASSWD\s*:\s*ALL|NOPASSWD"),
    ("PEASS-2", "User can control the Docker daemon", "high",
     r"(?i)is in the (?:docker|podman) group|docker group"),
    ("PEASS-3", "Writable system account file", "critical",
     r"(?i)(?:/etc/passwd|/etc/shadow)[^\n]{0,80}(?:writable|write|Writable)"),
    ("PEASS-4", "Dangerous Linux capability granted", "medium",
     r"\bcap_(?:setuid|setgid|sys_admin|dac_read_search|dac_override|sys_ptrace)\b"),
    ("PEASS-5", "SUID/SGID binary present", "low",
     r"(?i)^.*?(?:^|\s)(?:SUID|SGID)\b|\bsuid\b"),
    ("PEASS-6", "Kernel exploit reference", "medium",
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
    name = str(ctx.tool_opt("script_name", "linpeas.sh") or "linpeas.sh")
    return Path(config.PEASS_DIR) / name


def parse_markers(output: str, limit: int = MAX_FINDINGS) -> list[dict]:
    """Return one bounded marker per rule id, with a short evidence line."""
    text = _ANSI.sub("", str(output or ""))
    found: list[dict] = []
    for marker_id, title, severity, pattern in MARKERS:
        regex = re.compile(pattern, re.MULTILINE)
        line = ""
        for match in regex.finditer(text):
            start = text.rfind("\n", 0, match.start()) + 1
            end = text.find("\n", match.end())
            candidate = text[start: end if end != -1 else len(text)].strip()
            candidate = re.sub(r"\s+", " ", candidate)[:300]
            if candidate:
                line = candidate
                break
        if not line:
            continue
        found.append({"rule": marker_id, "title": title, "severity": severity,
                      "evidence": line, "domain": "privesc", "result": "fail"})
        if len(found) >= limit:
            break
    return found


def _exec_script(client: Any, command: str, payload: bytes, timeout: int) -> str:
    """Send a script on stdin and return capped combined output."""
    stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    try:
        stdin.write(payload)
        try:
            stdin.channel.shutdown_write()
        except Exception:
            stdin.close()
    except Exception:
        try:
            stdin.close()
        except Exception:
            pass
    chunks: list[str] = []
    size = 0
    for stream, budget in ((stdout, MAX_OUTPUT), (stderr, MAX_OUTPUT // 4)):
        while size < budget:
            try:
                chunk = stream.read(min(65536, budget - size))
            except Exception:
                break
            if not chunk:
                break
            if isinstance(chunk, bytes):
                chunk = chunk.decode("utf-8", "replace")
            chunks.append(chunk)
            size += len(chunk)
    return "".join(chunks)


@register
class LinPeasTool(BaseTool):
    name = "linpeas"
    label = "LinPEAS privilege escalation"
    phase = "verification-exploitation"
    description = ("Runs the operator-supplied LinPEAS script over SSH (streamed on "
                   "stdin) and reports bounded privilege-escalation markers.")
    binary = "paramiko"
    intrusive = True
    default_options = {"timeout": 900, "allow_peass": False, "script": ""}

    def preflight(self, executor: Any = None, options: dict | None = None
                  ) -> tuple[bool, str]:
        if _load_paramiko() is None:
            return False, "paramiko is not installed"
        return True, "paramiko"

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
            ctx.log("linpeas: allow_peass is not enabled; skipping")
            return ToolOutcome(ok=True, summary=summary)

        path = script_path(ctx)
        try:
            script = path.read_bytes()
        except OSError:
            summary["skipped"] = f"LinPEAS script not found at {path}"
            limitations.append("place linpeas.sh in ASSAY_PEASS_DIR or set the script option")
            summary["duration_s"] = round(time.monotonic() - started, 2)
            ctx.log(f"linpeas: script missing at {path}")
            return ToolOutcome(ok=True, summary=summary)
        if len(script) > MAX_SCRIPT_BYTES:
            return ToolOutcome(ok=False, error="LinPEAS script exceeds the size limit",
                               summary=summary)

        credential = _resolve_credential(ctx)
        if not credential:
            summary["skipped"] = "no credential configured"
            summary["duration_s"] = round(time.monotonic() - started, 2)
            return ToolOutcome(ok=True, summary=summary)
        target = str(credential.get("target") or "").strip()
        if not target or target.lower() not in {t.host.lower() for t in ctx.targets}:
            return ToolOutcome(ok=False, error="SSH credential must match an explicit scan target",
                               summary=summary)
        summary["host"] = target

        paramiko_module = _load_paramiko()
        client = None
        try:
            client = paramiko_module.SSHClient()
            client.load_system_host_keys()
            client.set_missing_host_key_policy(paramiko_module.RejectPolicy())
            kwargs: dict[str, Any] = {
                "hostname": target, "port": int(credential.get("port") or 22),
                "username": str(credential.get("username") or ""),
                "timeout": CONNECT_TIMEOUT, "banner_timeout": BANNER_TIMEOUT,
                "allow_agent": False, "look_for_keys": False,
            }
            if str(credential.get("auth_type") or "password") == "key":
                kwargs["pkey"] = _load_private_key(
                    paramiko_module, str(credential.get("secret") or ""),
                    str(credential.get("passphrase") or "") or None)
            else:
                kwargs["password"] = str(credential.get("secret") or "")
            ctx.log(f"linpeas: connecting to {target} (read-only enumeration, script on stdin)")
            client.connect(**kwargs)
            summary["authenticated"] = True
            output = _exec_script(client, "bash -s 2>&1", script, ctx.timeout(900))
        except Exception as exc:
            summary["duration_s"] = round(time.monotonic() - started, 2)
            return ToolOutcome(ok=False, error=f"LinPEAS run failed: {type(exc).__name__}",
                               summary=summary)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

        summary["output_bytes"] = len(output)
        if not output.strip():
            limitations.append("LinPEAS produced no output")
        markers = parse_markers(output)
        summary["markers"] = len(markers)

        findings = []
        for marker in markers[:MAX_FINDINGS]:
            findings.append(make_finding(
                name=f"[{marker['rule']}] {marker['title']}", severity=marker["severity"],
                target=target, host=target, tool=self.name, phase=self.phase,
                template_id=marker["rule"],
                description=(f"LinPEAS reported a privilege-escalation signal: "
                             f"{marker['title']}."),
                evidence=marker["evidence"],
                remediation=("Review the referenced object, remove the escalation path "
                             "and re-run the enumeration to confirm."),
                fingerprint=f"linpeas:{target}:{marker['rule']}",
                validation_status="observed",
                validation_method="authenticated LinPEAS enumeration"))
        summary["findings"] = len(findings)

        facts = {"digest_source": "linpeas", "markers": [m["rule"] for m in markers],
                 "output_bytes": len(output)}
        results = [{"rule": m["rule"], "title": m["title"], "domain": "privesc",
                    "severity": m["severity"], "result": "fail",
                    "expected": "no escalation path", "actual": m["evidence"],
                    "authority": "PEASS-ng LinPEAS", "fact": m["rule"]}
                   for m in markers]
        evidence_info = assurance.record_check_run(
            ctx, provider="assay-agent", asset_identity=target, host=target,
            facts={**facts, "output_sha256": hashlib.sha256(output.encode()).hexdigest()},
            results=results, profile="assay-privesc-linpeas/1",
            engine_version="assay-linpeas/1", schema_version="linpeas/1",
            coverage="complete" if output.strip() else "partial",
            privilege="sufficient", limitations=limitations, summary=summary)
        if evidence_info:
            summary["evidence"] = evidence_info
        summary["duration_s"] = round(time.monotonic() - started, 2)
        return ToolOutcome(findings=findings, summary=summary)
