"""Nikto adapter: web server misconfiguration and known-issue scanning.

Nikto's JSON report is an array of per-host objects, each containing a
``vulnerabilities`` list. Findings are normalised with CVEs/OSVDB references and
bounded per run.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Sequence
from urllib.parse import urlsplit

from ..executor import ExecResult
from .base import BaseTool, ToolContext, ToolOutcome, make_finding, quote, web_urls
from .registry import register

MAX_FINDINGS = 100
MAX_URLS = 3
DEFAULT_MAXTIME = 90

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
CWE_RE = re.compile(r"CWE-\d+", re.I)
OSVDB_RE = re.compile(r"OSVDB[- ]?(\d+)", re.I)

# Header-only observations prove a configuration detail, not an exploitable
# vulnerability: they are reported as "informational".
_HEADER_HINTS = (
    "x-frame-options", "content-security-policy", "strict-transport-security",
    "x-content-type-options", "httponly", "referrer-policy", "permissions-policy",
    "x-powered-by", "security header", "allowed http methods", "http methods",
    "access-control-allow-origin", "cors", "server leaks", "header",
)


def _exec(ctx: ToolContext, args: Sequence[str], timeout: int,
          on_line=None) -> ExecResult:
    argv = [ctx.binary or "nikto", *args]
    ctx.log("$ " + " ".join(quote(a) for a in argv))
    return ctx.run(argv, timeout=timeout, on_line=on_line)


def _severity_for(message: str) -> str:
    low = message.lower()
    if "access-control-allow-origin" in low or "cors" in low:
        # A permissive CORS header is an observation, not a vulnerability.
        return "info"
    if any(token in low for token in ("remote code execution", "sql injection",
                                      "command injection", "arbitrary file upload",
                                      "arbitrary file read")):
        return "critical"
    if "vulnerable" in low or CVE_RE.search(message):
        return "high"
    if ("directory indexing" in low or "directory listing" in low
            or "backup" in low or "osvdb" in low or "exposed" in low
            or "phpinfo" in low or "admin" in low):
        return "medium"
    if ("x-frame-options" in low or "content-security-policy" in low
            or "security header" in low or "header" in low
            or "allowed http methods" in low or "http methods" in low
            or "httponly" in low or "outdated" in low):
        return "low"
    return "info"


def _confidence_for(message: str) -> str:
    """CVE/OSVDB items are strong heuristics; header-only notes are informational."""
    if CVE_RE.search(message) or OSVDB_RE.search(message):
        return "likely"
    low = message.lower()
    if any(token in low for token in _HEADER_HINTS):
        return "informational"
    return "likely"


def _parse_items(text: str) -> list[dict[str, Any]]:
    start = text.find("[")
    end = text.rfind("]")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(text[start:end + 1])
    except (ValueError, TypeError):
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    items: list[dict[str, Any]] = []
    for host in data:
        if not isinstance(host, dict):
            continue
        host_name = str(host.get("host") or host.get("ip") or "")
        port = host.get("port")
        vulns = host.get("vulnerabilities")
        if isinstance(vulns, list):
            for vuln in vulns:
                if isinstance(vuln, dict):
                    record = dict(vuln)
                    record.setdefault("_host", host_name)
                    record.setdefault("_port", port)
                    items.append(record)
        elif "msg" in host:
            items.append(host)
    return items


def _refs_for(item: dict[str, Any], message: str) -> list[str]:
    refs: list[str] = []
    raw = str(item.get("references") or "")
    for token in re.split(r"[\s,;]+", raw):
        if token.startswith(("http://", "https://")) and token not in refs:
            refs.append(token)
    for cve in CVE_RE.findall(message):
        ref = f"https://nvd.nist.gov/vuln/detail/{cve.upper()}"
        if ref not in refs:
            refs.append(ref)
    for osvdb in OSVDB_RE.findall(message):
        ref = f"http://www.osvdb.org/{osvdb}"
        if ref not in refs:
            refs.append(ref)
    return refs


@register
class NiktoTool(BaseTool):
    name = "nikto"
    label = "Nikto"
    phase = "vulnerability-analysis"
    description = ("Web server configuration and known-vulnerability scanning with "
                   "CVE/OSVDB correlation.")
    binary = "nikto"
    intrusive = False
    default_options = {"maxtime": DEFAULT_MAXTIME, "max_urls": MAX_URLS, "timeout": 300}

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        findings: list[dict[str, Any]] = []
        artifacts: list[str] = []
        urls = [u for u in web_urls(ctx) if u.startswith(("http://", "https://"))]
        try:
            try:
                limit = int(ctx.tool_opt("max_urls", MAX_URLS) or MAX_URLS)
            except (TypeError, ValueError):
                limit = MAX_URLS
            urls = urls[:max(1, limit)]
            if not urls:
                return ToolOutcome(ok=True, summary={
                    "urls": 0, "items": 0, "findings": 0, "duration_s": 0.0,
                    "note": "no web URLs supplied"})

            try:
                maxtime = int(ctx.tool_opt("maxtime", DEFAULT_MAXTIME) or DEFAULT_MAXTIME)
            except (TypeError, ValueError):
                maxtime = DEFAULT_MAXTIME
            maxtime = max(30, min(600, maxtime))
            budget = ctx.timeout(600)
            seen: set[tuple[str, str, str]] = set()
            total_items = 0
            failures = successes = 0

            try:
                ctx.write_remote(".nikto-keep", "")
            except Exception:
                pass

            for index, original_url in enumerate(urls):
                if ctx.cancel() or len(findings) >= MAX_FINDINGS:
                    break
                elapsed = time.monotonic() - started
                if elapsed >= budget - 10:
                    ctx.log("nikto: time budget exhausted")
                    break
                remaining = max(45, min(maxtime + 30, int(budget - elapsed)))
                mapped_url = ctx.map_url(original_url)
                out_name = f"nikto-{index:02d}.json"
                out_path = ctx.remote_path(out_name)
                result = _exec(ctx, [
                    "-h", mapped_url, "-Format", "json", "-output", out_path,
                    "-nointeractive", "-maxtime", str(maxtime), "-ask", "no",
                ], remaining, on_line=ctx.on_line("nikto: "))
                if self._is_missing(result):
                    return ToolOutcome(ok=False, error="nikto is not available",
                                       findings=findings, artifacts=artifacts,
                                       summary={"urls": len(urls), "findings": len(findings),
                                                "duration_s": round(
                                                    time.monotonic() - started, 2)})
                try:
                    text = ctx.read_remote(out_name)
                except Exception:
                    text = ""
                try:
                    valid_report = isinstance(json.loads(text), list)
                except ValueError:
                    valid_report = False
                if not result.ok or not valid_report:
                    failures += 1
                    ctx.log(f"nikto: no report for {original_url}")
                    continue
                successes += 1
                local = ctx.copy_out(out_name, out_name)
                if local:
                    artifacts.append(str(local))

                try:
                    parts = urlsplit(original_url)
                    host = parts.hostname or original_url
                    port = parts.port
                except ValueError:
                    host, port = original_url, None

                for item in _parse_items(text):
                    total_items += 1
                    msg = " ".join(str(item.get("msg") or item.get("message") or "").split())
                    if not msg:
                        continue
                    item_url = str(item.get("url") or item.get("uri") or "/")
                    target = (original_url.rstrip("/") + item_url
                              if item_url.startswith("/") else item_url)
                    identity = str(item.get("id") or item.get("osvdb") or "")
                    key = (host, identity, msg)
                    if key in seen:
                        continue
                    seen.add(key)
                    method = str(item.get("method") or "GET")
                    refs = _refs_for(item, msg)
                    cwe_match = CWE_RE.search(msg)
                    findings.append(make_finding(
                        name=msg,
                        severity=_severity_for(msg),
                        target=target,
                        host=host,
                        port=port,
                        service="http" if original_url.startswith("http://") else "https",
                        tool=self.name,
                        phase=self.phase,
                        template_id=f"nikto-{identity}" if identity else "",
                        cve=(CVE_RE.findall(msg) or [""])[0].upper(),
                        cwe=cwe_match.group(0).upper() if cwe_match else "",
                        description=(f"Nikto reported: {msg} (target {original_url}, "
                                     f"path {item_url}, method {method})."),
                        evidence="\n".join([
                            f"[{identity or 'nikto'}] {method} {target}",
                            msg,
                            f"References: {item.get('references') or 'n/a'}",
                        ]),
                        remediation=("Review the reported server configuration or component, "
                                     "apply the vendor patch/configuration change and re-test."),
                        refs=refs,
                        fingerprint=f"nikto:{host}:{identity}:{msg[:120]}",
                        confidence=_confidence_for(msg),
                    ))
                    if len(findings) >= MAX_FINDINGS:
                        break

            duration = round(time.monotonic() - started, 2)
            summary = {
                "urls": len(urls),
                "items": total_items,
                "findings": len(findings),
                "duration_s": duration,
            }
            summary["successful_targets"] = successes
            if not successes:
                summary["failures"] = failures
                return ToolOutcome(ok=False, error="No target produced a successful report",
                                   summary=summary, artifacts=artifacts)
            if failures:
                summary["failures"] = failures
            if len(findings) > MAX_FINDINGS:
                summary["findings_truncated"] = len(findings) - MAX_FINDINGS
                findings = findings[:MAX_FINDINGS]
            return ToolOutcome(findings=findings, summary=summary, artifacts=artifacts,
                               status="partial" if successes < len(urls) else "completed")
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"nikto adapter error: {exc}")
            return ToolOutcome(ok=False, error=f"nikto adapter failed: {exc}",
                               findings=findings, artifacts=artifacts,
                               summary={"duration_s": round(time.monotonic() - started, 2)})

    @staticmethod
    def _is_missing(result: ExecResult) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        return result.exit_code == 127 or "not installed" in text or "binary not found" in text
