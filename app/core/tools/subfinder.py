"""Subfinder adapter: passive subdomain enumeration for domain targets.

Discovered hosts are recorded for reporting and stored in
``ctx.shared["subdomains"]``; they are deliberately not scanned automatically.
"""
from __future__ import annotations

import json
import time
from typing import Any, Sequence

from ..executor import ExecResult
from .base import BaseTool, ToolContext, ToolOutcome, make_finding, quote
from .registry import register

MAX_FINDINGS = 50
MAX_SUBDOMAINS = 500


def _exec(ctx: ToolContext, args: Sequence[str], timeout: int,
          on_line=None) -> ExecResult:
    argv = [ctx.binary or "subfinder", *args]
    ctx.log("$ " + " ".join(quote(a) for a in argv))
    return ctx.run(argv, timeout=timeout, on_line=on_line)


def _domains(ctx: ToolContext) -> list[str]:
    out: list[str] = []
    for target in ctx.targets:
        if target.kind == "domain" and target.host and target.host not in out:
            out.append(target.host)
    return out


def _parse_line(line: str) -> dict[str, str] | None:
    text = line.strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            return None
        if not isinstance(data, dict):
            return None
        host = str(data.get("host") or data.get("name") or "").strip()
        if host:
            return {"host": host, "source": str(data.get("source") or ""),
                    "input": str(data.get("input") or ""),
                    "ip": str(data.get("ip") or data.get("a") or ""),
                    "raw": text[:1000]}
        return None
    # plain output mode: one hostname per line
    if " " in text or "/" in text:
        return None
    return {"host": text, "source": "", "input": "", "ip": "", "raw": text[:1000]}


@register
class SubfinderTool(BaseTool):
    name = "subfinder"
    label = "Subfinder"
    phase = "discovery"
    description = ("Passive subdomain enumeration for domain targets using public "
                   "sources. Results are reported, not automatically scanned.")
    binary = "subfinder"
    intrusive = False
    default_options = {"all": False, "timeout": 600}

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        findings: list[dict[str, Any]] = []
        try:
            domains = _domains(ctx)
            if not domains:
                return ToolOutcome(ok=True, summary={
                    "domains": 0, "subdomains": 0, "findings": 0, "duration_s": 0.0,
                    "note": "no domain targets supplied"})

            budget = ctx.timeout(600)
            subdomains: list[str] = []
            seen: set[str] = set()
            sources: dict[str, set[str]] = {}
            raw_lines: dict[str, str] = {}
            tested = 0
            for domain in domains:
                if ctx.cancel():
                    ctx.log("subfinder: cancelled")
                    break
                elapsed = time.monotonic() - started
                if elapsed >= budget - 5:
                    ctx.log("subfinder: time budget exhausted")
                    break
                remaining = max(15, min(120, int(budget - elapsed)))
                args = ["-d", domain, "-silent", "-json", "-timeout", "10"]
                if ctx.tool_opt("all", False):
                    args.append("-all")
                result = _exec(ctx, args, remaining, on_line=ctx.on_line("subfinder: "))
                tested += 1
                if self._is_missing(result):
                    return ToolOutcome(ok=False, error="subfinder is not available",
                                       findings=findings,
                                       summary={"domains": len(domains), "tested": tested,
                                                "findings": len(findings),
                                                "duration_s": round(time.monotonic() - started, 2)})
                for line in (result.output or "").splitlines():
                    parsed = _parse_line(line)
                    if not parsed:
                        continue
                    host = parsed["host"].lower().rstrip(".")
                    if not host or host in seen:
                        continue
                    seen.add(host)
                    subdomains.append(host)
                    raw_lines[host] = parsed["raw"]
                    if parsed["source"]:
                        sources.setdefault(host, set()).add(parsed["source"])
                    if len(subdomains) >= MAX_SUBDOMAINS:
                        break
                if len(subdomains) >= MAX_SUBDOMAINS:
                    break

            shared = ctx.shared.setdefault("subdomains", [])
            if isinstance(shared, list):
                for host in subdomains:
                    if host not in shared:
                        shared.append(host)

            for host in subdomains[:MAX_FINDINGS]:
                source_text = ", ".join(sorted(sources.get(host, set()))) or "passive sources"
                findings.append(make_finding(
                    name=f"Subdomain discovered: {host}",
                    severity="info",
                    target=host,
                    host=host,
                    tool=self.name,
                    phase=self.phase,
                    description=(f"Passive enumeration found the subdomain {host} for the "
                                 f"in-scope domain ({source_text}). It was not scanned."),
                    evidence=raw_lines.get(host, host),
                    remediation=("Review whether this host should be publicly resolvable; "
                                 "retire stale records and include it in future scoped tests."),
                    refs=[],
                    fingerprint=f"subfinder:{host}",
                ))

            duration = round(time.monotonic() - started, 2)
            summary = {
                "domains": len(domains),
                "tested": tested,
                "subdomains": len(subdomains),
                "findings": len(findings),
                "duration_s": duration,
            }
            if len(subdomains) > MAX_SUBDOMAINS:
                summary["subdomains_truncated"] = len(subdomains) - MAX_SUBDOMAINS
            return ToolOutcome(findings=findings, summary=summary)
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"subfinder adapter error: {exc}")
            return ToolOutcome(ok=False, error=f"subfinder adapter failed: {exc}",
                               findings=findings,
                               summary={"duration_s": round(time.monotonic() - started, 2)})

    @staticmethod
    def _is_missing(result: ExecResult) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        return result.exit_code == 127 or "not installed" in text or "binary not found" in text
