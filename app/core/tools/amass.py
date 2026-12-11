"""Amass adapter: passive external attack-surface discovery."""
from __future__ import annotations

import re
import time
from typing import Any

from .base import BaseTool, ToolContext, ToolOutcome, quote
from .registry import register

MAX_SUBDOMAINS = 500
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$", re.I)


@register
class AmassTool(BaseTool):
    name = "amass"
    label = "OWASP Amass"
    phase = "discovery"
    description = ("Passive external attack-surface discovery: subdomains and DNS "
                   "relationships. Results are inventory only, never auto-scanned.")
    binary = "amass"
    intrusive = False
    default_options = {"timeout": 240, "domain_timeout": 5}

    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        domains: list[str] = []
        for target in ctx.targets:
            if target.kind == "domain" and target.host and target.host not in domains:
                domains.append(target.host)
        if not domains:
            return ToolOutcome(ok=True, summary={"domains": 0, "subdomains": 0,
                                                 "findings": 0, "duration_s": 0.0})
        subdomains: list[str] = []
        seen: set[str] = set()
        errors: list[str] = []
        for domain in domains:
            if ctx.cancel() or time.monotonic() - started >= ctx.timeout(240) - 5:
                break
            try:
                domain_timeout = max(1, min(15, int(ctx.tool_opt("domain_timeout", 5))))
            except (TypeError, ValueError):
                domain_timeout = 5
            argv = [ctx.binary or "amass", "enum", "-passive", "-d", domain,
                    "-timeout", str(domain_timeout), "-silent"]
            ctx.log("$ " + " ".join(quote(a) for a in argv))
            result = ctx.run(argv, timeout=min(ctx.timeout(240), 90),
                             on_line=ctx.on_line("amass: "))
            text = f"{result.error or ''} {result.output or ''}".lower()
            if result.exit_code == 127 or "command not found" in text:
                return ToolOutcome(ok=False, error="amass is not available",
                                   summary={"domains": len(domains), "subdomains": 0,
                                            "duration_s": round(time.monotonic() - started, 2)})
            for line in (result.output or "").splitlines():
                candidate = line.strip().lower().rstrip(".")
                if not candidate or " " in candidate or "/" in candidate:
                    continue
                if not candidate.endswith(domain):
                    continue
                if _HOST_RE.match(candidate) and candidate not in seen:
                    seen.add(candidate)
                    subdomains.append(candidate)
                    if len(subdomains) >= MAX_SUBDOMAINS:
                        break
            if result.timed_out:
                errors.append(f"{domain}: timed out")
            if len(subdomains) >= MAX_SUBDOMAINS:
                break
        shared = ctx.shared.setdefault("subdomains", [])
        if isinstance(shared, list):
            for host in subdomains:
                if host not in shared:
                    shared.append(host)
        summary = {"domains": len(domains), "subdomains": len(subdomains),
                   "findings": 0, "duration_s": round(time.monotonic() - started, 2)}
        if errors:
            summary["errors"] = errors
        return ToolOutcome(summary=summary)
