"""DNSx adapter: resolve discovered names and enrich topology relationships."""
from __future__ import annotations

import json
import time
from typing import Any, Sequence

from ..executor import ExecResult
from .base import BaseTool, ToolContext, ToolOutcome, quote, target_hosts
from .registry import register

MAX_NAMES = 300


def _names(ctx: ToolContext) -> list[str]:
    values: list[str] = []
    for value in ctx.shared.get("subdomains") or []:
        if isinstance(value, str):
            values.append(value)
    for host in target_hosts(ctx):
        values.append(host)
    out: list[str] = []
    for value in values:
        name = value.strip().lower().rstrip(".")
        if name and name not in out and ":" not in name:
            out.append(name)
    return out[:MAX_NAMES]


@register
class DnsxTool(BaseTool):
    name = "dnsx"
    label = "DNSx"
    phase = "discovery"
    description = ("Resolves discovered names and records (A/AAAA/CNAME) to validate "
                   "the attack surface before port discovery.")
    binary = "dnsx"
    intrusive = False
    default_options = {"timeout": 240}

    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        names = _names(ctx)
        if not names:
            return ToolOutcome(ok=True, summary={"names": 0, "resolved": 0,
                                                 "findings": 0, "duration_s": 0.0})
        try:
            path = ctx.write_remote("dnsx-input.txt", "\n".join(names) + "\n")
        except Exception as exc:
            return ToolOutcome(ok=False, error=f"could not stage dnsx input: {exc}")
        result = ctx.run([ctx.binary or "dnsx", "-silent", "-a", "-resp",
                          "-json", "-l", path], timeout=ctx.timeout(240),
                         on_line=ctx.on_line("dnsx: "))
        if result.exit_code == 127 or "not found" in f"{result.error} {result.output}".lower():
            return ToolOutcome(ok=False, error="dnsx is not available")
        resolved: list[dict[str, Any]] = []
        for line in (result.output or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            host = str(item.get("host") or "").strip().lower().rstrip(".")
            if not host:
                continue
            resolved.append({"host": host, "a": item.get("a") or [],
                             "aaaa": item.get("aaaa") or [],
                             "cname": item.get("cname") or []})
        shared = ctx.shared.setdefault("resolved_hosts", [])
        if isinstance(shared, list):
            for item in resolved:
                if item not in shared:
                    shared.append(item)
        summary = {"names": len(names), "resolved": len(resolved),
                   "findings": 0, "duration_s": round(time.monotonic() - started, 2)}
        if result.timed_out:
            summary["timed_out"] = True
        if result.cancelled:
            return ToolOutcome(status="cancelled", summary=summary, error="dnsx cancelled")
        if result.exit_code != 0:
            return ToolOutcome(status="partial" if resolved else "failed", summary=summary,
                               error=f"dnsx exited with code {result.exit_code}")
        return ToolOutcome(summary=summary)
