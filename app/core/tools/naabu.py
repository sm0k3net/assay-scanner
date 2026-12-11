"""Naabu adapter: fast port discovery to seed nmap service validation."""
from __future__ import annotations

import json
import time
from typing import Any

from .base import BaseTool, ToolContext, ToolOutcome, target_hosts
from .registry import register

MAX_HOSTS = 128
DEFAULT_TOP_PORTS = 100


@register
class NaabuTool(BaseTool):
    name = "naabu"
    label = "Naabu"
    phase = "discovery"
    description = ("Fast port discovery for discovered hosts; nmap validates versions "
                   "and vulnerability evidence in the next stage.")
    binary = "naabu"
    intrusive = False
    default_options = {"top_ports": DEFAULT_TOP_PORTS, "timeout": 300}

    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        hosts = [host for host in target_hosts(ctx) if host][:MAX_HOSTS]
        if not hosts:
            return ToolOutcome(ok=True, summary={"hosts": 0, "ports": 0,
                                                 "findings": 0, "duration_s": 0.0})
        try:
            path = ctx.write_remote("naabu-hosts.txt", "\n".join(hosts) + "\n")
        except Exception as exc:
            return ToolOutcome(ok=False, error=f"could not stage naabu input: {exc}")
        try:
            top_ports = max(1, min(65535, int(ctx.tool_opt("top_ports", DEFAULT_TOP_PORTS))))
        except (TypeError, ValueError):
            top_ports = DEFAULT_TOP_PORTS
        result = ctx.run([ctx.binary or "naabu", "-list", path, "-top-ports", str(top_ports),
                          "-silent", "-json"], timeout=ctx.timeout(300),
                         on_line=ctx.on_line("naabu: "))
        text = f"{result.error or ''} {result.output or ''}".lower()
        if result.exit_code == 127 or "not found" in text:
            return ToolOutcome(ok=False, error="naabu is not available")
        services: list[dict[str, Any]] = []
        for line in (result.output or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            host = str(item.get("host") or item.get("ip") or "").strip().lower()
            try:
                port = int(item.get("port"))
            except (TypeError, ValueError):
                continue
            if host and port:
                services.append({"host": host, "port": port,
                                 "protocol": str(item.get("protocol") or "tcp"),
                                 "service": "", "product": "", "version": "",
                                 "banner": "", "cpe": []})
        shared = ctx.shared.setdefault("services", [])
        if isinstance(shared, list):
            existing = {(str(s.get("host")), int(s.get("port") or 0))
                        for s in shared if isinstance(s, dict)}
            for service in services:
                key = (service["host"], service["port"])
                if key not in existing:
                    shared.append(service)
                    existing.add(key)
        summary = {"hosts": len(hosts), "ports": len(services),
                   "findings": 0, "duration_s": round(time.monotonic() - started, 2)}
        if result.timed_out:
            summary["timed_out"] = True
        if result.cancelled:
            return ToolOutcome(status="cancelled", summary=summary, error="naabu cancelled")
        if result.exit_code != 0:
            return ToolOutcome(status="partial" if services else "failed", summary=summary,
                               error=f"naabu exited with code {result.exit_code}")
        return ToolOutcome(summary=summary)
