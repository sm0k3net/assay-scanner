"""WhatWeb adapter: web technology fingerprinting.

One WhatWeb invocation per URL with JSON logging. Technologies are aggregated
per host into ``ctx.shared["technologies"]`` and the step summary. Fingerprinting
is *metadata*, never a vulnerability, so this adapter creates no findings
(CONTRACT-v2.md §1).
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Sequence
from urllib.parse import urlsplit

from ..executor import ExecResult
from .base import BaseTool, ToolContext, ToolOutcome, quote, web_urls
from .registry import register

MAX_URLS = 50
MAX_TECHS = 40
MAX_HOST_ROWS = 25
_SKIP_PLUGINS = {"IP", "Country", "RedirectLocation"}
_BRIEF_RE = re.compile(r"^(?P<url>\S+)\s+\[(?P<status>\d+)[^\]]*\]\s*(?P<body>.*)$")
_PLUGIN_RE = re.compile(r"([A-Za-z0-9_.+\-]+)\[([^\]]*)\]")


def _exec(ctx: ToolContext, args: Sequence[str], timeout: int,
          on_line=None) -> ExecResult:
    argv = [ctx.binary or "whatweb", *args]
    ctx.log("$ " + " ".join(quote(a) for a in argv))
    return ctx.run(argv, timeout=timeout, on_line=on_line)


def _rewrite(text: str, mapped_url: str, original_url: str) -> str:
    if not text:
        return text
    try:
        mapped, original = urlsplit(mapped_url), urlsplit(original_url)
    except ValueError:
        return text
    if mapped.netloc and mapped.netloc != original.netloc:
        return text.replace(mapped.netloc, original.netloc)
    return text


def _plugin_technologies(plugins: dict[str, Any]) -> list[str]:
    techs: list[str] = []
    for name, detail in plugins.items():
        if name in _SKIP_PLUGINS or not isinstance(detail, dict):
            continue
        values: list[str] = []
        for key in ("version", "string", "model", "account", "firmware"):
            raw = detail.get(key)
            if isinstance(raw, list):
                values.extend(str(v) for v in raw if v)
            elif raw:
                values.append(str(raw))
        values = [v.strip() for v in values if v and v.strip()]
        label = name
        if values:
            label = f"{name} {values[0]}"
        if label not in techs:
            techs.append(label)
    return techs


def _parse_json_log(text: str) -> list[dict[str, Any]]:
    start = text.find("[")
    end = text.rfind("]")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(text[start:end + 1])
    except (ValueError, TypeError):
        return []
    if isinstance(data, dict):
        return [data]
    return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def _parse_brief(text: str, mapped_url: str, original_url: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = _rewrite(line.strip(), mapped_url, original_url)
        match = _BRIEF_RE.match(line)
        if not match:
            continue
        plugins: dict[str, Any] = {}
        for name, value in _PLUGIN_RE.findall(match.group("body")):
            if name in plugins:
                existing = plugins[name].setdefault("string", [])
                if isinstance(existing, list):
                    existing.append(value)
            else:
                plugins[name] = {"string": [value]}
        records.append({"target": match.group("url"),
                        "http_status": int(match.group("status")),
                        "plugins": plugins})
    return records


@register
class WhatwebTool(BaseTool):
    name = "whatweb"
    label = "WhatWeb"
    phase = "enumeration"
    description = ("Web technology and framework fingerprinting with redirect "
                   "handling; feeds CMS/server context to later checks.")
    binary = "whatweb"
    intrusive = False
    default_options = {
        "follow_redirect": "same-site",
        "max_urls": MAX_URLS,
        "timeout": 300,
    }

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        artifacts: list[str] = []
        urls = [u for u in web_urls(ctx) if u.startswith(("http://", "https://"))]
        try:
            limit = int(ctx.tool_opt("max_urls", MAX_URLS) or MAX_URLS)
        except (TypeError, ValueError):
            limit = MAX_URLS
        urls = urls[:max(1, limit)]
        if not urls:
            return ToolOutcome(ok=True, summary={
                "urls": 0, "hosts": 0, "technologies": 0, "findings": 0,
                "duration_s": 0.0, "note": "no web URLs supplied"})

        follow = str(ctx.tool_opt("follow_redirect", "same-site") or "same-site")
        if follow not in {"never", "http-only", "meta-only", "same-site", "always"}:
            follow = "same-site"
        budget = ctx.timeout(300)
        per_url = min(120, max(30, int(ctx.tool_opt("timeout", 300) or 300)))
        hosts: dict[str, dict[str, Any]] = {}
        failures = 0

        try:
            ctx.write_remote(".whatweb-keep", "")
        except Exception:
            pass

        for index, original_url in enumerate(urls):
            if ctx.cancel():
                ctx.log("whatweb: cancelled")
                break
            elapsed = time.monotonic() - started
            if elapsed >= budget - 5:
                ctx.log("whatweb: time budget exhausted")
                break
            remaining = max(20, min(per_url, int(budget - elapsed)))
            mapped_url = ctx.map_url(original_url)
            log_name = f"whatweb-{index:02d}.json"
            log_path = ctx.remote_path(log_name)
            result = _exec(ctx, [
                "-q", "--no-errors", f"--log-json={log_path}",
                f"--follow-redirect={follow}", mapped_url,
            ], remaining, on_line=ctx.on_line("whatweb: "))
            if self._is_missing(result):
                return ToolOutcome(ok=False, error="whatweb is not available",
                                   artifacts=artifacts,
                                   summary={"urls": len(urls),
                                            "duration_s": round(time.monotonic() - started, 2)})

            try:
                log_text = ctx.read_remote(log_name)
            except Exception:
                log_text = ""
            records = _parse_json_log(log_text)
            if not records:
                records = _parse_brief(result.output or "", mapped_url, original_url)
            if not records:
                failures += 1
                if log_text.strip():
                    local = ctx.copy_out(log_name, log_name)
                    if local:
                        artifacts.append(str(local))
                continue
            local = ctx.copy_out(log_name, log_name)
            if local:
                artifacts.append(str(local))

            try:
                original_parts = urlsplit(original_url)
                host_key = original_parts.netloc or original_url
            except ValueError:
                host_key = original_url
            bucket = hosts.setdefault(host_key, {"techs": [], "urls": [], "status": None,
                                                 "redirect": ""})
            if original_url not in bucket["urls"]:
                bucket["urls"].append(original_url)
            for record in records:
                status = record.get("http_status")
                if status is not None:
                    bucket["status"] = status
                plugins = record.get("plugins") if isinstance(record.get("plugins"), dict) else {}
                for tech in _plugin_technologies(plugins):
                    bucket["techs"].append(tech)
                redirect = plugins.get("RedirectLocation")
                if isinstance(redirect, dict):
                    value = redirect.get("string") or redirect.get("location")
                    if isinstance(value, list) and value:
                        bucket["redirect"] = str(value[0])
                    elif isinstance(value, str):
                        bucket["redirect"] = value

        shared_techs = ctx.shared.setdefault("technologies", [])
        if not isinstance(shared_techs, list):
            shared_techs = []
            ctx.shared["technologies"] = shared_techs
        host_rows: list[dict[str, Any]] = []
        for host_key, bucket in hosts.items():
            techs: list[str] = []
            for tech in bucket["techs"]:
                if tech not in techs:
                    techs.append(tech)
            techs = techs[:MAX_TECHS]
            for tech in techs:
                if tech not in shared_techs:
                    shared_techs.append(tech)
            if not techs:
                continue
            if len(host_rows) < MAX_HOST_ROWS:
                host_rows.append({
                    "host": host_key,
                    "url": bucket["urls"][0] if bucket["urls"] else "",
                    "status": bucket["status"],
                    "redirect": bucket["redirect"],
                    "technologies": techs,
                })

        duration = round(time.monotonic() - started, 2)
        summary = {
            "urls": len(urls),
            "hosts": len(hosts),
            # Technology metadata lives in the scan context, never in findings.
            "technologies": list(shared_techs)[:MAX_TECHS * MAX_HOST_ROWS],
            "technology_count": len(shared_techs),
            "hosts_detail": host_rows,
            "findings": 0,
            "duration_s": duration,
        }
        if failures:
            summary["failures"] = failures
        return ToolOutcome(findings=[], summary=summary, artifacts=artifacts)

    @staticmethod
    def _is_missing(result: ExecResult) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        return result.exit_code == 127 or "not installed" in text or "binary not found" in text
