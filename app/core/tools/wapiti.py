"""Wapiti adapter: active web application vulnerability assessment.

Wapiti sends verification payloads, so it is only enabled in Deep/Custom
profiles by default. Findings remain ``likely`` until an operator validates the
request/response evidence.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

from .base import (BaseTool, ToolContext, ToolOutcome, make_finding, normalize_severity,
                   quote, web_urls)
from .registry import register

MAX_URLS = 3
MAX_FINDINGS = 120
def _int(value, default: int, low: int, high: int) -> int:
    """Bounds-safe integer coercion; adapter options arrive as strings."""
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


_SEVERITY = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}


def _exec(ctx: ToolContext, args: Sequence[str], timeout: int) -> Any:
    argv = [ctx.binary or "wapiti", *args]
    ctx.log("$ " + " ".join(quote(a) for a in argv))
    return ctx.run(argv, timeout=timeout, on_line=ctx.on_line("wapiti: "))


def _refs(classification: dict) -> list[str]:
    refs: list[str] = []
    raw = classification.get("ref") if isinstance(classification, dict) else None
    values = raw.values() if isinstance(raw, dict) else (raw or [])
    for value in values:
        text = str(value or "").strip()
        if text.startswith(("http://", "https://")) and text not in refs:
            refs.append(text)
    for wstg in classification.get("wstg") or []:
        if wstg:
            url = ("https://owasp.org/www-project-web-security-testing-guide/latest/"
                   "4-Web_Application_Security_Testing/")
            if url not in refs:
                refs.append(url)
            break
    return refs[:8]


def _parse_report(payload: dict, original_url: str, mapped_url: str) -> list[dict]:
    findings: list[dict] = []
    classifications = payload.get("classifications") or {}
    for category, entries in (payload.get("vulnerabilities") or {}).items():
        if not isinstance(entries, list):
            continue
        classification = classifications.get(category) or {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            path = str(entry.get("path") or "/")
            target = original_url.rstrip("/") + ("" if path.startswith("/") else "/") + path
            info = " ".join(str(entry.get("info") or "").split())
            parameter = str(entry.get("parameter") or "")
            method = str(entry.get("method") or "GET")
            evidence = "\n".join([
                f"{method} {path}"
                + (f" · parameter: {parameter}" if parameter else ""),
                f"Module: {entry.get('module') or category}",
                f"Wapiti: {info}" if info else "",
                f"Request: {str(entry.get('http_request') or '')[:2000]}",
                f"Reproduce: {entry.get('curl_command') or ''}",
                "Automated verification; confirm in an authorized test.",
            ])
            try:
                host = urlsplit(target).hostname or ""
                port = urlsplit(target).port
            except ValueError:
                host, port = "", None
            findings.append(make_finding(
                name=f"Wapiti: {category}"[:300],
                severity=_SEVERITY.get(_int(entry.get("level"), 1, 0, 4), "medium"),
                target=target,
                host=host,
                port=port,
                service="https" if target.startswith("https") else "http",
                tool="wapiti",
                phase="vulnerability-analysis",
                template_id=f"wapiti:{category}",
                cwe="",
                description=(str(classification.get("desc") or category)
                             + (f" Observed: {info}" if info else "")),
                evidence=evidence,
                remediation=str(classification.get("sol") or ""),
                refs=_refs(classification),
                fingerprint=f"wapiti:{category}:{target}:{parameter}",
                confidence="likely",
            ))
            if len(findings) >= MAX_FINDINGS:
                return findings
    return findings


@register
class WapitiTool(BaseTool):
    name = "wapiti"
    label = "Wapiti"
    phase = "vulnerability-analysis"
    description = ("Active web application assessment: XSS, SQLi, execution, "
                   "traversal, SSRF and related checks. Intrusive; explicit scope only.")
    binary = "wapiti"
    intrusive = True
    default_options = {"depth": 2, "timeout": 300, "modules": "", "max_urls": MAX_URLS}

    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        urls = [u for u in web_urls(ctx) if u.startswith(("http://", "https://"))][:MAX_URLS]
        if not urls:
            return ToolOutcome(ok=True, summary={"urls": 0, "findings": 0, "duration_s": 0.0})
        budget = ctx.timeout(300)
        findings: list[dict] = []
        failures = 0
        try:
            ctx.write_remote("wapiti/.keep", "")
        except Exception:
            pass
        for index, original_url in enumerate(urls):
            if ctx.cancel() or time.monotonic() - started >= budget - 5:
                break
            mapped = ctx.map_url(original_url)
            out = f"wapiti-{index}.json"
            out_path = ctx.remote_path(out)
            args = ["-u", mapped, "-f", "json", "-o", out_path,
                    "-d", str(_int(ctx.tool_opt("depth", 2), 2, 1, 5)),
                    "-t", "10", "--flush-session"]
            modules = str(ctx.tool_opt("modules", "") or "").strip()
            if modules:
                args += ["-m", modules]
            remaining = max(20, min(_int(ctx.tool_opt("timeout", 300), 300, 20, 86400),
                                    int(budget - (time.monotonic() - started))))
            result = _exec(ctx, args, remaining)
            if self._is_missing(result):
                return ToolOutcome(ok=False, error="wapiti is not available",
                                   findings=findings,
                                   summary={"urls": len(urls), "findings": len(findings)})
            try:
                local = ctx.copy_out(out, out)
                raw = Path(local).read_text(encoding="utf-8") if local else ctx.read_remote(out)
                payload = json.loads(raw)
            except Exception as exc:  # noqa: BLE001
                failures += 1
                ctx.log(f"wapiti: no usable JSON report for {original_url}: {exc}")
                continue
            findings.extend(_parse_report(payload, original_url, mapped))
            if len(findings) >= MAX_FINDINGS:
                break
        summary = {"urls": len(urls), "findings": min(len(findings), MAX_FINDINGS),
                   "duration_s": round(time.monotonic() - started, 2),
                   "mode": "active"}
        if failures:
            summary["failures"] = failures
        return ToolOutcome(findings=findings[:MAX_FINDINGS], summary=summary)

    @staticmethod
    def _is_missing(result) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        # Wapiti warns about optional modules being "not installed"; only
        # treat the wapiti binary itself as missing.
        return (result.exit_code == 127
                or "wapiti: command not found" in text
                or "no such file or directory: 'wapiti'" in text)
