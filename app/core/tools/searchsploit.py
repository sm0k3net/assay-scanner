"""SearchSploit adapter: correlate nmap service banners with public exploits.

Only service product/version pairs from nmap are used as queries. Results are
filtered so that the exploit title must contain both the product token and the
exact version; a hit is *not* proof of exploitability and findings say so.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Sequence

from ..executor import ExecResult
from .base import BaseTool, ToolContext, ToolOutcome, make_finding, quote
from .registry import register

MAX_FINDINGS = 12
MAX_PER_QUERY = 5
MAX_QUERIES = 8
MAX_QUERY_LEN = 80

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
VERSION_RE = re.compile(r"\d+(?:\.\d+)+")
GENERIC_TOKENS = {
    "http", "https", "httpd", "server", "unix", "linux", "windows", "html5",
    "title", "tcp", "udp", "ssl", "tls", "unknown", "service", "open", "port",
    "generic", "web", "proxy",
}


def _exec(ctx: ToolContext, args: Sequence[str], timeout: int) -> ExecResult:
    argv = [ctx.binary or "searchsploit", *args]
    ctx.log("$ " + " ".join(quote(a) for a in argv))
    return ctx.run(argv, timeout=timeout)


def _clean(value: Any) -> str:
    text = re.sub(r"[\[\]\"'<>|;$`\\]", " ", str(value or ""))
    return " ".join(text.split())


def _distinctive_tokens(product: str) -> list[str]:
    tokens: list[str] = []
    for token in re.split(r"[^A-Za-z0-9]+", product.lower()):
        if len(token) < 3 or token in GENERIC_TOKENS or token.isdigit():
            continue
        if token not in tokens:
            tokens.append(token)
    return tokens


def _build_queries(ctx: ToolContext) -> list[tuple[str, str, str, list[str], str, int | None]]:
    """Return query metadata while retaining originating service identity."""
    queries: list[tuple[str, str, str, list[str], str, int | None]] = []
    seen: set[str] = set()
    services = ctx.shared.get("services") or []
    if not isinstance(services, list):
        return queries
    for service in services:
        if not isinstance(service, dict):
            continue
        product = _clean(service.get("product"))
        version = _clean(service.get("version"))
        if not product or not version or not VERSION_RE.search(version):
            continue
        if len(version) > 24:
            continue
        tokens = _distinctive_tokens(product)
        if not tokens:
            continue
        query = f"{product} {version}"[:MAX_QUERY_LEN].strip()
        host = str(service.get("host") or "")[:300]
        try:
            port = int(service.get("port")) if service.get("port") is not None else None
        except (TypeError, ValueError):
            port = None
        key = (query.lower(), host.lower(), port)
        if key in seen:
            continue
        seen.add(key)
        queries.append((query, product, version, tokens, host, port))
        if len(queries) >= MAX_QUERIES:
            break
    return queries




def _cve_queries(ctx: ToolContext) -> list[tuple[str, str, str]]:
    """CVE observations shared by nmap, ranked before generic product queries."""
    observations = ctx.shared.get("cves") or []
    if not isinstance(observations, list):
        return []
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for item in observations:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cve") or "").strip().upper()
        if not cve.startswith("CVE-") or cve in seen:
            continue
        seen.add(cve)
        out.append((cve, str(item.get("product") or ""), ""))
        if len(out) >= 4:
            break
    return out


def _version_pattern(version: str) -> re.Pattern[str]:
    return re.compile(r"(?<![\d.])" + re.escape(version.lower()) + r"(?![\d.])")


def _matches(title: str, version: str, tokens: list[str]) -> bool:
    low = title.lower()
    if not _version_pattern(version).search(low):
        return False
    return any(token in low for token in tokens)


def _parse_json(text: str) -> dict[str, Any] | None:
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(text[start:end + 1])
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


@register
class SearchsploitTool(BaseTool):
    name = "searchsploit"
    label = "SearchSploit"
    phase = "verification-exploitation"
    description = ("Correlates nmap product/version banners with public exploit code "
                   "from the local Exploit-DB mirror (correlation, not confirmation).")
    binary = "searchsploit"
    intrusive = False
    default_options = {"timeout": 600}

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        try:
            queries = _build_queries(ctx)
            if not queries:
                return ToolOutcome(ok=True, summary={
                    "queries": 0, "results": 0, "findings": 0, "duration_s": 0.0,
                    "note": "no product/version pairs available from nmap services"})

            budget = ctx.timeout(600)
            findings: list[dict[str, Any]] = []
            seen_ids: set[str] = set()
            total_results = 0
            matched_results = 0
            errors: list[str] = []

            for query, product, version, tokens, service_host, service_port in queries:
                if ctx.cancel() or len(findings) >= MAX_FINDINGS:
                    break
                elapsed = time.monotonic() - started
                if elapsed >= budget:
                    ctx.log("searchsploit: time budget exhausted")
                    break
                remaining = max(10, min(120, int(budget - elapsed)))
                result = _exec(ctx, ["--json", query], remaining)
                if self._is_missing(result):
                    return ToolOutcome(ok=False, error="searchsploit is not available",
                                       summary={"queries": len(queries),
                                                "duration_s": round(elapsed, 2)})
                data = _parse_json(result.output or "")
                if not data:
                    if result.timed_out:
                        errors.append(f"{query}: timed out")
                    continue

                per_query = 0
                for item in data.get("RESULTS_EXPLOIT") or []:
                    if not isinstance(item, dict):
                        continue
                    total_results += 1
                    title = " ".join(str(item.get("Title") or "Public exploit").split())
                    if not _matches(title, version, tokens):
                        continue
                    matched_results += 1
                    edb_id = str(item.get("EDB-ID") or item.get("EDBID") or "").strip()
                    if not edb_id or edb_id in seen_ids:
                        continue
                    seen_ids.add(edb_id)
                    codes = str(item.get("Codes") or "")
                    cves = [c.upper() for c in CVE_RE.findall(f"{title} {codes}")]
                    cve = cves[0] if cves else ""
                    refs = [f"https://www.exploit-db.com/exploits/{edb_id}"]
                    if cve:
                        refs.append(f"https://nvd.nist.gov/vuln/detail/{cve}")
                    evidence = "\n".join([
                        f"Query: {query}",
                        f"Matched product/version: {product} {version}",
                        f"EDB-ID: {edb_id}",
                        f"Title: {title}",
                        f"Path: {item.get('Path', '')}",
                        f"Type: {item.get('Type', '')} · Platform: {item.get('Platform', '')}",
                        f"Date: {item.get('Date') or item.get('Date_Published') or ''}",
                        f"Author: {item.get('Author', '')}",
                        "Correlation only: the target has not been tested against this exploit.",
                    ])
                    findings.append(make_finding(
                        name=f"Public exploit available: {title}",
                        severity="medium",
                        target=service_host or (str(ctx.targets[0].display()) if ctx.targets else ""),
                        host=service_host, port=service_port, service=product,
                        tool=self.name,
                        phase=self.phase,
                        template_id=f"EDB-{edb_id}",
                        cve=cve,
                        description=(f"Exploit-DB entry '{title}' references {product} "
                                     f"{version}, which nmap fingerprinted on the target. "
                                     "This is a correlation only; the target has not been "
                                     "tested against the exploit and may not be vulnerable."),
                        evidence=evidence,
                        remediation=("Confirm the exact affected version on the target, "
                                     "apply the vendor patch or upgrade, and validate the "
                                     "issue in an authorized test before treating it as "
                                     "confirmed."),
                        refs=refs,
                        fingerprint=f"searchsploit:{edb_id}",
                        # Version-to-exploit correlation is strong but not proof.
                        confidence="likely",
                    ))
                    per_query += 1
                    if per_query >= MAX_PER_QUERY or len(findings) >= MAX_FINDINGS:
                        break

            # Exact CVE queries shared by nmap are more precise than product text.
            cve_queries = _cve_queries(ctx)
            for cve, product, _version in cve_queries:
                if ctx.cancel() or len(findings) >= MAX_FINDINGS:
                    break
                elapsed = time.monotonic() - started
                if elapsed >= budget:
                    break
                remaining = max(10, min(90, int(budget - elapsed)))
                result = _exec(ctx, ["--json", "--cve", cve], remaining)
                if self._is_missing(result):
                    break
                data = _parse_json(result.output or "")
                if not data:
                    continue
                for item in data.get("RESULTS_EXPLOIT") or []:
                    if not isinstance(item, dict):
                        continue
                    title = " ".join(str(item.get("Title") or "Public exploit").split())
                    codes = str(item.get("Codes") or "")
                    if cve not in f"{title} {codes}".upper():
                        continue
                    edb_id = str(item.get("EDB-ID") or item.get("EDBID") or "").strip()
                    if not edb_id or edb_id in seen_ids:
                        continue
                    seen_ids.add(edb_id)
                    refs = [f"https://www.exploit-db.com/exploits/{edb_id}",
                            f"https://nvd.nist.gov/vuln/detail/{cve}"]
                    evidence = "\n".join([
                        f"CVE query: {cve}",
                        f"Matched product context: {product or 'nmap service'}",
                        f"EDB-ID: {edb_id}",
                        f"Title: {title}",
                        f"Path: {item.get('Path', '')}",
                        f"Type: {item.get('Type', '')} · Platform: {item.get('Platform', '')}",
                        "Correlation only: the target has not been tested against this exploit.",
                    ])
                    observation = next((entry for entry in (ctx.shared.get("cves") or [])
                                        if isinstance(entry, dict) and
                                        str(entry.get("cve") or "").upper() == cve), {})
                    service_host = str(observation.get("host") or observation.get("target") or "")
                    try:
                        service_port = (int(observation.get("port"))
                                        if observation.get("port") is not None else None)
                    except (TypeError, ValueError):
                        service_port = None
                    findings.append(make_finding(
                        name=f"Public exploit for {cve}: {title}"[:300],
                        severity="medium",
                        target=service_host or (str(ctx.targets[0].display()) if ctx.targets else ""),
                        host=service_host, port=service_port, service=product,
                        tool=self.name,
                        phase=self.phase,
                        template_id=f"EDB-{edb_id}",
                        cve=cve,
                        description=(f"Exploit-DB entry '{title}' explicitly references {cve}"
                                     + (f" for {product}" if product else "")
                                     + ". This is a correlation only; the target has not "
                                       "been tested against the exploit."),
                        evidence=evidence,
                        remediation=("Confirm the affected version and advisory, apply the "
                                     "vendor patch or upgrade, and validate in an authorized "
                                     "test before treating exploitability as confirmed."),
                        refs=refs,
                        fingerprint=f"searchsploit:{edb_id}",
                        confidence="likely",
                    ))
                    if len(findings) >= MAX_FINDINGS:
                        break

            duration = round(time.monotonic() - started, 2)
            summary = {
                "queries": len(queries),
                "cve_queries": len(cve_queries),
                "results": total_results,
                "matched_results": matched_results,
                "findings": len(findings),
                "duration_s": duration,
            }
            if errors:
                summary["errors"] = errors[:5]
            return ToolOutcome(findings=findings, summary=summary)
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"searchsploit adapter error: {exc}")
            return ToolOutcome(ok=False, error=f"searchsploit adapter failed: {exc}",
                               summary={"duration_s": round(time.monotonic() - started, 2)})

    @staticmethod
    def _is_missing(result: ExecResult) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        return result.exit_code == 127 or "not installed" in text or "binary not found" in text
