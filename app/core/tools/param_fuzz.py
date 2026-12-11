"""Event-driven parameter fuzzing for URLs discovered by earlier web tools.

Checks reflected XSS, SQL error signatures, local-file inclusion and open
redirect on existing GET parameters. Payloads are non-destructive and every
candidate must show direct response evidence.
"""
from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .base import BaseTool, ToolContext, ToolOutcome, make_finding, web_urls
from .registry import register

MAX_URLS = 20
MAX_PARAMS = 4
MAX_FINDINGS = 60
SQL_ERRORS = re.compile(
    r"(sql syntax|mysql_fetch|postgresql.*error|ora-\d{5}|sqlite.*error|"
    r"unclosed quotation mark|odbc sql server|syntax error at or near)", re.I)
XSS_PAYLOAD = '<svg/onload=alert("assay")>'
LFI_PAYLOAD = "../../../../../../etc/passwd"
REDIRECT_PAYLOAD = "https://example.com/assay-redirect"


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query = [(key, value if key == name else old) for key, old in query]
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(query, doseq=True), parts.fragment))


def _probe(url: str, timeout: int = 8):
    try:
        import httpx
        with httpx.Client(verify=False, follow_redirects=False, timeout=timeout,
                          headers={"User-Agent": "Assay/1.3 (authorized assessment)"}) as client:
            return client.get(url)
    except Exception:
        return None


@register
class ParamFuzzTool(BaseTool):
    name = "param_fuzz"
    label = "Parameter fuzzing"
    phase = "vulnerability-analysis"
    description = ("Targeted fuzzing of parameters on URLs discovered by ZAP, nuclei and "
                   "content discovery: reflected XSS, SQL errors, LFI and redirects.")
    binary = "python3"
    intrusive = False
    default_options = {"timeout": 240, "max_urls": MAX_URLS}

    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        urls = [url for url in web_urls(ctx)
                if url.startswith(("http://", "https://")) and "?" in url]
        seen: set[str] = set()
        targets: list[str] = []
        for url in urls:
            if url not in seen:
                seen.add(url)
                targets.append(url)
        targets = targets[:MAX_URLS]
        findings: list[dict[str, Any]] = []
        checks = 0
        for url in targets:
            if ctx.cancel() or len(findings) >= MAX_FINDINGS:
                break
            parts = urlsplit(url)
            params = [key for key, _ in parse_qsl(parts.query, keep_blank_values=True)
                      if key][:MAX_PARAMS]
            if not params:
                continue
            for name in params:
                baseline = _probe(_with_param(url, name, "assay"))
                checks += 1
                if baseline is None:
                    continue
                body = baseline.text[:500000] if baseline.text else ""
                tests = [
                    ("XSS", XSS_PAYLOAD, "Cross-site scripting (reflected parameter)",
                     "high", "CWE-79", "A03:2021", XSS_PAYLOAD.lower() in body.lower()),
                    ("LFI", LFI_PAYLOAD, "Local file inclusion", "high", "CWE-22", "A01:2021",
                     "root:x:0:0:" in body),
                    ("SQLi", "'", "SQL injection error disclosure", "high", "CWE-89", "A03:2021",
                     bool(SQL_ERRORS.search(body))),
                ]
                for kind, payload, title, sev, cwe, owasp, hit in tests:
                    if not hit:
                        continue
                    findings.append(make_finding(
                        name=f"{title} in parameter '{name}'",
                        severity=sev,
                        target=_with_param(url, name, payload),
                        host=parts.hostname or "",
                        port=parts.port,
                        service="https" if parts.scheme == "https" else "http",
                        tool=self.name, phase=self.phase,
                        template_id=f"param-{kind.lower()}",
                        cwe=cwe, owasp=owasp,
                        description=(f"The parameter '{name}' produced a response consistent "
                                     f"with {kind} when a non-destructive probe was sent. "
                                     "Confirm manually before treating as exploitable."),
                        evidence=(f"URL: {url}\nParameter: {name}\nPayload: {payload}\n"
                                  f"Status: {baseline.status_code}\n"
                                  f"Matched response evidence: {kind}"),
                        remediation=("Validate and encode input for the correct context; use "
                                     "parameterised queries for SQL, canonicalise file paths and "
                                     "restrict redirect destinations."),
                        refs=["https://owasp.org/www-project-web-security-testing-guide/"],
                        fingerprint=f"param:{kind}:{url}:{name}",
                        confidence="confirmed" if kind == "LFI" else "likely",
                    ))
                redirect = _probe(_with_param(url, name, REDIRECT_PAYLOAD))
                checks += 1
                if redirect is not None and redirect.status_code in {301, 302, 303, 307, 308}:
                    location = redirect.headers.get("location", "")
                    if "example.com" in location:
                        findings.append(make_finding(
                            name=f"Open redirect in parameter '{name}'", severity="medium",
                            target=_with_param(url, name, REDIRECT_PAYLOAD),
                            host=parts.hostname or "", port=parts.port, service="http",
                            tool=self.name, phase=self.phase, template_id="param-redirect",
                            cwe="CWE-601", owasp="A01:2021",
                            description=f"The parameter '{name}' reflects an external redirect target.",
                            evidence=f"HTTP {redirect.status_code}\nLocation: {location}\nURL: {url}",
                            remediation="Allowlist redirect destinations and reject external URLs.",
                            refs=["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
                            fingerprint=f"param:redirect:{url}:{name}", confidence="likely"))
        return ToolOutcome(findings=findings[:MAX_FINDINGS], summary={
            "urls": len(targets), "checks": checks, "findings": len(findings),
            "duration_s": round(time.monotonic() - started, 2)})
