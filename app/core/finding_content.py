"""Deterministic, evidence-preserving enrichment of finding prose.

Adapters provide short, tool-specific descriptions. This module adds structured
impact, verification and remediation guidance plus authoritative references
without inventing CVEs, versions or exploitability.
"""
from __future__ import annotations

import re
from typing import Any

MAX_DESCRIPTION = 6000
MAX_REMEDIATION = 4200
MAX_REFS = 10

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_EOL_RE = re.compile(r"end[- ]of[- ]life", re.I)
_PATCH_RE = re.compile(r"missing patch|unpatched|outdated (?:version|release)", re.I)
_SQLI_RE = re.compile(r"sql injection|sqli", re.I)
_XSS_RE = re.compile(r"cross[- ]site scripting|xss", re.I)
_HEADER_RE = re.compile(r"header|hsts|csp|clickjacking|x-frame|x-content-type", re.I)
_TLS_RE = re.compile(r"tls|ssl|certificate|cipher", re.I)
_EXPOSED_RE = re.compile(r"exposed|discoverable|\.git|\.env|backup|\.sql|id_rsa|\.htaccess|openapi|swagger|phpinfo", re.I)


def _text(value: Any, limit: int) -> str:
    return re.sub(r"\n{3,}", "\n\n", str(value or "").strip())[:limit]


def _has_section(text: str, label: str) -> bool:
    return re.search(rf"(?:^|\n){re.escape(label)}\s*:", text or "", re.I) is not None


def _append(text: str, label: str, body: str) -> str:
    body = " ".join(str(body or "").split())
    if not body or _has_section(text, label):
        return text
    return f"{text.rstrip()}\n\n{label}: {body}".strip()


def _add_refs(refs: list[str], *extra: str | None) -> list[str]:
    out: list[str] = []
    for ref in [*(refs or []), *extra]:
        value = str(ref or "").strip()
        if value and value not in out:
            out.append(value)
    return out[:MAX_REFS]


_AWS_SERVICES = {
    "GD": "guardduty", "CT": "cloudtrail", "CFG": "config", "EC2": "ec2",
    "NET": "ec2", "VPC": "ec2", "EBS": "ec2", "IAM": "iam", "KMS": "kms",
    "MAC": "macie", "RDS": "rds", "S3": "s3", "LAM": "lambda",
}
_AWS_GUIDES = {
    "AA": "https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html",
    "SH": "https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-settingup.html",
    "LOG": "https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutRetentionPolicy.html",
}
_GENERIC = {"https://owasp.org/www-project-web-security-testing-guide",
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-web_application_security_testing",
            "https://owasp.org/www-project-top-ten", "https://www.cve.org"}
_TLS_GUIDE = "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"


def finding_references(finding: dict, refs: list) -> list[str]:
    """Resolve references on write and read so historical findings benefit too."""
    tool = finding.get("tool")
    links = []
    for link in refs if isinstance(refs, list) else []:
        if not isinstance(link, str):
            continue
        link = link.strip()
        root = link.rstrip("/").lower()
        if root in _GENERIC or not link.startswith(("https://", "http://")):
            continue
        if root == "https://owasp.org/www-project-transport-layer-protection":
            link = _TLS_GUIDE
        if tool in {"aws_audit", "azure_audit"} and "owasp.org/" in root:
            continue
        links.append(link)
    if tool == "aws_audit":
        rule = finding.get("template_id") or finding.get("name") or ""
        key = rule.lstrip("[").split("-", 1)[0].upper()
        if key in _AWS_SERVICES:
            links.insert(0, f"https://docs.aws.amazon.com/securityhub/latest/userguide/{_AWS_SERVICES[key]}-controls.html")
        elif key in _AWS_GUIDES:
            links.insert(0, _AWS_GUIDES[key])
    cve = _cve(finding)
    if _CVE_RE.fullmatch(cve):
        links.insert(0, f"https://nvd.nist.gov/vuln/detail/{cve}")
    cwe = re.fullmatch(r"CWE-([1-9][0-9]{0,5})", str(finding.get("cwe") or ""), re.I)
    if cwe:
        links.append(f"https://cwe.mitre.org/data/definitions/{cwe[1]}.html")
    return _add_refs(links)


def _cve(finding: dict) -> str:
    return str(finding.get("cve") or "").strip().upper()


def _product_from_name(name: str) -> str:
    text = re.sub(r"^(?:Unpatched|Missing patch:|End-of-life software:|Exposed[^:]*:)\s*", "", str(name or ""), flags=re.I)
    text = re.split(r"\s+[—-]\s+| \(", text, 1)[0]
    return text.strip()[:120]


def _confidence_caveat(finding: dict) -> str:
    confidence = str(finding.get("confidence") or "likely").lower()
    if confidence == "likely":
        return ("This is a heuristic/banner correlation; validate the exact build and vendor advisory "
                "before scheduling emergency remediation.")
    if confidence == "informational":
        return "This is an observation, not a confirmed vulnerability."
    return "Validated by direct evidence from the assessment."


def _cve_block(finding: dict, description: str, remediation: str) -> tuple[str, str, list[str]]:
    cve = _cve(finding)
    name = str(finding.get("name") or "")
    product = _product_from_name(name) or str(finding.get("service") or "the affected component")
    fixed = str(finding.get("fixed_version") or "").strip()
    score = finding.get("cvss")
    kev = bool(finding.get("kev"))
    epss = finding.get("epss")
    impact = (f"If exploited, {cve or 'this issue'} can affect the confidentiality, integrity and/or "
              "availability of the affected service. The practical impact depends on the component's "
              "configuration, exposure and the privileges available to an attacker.")
    if kev:
        impact += " CISA lists this CVE as known exploited in the wild, which raises real-world priority."
    if epss is not None:
        try:
            impact += f" EPSS estimates a {float(epss) * 100:.1f}% probability of exploitation activity in the next 30 days."
        except (TypeError, ValueError):
            pass
    description = _append(description, "Impact", impact)
    description = _append(description, "Assessment",
                          f"Affected component: {product}. "
                          + (f"CVSS base score {score}. " if score is not None else "")
                          + _confidence_caveat(finding))
    verify = (f"Confirm the installed version/banner (for example `nmap -sV -p {finding.get('port') or '<port>'} "
              f"{finding.get('host') or '<host>'}` or the platform package query), then compare it with the vendor "
              f"advisory for {cve or 'the component'}.")
    description = _append(description, "How to verify", verify)
    if not _has_section(remediation, "Steps"):
        if fixed:
            remediation = _append(remediation, "Steps",
                                  f"Upgrade {product} to {fixed} or a later vendor-supported release using the "
                                  "platform package manager (`apt`, `dnf`/`yum`, `apk` or equivalent), following "
                                  "change-control and rollback procedures.")
        else:
            remediation = _append(remediation, "Steps",
                                  f"Upgrade {product} to a currently vendor-supported release; if no fixed version "
                                  "is published, apply the vendor workaround and restrict exposure until a patch is available.")
    remediation = _append(remediation, "Verification",
                          "After remediation, re-run the same version check and the relevant authenticated or "
                          "unauthenticated scan; confirm the CVE no longer matches the installed build.")
    remediation = _append(remediation, "Compensating controls",
                          "Until patched, restrict network access to the service, enable logging/IPS signatures, "
                          "and remove unnecessary exposure to the internet.")
    refs = [f"https://nvd.nist.gov/vuln/detail/{cve}"] if cve else []
    if cve:
        refs.append(f"https://osv.dev/list?q={cve}")
    if kev:
        refs.append("https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
    return description, remediation, refs


def _eol_block(finding: dict, description: str, remediation: str) -> tuple[str, str, list[str]]:
    product = _product_from_name(finding.get("name") or "") or "the affected platform"
    date_match = re.search(r"(\d{4}-\d{2}-\d{2})", str(finding.get("description") or "") + " " + str(finding.get("evidence") or ""))
    eol_date = date_match.group(1) if date_match else ""
    description = _append(description, "Impact",
                          f"{product} no longer receives vendor security updates"
                          + (f" (support ended {eol_date})" if eol_date else "")
                          + ". New vulnerabilities will remain unpatched, and compliance frameworks may treat the "
                            "asset as unsupported. Risk increases with internet exposure and data sensitivity.")
    description = _append(description, "How to verify",
                          "Confirm the OS/product release from the authenticated inventory or version banner and "
                          "compare it with the vendor lifecycle page.")
    remediation = _append(remediation, "Steps",
                          f"Plan an upgrade/migration of {product} to a supported release. Inventory dependent "
                          "applications and validate compatibility before cutover; do not rely on community forks "
                          "for security fixes.")
    remediation = _append(remediation, "Interim controls",
                          "Isolate the asset, restrict inbound/outbound access, increase monitoring, and record a "
                          "time-bound risk acceptance if migration cannot be completed immediately.")
    return description, remediation, [
        "https://endoflife.date/",
    ]


def _exposed_block(finding: dict, description: str, remediation: str) -> tuple[str, str, list[str]]:
    name = str(finding.get("name") or "")
    path = name.split(":")[-1].strip() if ":" in name else ""
    low = f"{name} {finding.get('target') or ''}".lower()
    if ".git" in low or ".svn" in low:
        impact = ("Version-control metadata can expose full source history, internal hostnames, developer "
                  "identities and secrets committed by mistake. Attackers use it to find further weaknesses.")
        steps = ("Remove the repository metadata from the web root, block dot-directories at the reverse proxy, "
                 "rotate any secrets found in history and audit the repository before re-deploying.")
    elif ".env" in low or "config" in low:
        impact = ("Configuration/environment files commonly contain database passwords, API keys and internal "
                  "endpoints. Disclosure can lead to direct service compromise or lateral movement.")
        steps = ("Remove the file from the web root, rotate every credential it contained, move secrets to a "
                 "secret manager, and add deployment checks that prevent publishing it.")
    elif any(token in low for token in (".sql", ".zip", ".tar", "backup", "dump")):
        impact = ("Backups and database dumps can contain the full data set, password hashes and customer data. "
                  "A single exposed archive can defeat other access controls.")
        steps = ("Delete or move the archive outside the web root, rotate credentials found inside it, notify "
                 "the data owner if personal data was exposed, and restrict backup storage to trusted networks.")
    elif "key" in low or "id_rsa" in low:
        impact = "An exposed private key can permit impersonation of a user or service and bypass password controls."
        steps = "Revoke the key, rotate dependent credentials, remove it from the web root and store keys in a secret manager."
    elif "admin" in low or "phpinfo" in low or "server-status" in low:
        impact = ("Administrative or diagnostic interfaces disclose configuration and can become an entry point "
                  "if authentication is weak or default.")
        steps = ("Restrict the endpoint to trusted networks or authenticated users, disable diagnostics in "
                 "production, and review authentication/authorization and logging.")
    else:
        impact = "The file or endpoint is reachable and may disclose sensitive implementation details."
        steps = "Remove the resource from the web root or enforce authentication and network restrictions."
    description = _append(description, "Impact", impact)
    description = _append(description, "How to verify",
                          f"Request {finding.get('target') or path or 'the path'} and inspect the status, content type "
                          "and body; the scanner only reports content that passed baseline and content validation.")
    remediation = _append(remediation, "Steps", steps)
    remediation = _append(remediation, "Verification",
                          "Re-request the path after the fix and confirm it returns 404/403 with no sensitive body.")
    refs = ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
            "02-Configuration_and_Deployment_Management_Testing/"]
    return description, remediation, refs


def _web_block(finding: dict, description: str, remediation: str, kind: str) -> tuple[str, str, list[str]]:
    if kind == "sqli":
        description = _append(description, "Impact",
                              "SQL injection can allow reading or modifying database contents, authentication "
                              "bypass and, depending on database privileges, operating-system interaction.")
        remediation = _append(remediation, "Steps",
                              "Use parameterised queries/prepared statements for every untrusted value, apply "
                              "least-privilege database accounts, validate and type-cast input, and remove detailed "
                              "database errors from responses. Add regression tests for the affected parameter.")
        refs = ["https://owasp.org/www-community/attacks/SQL_Injection",
                "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"]
    elif kind == "xss":
        description = _append(description, "Impact",
                              "Reflected/stored script execution can steal sessions, perform actions as the victim "
                              "and modify page content. Impact depends on CSP, cookie flags and user interaction.")
        remediation = _append(remediation, "Steps",
                              "Encode output for the correct context, validate input, use a strict Content-Security-"
                              "Policy, set HttpOnly/SameSite cookies, and add tests covering the affected parameter.")
        refs = ["https://owasp.org/www-community/attacks/xss/",
                "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"]
    elif kind == "headers":
        description = _append(description, "Impact",
                              "Missing or permissive browser security headers weaken defense-in-depth and can "
                              "increase the impact of content injection, clickjacking or protocol downgrade.")
        remediation = _append(remediation, "Steps",
                              "Set HSTS on HTTPS sites, a restrictive Content-Security-Policy, X-Content-Type-Options: "
                              "nosniff, Referrer-Policy and frame protection (CSP frame-ancestors or X-Frame-Options). "
                              "Test in report-only mode before enforcement.")
        refs = ["https://owasp.org/www-project-secure-headers/",
                "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"]
    elif kind == "tls":
        description = _append(description, "Impact",
                              "Weak TLS/certificate configuration can enable interception, downgrade or loss of "
                              "client trust. Actual exploitability depends on supported protocols and clients.")
        remediation = _append(remediation, "Steps",
                              "Disable TLS 1.0/1.1 and weak ciphers, use a valid certificate chain, enable HSTS, "
                              "renew certificates before expiry and monitor configuration drift.")
        refs = [_TLS_GUIDE]
    else:
        description = _append(description, "Impact",
                              "The finding weakens the application's security posture and should be validated in context.")
        remediation = _append(remediation, "Steps",
                              "Apply the vendor/tool recommendation, add a regression test and re-scan the endpoint.")
        refs = []
    description = _append(description, "How to verify",
                          "Reproduce the observation against the affected endpoint, capture the request/response "
                          "evidence, and confirm the fix with the same test after remediation.")
    return description, remediation, refs


def enrich_finding(finding: dict) -> dict:
    """Return an enriched copy of one finding; safe to apply repeatedly."""
    out = dict(finding or {})
    if out.get("tool") in {"aws_audit", "azure_audit"}:
        out["refs"] = finding_references(out, out.get("refs"))
        return out
    original_desc = _text(out.get("description"), MAX_DESCRIPTION)
    original_rem = _text(out.get("remediation"), MAX_REMEDIATION)
    description, remediation = original_desc, original_rem
    refs = list(out.get("refs") or []) if isinstance(out.get("refs"), list) else []
    name = str(out.get("name") or "")
    cve = _cve(out)
    web = out.get("tool") in {"ffuf", "zap", "nikto", "sqlmap", "wapiti", "param_fuzz", "whatweb"} or str(out.get("target") or "").startswith(("http://", "https://"))
    if _EOL_RE.search(name) or int(out.get("eol") or 0):
        description, remediation, extra = _eol_block(out, description, remediation)
    elif cve or _PATCH_RE.search(name) or str(out.get("patch_status") or ""):
        description, remediation, extra = _cve_block(out, description, remediation)
    elif _SQLI_RE.search(name):
        description, remediation, extra = _web_block(out, description, remediation, "sqli")
    elif _XSS_RE.search(name):
        description, remediation, extra = _web_block(out, description, remediation, "xss")
    elif web and _EXPOSED_RE.search(name):
        description, remediation, extra = _exposed_block(out, description, remediation)
    elif _TLS_RE.search(name):
        description, remediation, extra = _web_block(out, description, remediation, "tls")
    elif web and _HEADER_RE.search(name):
        description, remediation, extra = _web_block(out, description, remediation, "headers")
    else:
        description = _append(description, "Why it matters",
                              "This observation weakens the assessed asset's security posture; validate it in "
                              "context and apply the recommended hardening or remediation.")
        remediation = _append(remediation, "Steps",
                              "Apply the vendor/tool recommendation, add a regression test and re-scan the asset.")
        extra = []
    description = _append(description, "Confidence",
                          _confidence_caveat(out))
    if out.get("kev"):
        extra.append("https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
    evidence = str(out.get("evidence") or "").strip()
    if evidence and "Assessment evidence:" not in evidence:
        meta = [f"Detected by {out.get('tool') or 'tool'}",
                f"confidence {str(out.get('confidence') or 'likely')}"]
        if out.get("host"):
            meta.append(f"asset {out.get('host')}:{out.get('port')}" if out.get("port") else f"asset {out.get('host')}")
        if cve:
            meta.append(cve)
        if out.get("fixed_version"):
            meta.append(f"fixed version {out.get('fixed_version')}")
        evidence = f"{evidence}\n\nAssessment evidence: " + " · ".join(meta)
        out["evidence"] = evidence[:8000]
    out["description"] = _text(description, MAX_DESCRIPTION)
    out["remediation"] = _text(remediation, MAX_REMEDIATION)
    out["refs"] = finding_references(out, [*refs, *extra])
    return out


def enrich_findings(findings: list[dict]) -> list[dict]:
    return [enrich_finding(finding) for finding in findings or []]
