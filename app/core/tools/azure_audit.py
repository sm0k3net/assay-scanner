"""Subscription-scoped, read-only Microsoft Defender for Cloud CIS evidence."""
from __future__ import annotations

import hashlib
import json
import re
import time
from urllib.parse import quote, unquote, urlsplit
from uuid import UUID

import httpx

from .. import assurance
from .base import BaseTool, ToolOutcome, make_finding, pick_credential
from .registry import register

ARM = "https://management.azure.com"
VERSION = "2019-01-01-preview"
GUIDE = "https://learn.microsoft.com/azure/defender-for-cloud/concept-regulatory-compliance-standards"
CIS = re.compile(r"^cis(?:microsoft)?azure(?:foundations?)?(?:benchmark)?(?:v?[0-9]+)?$")


class Gap(Exception):
    """Only safe diagnostic messages cross the evidence boundary."""


def segment(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._ ()-]{1,180}", name) or name in {".", ".."}:
        raise Gap("Invalid compliance identifier")
    return quote(name, safe="")


class Defender:
    def __init__(self, client, ctx, credential):
        self.client = client
        self.ctx = ctx
        self.end = time.monotonic() + min(600, ctx.timeout(), int(ctx.opt("tool_timeout", 600)))
        tenant = str(UUID(credential["passphrase"]))
        app_id = str(UUID(credential["username"]))
        sub = str(UUID(credential["target"]))
        self.root = f"/subscriptions/{sub}/providers/Microsoft.Security/regulatoryComplianceStandards"
        token = self.request(f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
                             data={"grant_type": "client_credentials", "client_id": app_id,
                                   "client_secret": credential["secret"], "scope": ARM + "/.default"})
        self.token = token.get("access_token")
        if not isinstance(self.token, str) or not self.token:
            raise Gap("Entra did not issue a token")

    def request(self, url, **kwargs):
        remaining = self.end - time.monotonic()
        if remaining <= 0 or self.ctx.cancel():
            raise Gap("Collection interrupted")
        try:
            with self.client.stream("POST" if "data" in kwargs else "GET", url,
                                    timeout=min(20, remaining), **kwargs) as response:
                if response.status_code != 200:
                    raise Gap(f"Provider HTTP {response.status_code}")
                body = bytearray()
                for chunk in response.iter_bytes(chunk_size=65536):
                    if len(body) + len(chunk) > 8_388_608 or time.monotonic() > self.end or self.ctx.cancel():
                        raise Gap("Collection limit reached")
                    body.extend(chunk)
                data = json.loads(body)
                if not isinstance(data, dict):
                    raise Gap("Unexpected provider response")
                return data
        except (ValueError, httpx.HTTPError, RecursionError) as exc:
            raise Gap("Provider request or response error") from exc

    def rows(self, suffix=""):
        path = self.root + suffix
        url = ARM + path + "?api-version=" + VERSION
        visited = set()
        names = set()
        while url:
            if not isinstance(url, str) or len(url) > 8192 or url in visited or len(visited) >= 100:
                raise Gap("Invalid pagination or page limit")
            parts = urlsplit(url)
            if (parts.scheme != "https" or parts.netloc != "management.azure.com" or parts.fragment
                    or unquote(parts.path) != unquote(path)):
                raise Gap("Rejected continuation outside the authorized collection")
            visited.add(url)
            page = self.request(url, headers={"Authorization": "Bearer " + self.token})
            if not isinstance(page.get("value"), list):
                raise Gap("Missing provider collection")
            for row in page["value"]:
                if not isinstance(row, dict) or not isinstance(row.get("properties"), dict):
                    raise Gap("Invalid compliance record")
                name = row.get("name")
                segment(name)
                if name in names or len(names) >= 5000:
                    raise Gap("Repeated or excessive records")
                names.add(name)
                yield name, row["properties"]
            url = page.get("nextLink")


def decision(props):
    state = str(props.get("state", "")).lower()
    if state == "failed" or props.get("failedResources") or props.get("failedAssessments"):
        return "fail"
    if state == "passed" and not (props.get("skippedAssessments") or props.get("skippedResources")):
        return "pass"
    return "manual" if state in {"unsupported", "skipped"} else "unknown"


def collect(api, gaps):
    records = []
    catalog = {name: props for name, props in api.rows()
                 if CIS.fullmatch(re.sub("[^a-z0-9]", "", name.lower()))}
    standards = list(catalog)
    if not standards:
        raise Gap("Enable CIS Azure Foundations in Defender for Cloud and wait for evaluation")
    for standard in standards:
        base = "/" + segment(standard) + "/regulatoryComplianceControls"
        before = len(records)
        try:
            for control, props in api.rows(base):
                details = []
                incomplete = False
                try:
                    if str(props.get("state")).lower() not in {"unsupported", "skipped"}:
                        for name, check in api.rows(base + "/" + segment(control) + "/regulatoryComplianceAssessments"):
                            details.append({"id": name, "title": str(check.get("description") or name)[:400],
                                            "result": decision(check),
                                            **{k: check[k] for k in ("failedResources", "passedResources", "skippedResources")
                                               if type(check.get(k)) is int}})
                except Gap as exc:
                    gaps.append(f"{standard} {control}: {exc}")
                    incomplete = True
                result = decision(props)
                expected = sum(props.get(k, 0) or 0 for k in
                               ("passedAssessments", "failedAssessments", "skippedAssessments"))
                if ((expected > len(details) and result != "manual") or props.get("skippedAssessments")
                        or any(d.get("skippedResources") or d["result"] in {"unknown", "manual"} for d in details)):
                    gaps.append(f"{standard} {control}: incomplete assessment coverage")
                    incomplete = True
                if any(d["result"] == "fail" for d in details):
                    if result == "pass":
                        gaps.append(f"{standard} {control}: control and assessment disagree")
                    result = "fail"
                elif result == "fail":
                    gaps.append(f"{standard} {control}: missing failed assessment details")
                elif result == "pass" and (incomplete or not details or any(d["result"] != "pass" for d in details)):
                    result = "unknown"
                records.append({"rule": f"{standard}/{control}", "authority": standard,
                                "title": str(props.get("description") or control)[:500],
                                "result": result, "actual": props.get("state", "Unknown"),
                                "domain": "configuration", "expected": "Passed", "severity": "medium",
                                "assessments": details})
                if api.ctx.cancel() or time.monotonic() >= api.end:
                    raise Gap("Collection interrupted")
        except Gap as exc:
            gaps.append(f"{standard}: {exc}")
        totals = catalog[standard]
        expected_controls = sum(totals.get(k, 0) or 0 for k in
                                ("passedControls", "failedControls", "skippedControls", "unsupportedControls"))
        if expected_controls > len(records) - before:
            gaps.append(f"{standard}: fewer controls returned than reported")
        if len(records) == before:
            gaps.append(f"{standard}: no controls returned")
    return standards, records


@register
class AzureAuditTool(BaseTool):
    name = "azure_audit"
    label = "Azure cloud audit"
    phase = "enumeration"
    description = "Read CIS Azure Foundations control and assessment results from Microsoft Defender for Cloud."
    binary = "httpx"
    default_options = {"timeout": 600}
    intrusive = False

    def preflight(self, executor=None, options=None):
        return True, "Defender for Cloud · HTTPS"

    def as_catalog(self, executor):
        return {"name": self.name, "label": self.label, "phase": self.phase,
                "description": self.description, "binary": self.binary, "intrusive": False,
                "available": True, "backend": "Defender for Cloud · HTTPS",
                "version": httpx.__version__, "default_options": self.default_options}

    def run(self, ctx):
        gaps = []
        summary = {"coverage": "none", "limitations": gaps, "findings": 0, "rules": 0}
        credential = pick_credential(ctx, "azure")
        try:
            if not credential or not credential.get("secret"):
                raise Gap("Select an Azure service principal")
            target = "azure:" + str(UUID(credential["target"]))
            if [t.host for t in ctx.targets] != [target]:
                raise Gap("Azure subscription differs from the approved scope")
            with httpx.Client(follow_redirects=False, trust_env=False) as client:
                standards, records = collect(Defender(client, ctx, credential), gaps)
            if not records:
                raise Gap("No CIS controls available. Check subscription access and standard assignment.")
        except (Gap, KeyError, TypeError, ValueError, AttributeError) as exc:
            msg = str(exc) if isinstance(exc, Gap) else "Invalid Azure credential or compliance record"
            gaps.append(msg)
            return ToolOutcome(ok=False, status="failed", error=msg, summary=summary)
        findings = []
        for item in records:
            if item["result"] != "fail":
                continue
            failed = [a for a in item["assessments"] if a["result"] == "fail"]
            evidence = [f"Control state: {item['actual']}"]
            evidence.extend(f"{a['id']} · {a['title']} · failed resources {a.get('failedResources', 'unknown')}"
                            for a in failed)
            digest = hashlib.sha256((target + "/" + item["rule"]).encode()).hexdigest()
            findings.append(make_finding(
                name=f"[{item['rule']}] {item['title']}", severity=item["severity"], target=target,
                host=target, service="azure", tool=self.name, phase=self.phase, template_id=item["rule"],
                description=f"Defender for Cloud reports a failed control for {target}. "
                            "Review the affected resources and any approved exceptions. "
                            "Medium is the default review priority for this compliance signal.",
                evidence="\n".join(evidence), refs=[GUIDE], fingerprint="azure:" + digest,
                remediation="Open Regulatory compliance in Defender for Cloud. Review this control's failed "
                            "assessments, apply the relevant resource recommendations and verify reevaluation.",
                validation_status="observed", validation_method="Defender for Cloud compliance API"))
        counts = {state: sum(r["result"] == state for r in records)
                  for state in ("pass", "fail", "unknown", "manual")}
        partial = bool(gaps or counts["unknown"] or counts["manual"])
        summary.update(counts, standards=standards, subscription=target, rules=len(records),
                       findings=len(findings), coverage="partial" if partial else "complete",
                       controls=records, assessments=sum(len(r["assessments"]) for r in records))
        info = assurance.record_check_run(
            ctx, provider="assay-azure", asset_identity=target, host="", facts={"controls": records},
            results=records, profile=", ".join(standards), engine_version="assay-azure/1",
            schema_version="azure-defender-cis/1", coverage=summary["coverage"],
            privilege="limited" if gaps else "sufficient", limitations=gaps[:10], summary=summary,
            observation_fact=lambda row: row)
        if info:
            summary["evidence"] = info
        else:
            partial = True
            summary["coverage"] = "partial"
            gaps.append("Evidence persistence incomplete")
        return ToolOutcome(findings=findings, summary=summary, status="partial" if partial else "completed",
                           error="Review controls with incomplete or manual evidence" if partial else None)
