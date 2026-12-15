"""AWS cloud configuration audit (``aws_audit``).

Read-only credentialed assessment of an AWS account against the CIS Foundations
subset in :mod:`app.core.aws`. Credentials come from the standard boto3 chain
(environment, shared config, instance role); nothing is stored by Assay. Results are
recorded in the same assessment-assurance model as the SSH collector.

The boto3 import is optional: without it the tool reports unavailable and the scan
skips the step instead of failing.
"""
from __future__ import annotations

import re
import time
from typing import Any

from .. import aws
from .base import BaseTool, ToolContext, ToolOutcome, make_finding
from .registry import register

MAX_FINDINGS = 500
MAX_REGIONS = 32
GLOBAL_SERVICES = ("iam", "s3", "sts")
REGIONAL_SERVICES = ("cloudtrail", "config", "guardduty", "securityhub", "macie2",
                     "accessanalyzer", "ec2", "rds", "kms", "logs", "lambda")

# Tests inject a session factory instead of touching boto3 or AWS.
_session_factory = None


def _boto3():
    try:
        import boto3  # noqa: PLC0415 - optional dependency

        return boto3
    except Exception:
        return None


@register
class AwsAuditTool(BaseTool):
    name = "aws_audit"
    label = "AWS cloud audit"
    phase = "enumeration"
    description = ("Read-only AWS account assessment against a CIS Foundations baseline: "
                   "IAM, CloudTrail, AWS Config, security groups, EBS, S3 and RDS.")
    binary = "boto3"
    intrusive = False
    default_options = {"timeout": 600, "profile": "", "region": "", "regions": ""}

    # ------------------------------------------------------------------ preflight
    def preflight(self, executor: Any = None, options: dict | None = None
                  ) -> tuple[bool, str]:
        boto3 = _boto3()
        if boto3 is None and _session_factory is None:
            return False, "boto3 is not installed"
        version = getattr(boto3, "__version__", "injected") if boto3 else "injected"
        return True, f"boto3 {version}".strip()

    # ----------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        from .base import pick_credential

        summary: dict[str, Any] = {
            "account": "", "rules": len(aws.RULES), "pass": 0, "fail": 0,
            "unknown": 0, "findings": 0, "coverage": "none",
            "limitations": [], "duration_s": 0.0,
        }
        limitations: list[str] = summary["limitations"]

        session = None
        if _session_factory is not None:
            session = _session_factory()
        else:
            boto3 = _boto3()
            if boto3 is None:
                summary["skipped"] = "boto3 is not installed"
                summary["duration_s"] = round(time.monotonic() - started, 2)
                return ToolOutcome(ok=True, summary=summary)
            kwargs: dict[str, Any] = {}
            profile = str(ctx.tool_opt("profile", "") or "").strip()
            region = str(ctx.tool_opt("region", "") or "").strip()

            # A project AWS credential (access key id + secret, optional session
            # token) takes precedence over the host credential chain. The secret is
            # only ever passed to boto3; it is never logged or summarised.
            credential = pick_credential(ctx, "aws")
            if credential:
                kwargs["aws_access_key_id"] = str(credential.get("username") or "")
                kwargs["aws_secret_access_key"] = str(credential.get("secret") or "")
                token = str(credential.get("passphrase") or "").strip()
                if token:
                    kwargs["aws_session_token"] = token
                if not region:
                    candidate = str(credential.get("target") or "").strip()
                    if re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", candidate):
                        region = candidate
                        kwargs["region_name"] = candidate
            elif profile:
                kwargs["profile_name"] = profile
            if region:
                kwargs["region_name"] = region
            session = boto3.Session(**kwargs)

        # Never emit a wall of "unknown" because the host simply has no
        # credentials: that is an operator/configuration gap, not an assessment.
        get_credentials = getattr(session, "get_credentials", None)
        if callable(get_credentials):
            try:
                credentials = get_credentials()
            except Exception:
                credentials = None
            if credentials is None:
                summary["skipped"] = "no AWS credentials available to this process"
                limitations.append("no AWS credentials in the boto3 chain")
                summary["duration_s"] = round(time.monotonic() - started, 2)
                return ToolOutcome(ok=True, summary=summary)

        # -------- region resolution -------------------------------------
        # Regional service clients raise NoRegionError when boto3 has no region,
        # which used to turn most of the audit into "unknown". Resolve explicitly:
        # explicit option -> credential target -> discover enabled regions.
        base_region = str(ctx.tool_opt("region", "") or "").strip()
        credential = pick_credential(ctx, "aws")
        if not base_region and credential:
            candidate = str(credential.get("target") or "").strip()
            if re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", candidate):
                base_region = candidate
        if not base_region:
            try:
                base_region = session.region_name or "us-east-1"
            except Exception:
                base_region = "us-east-1"

        requested = [item.strip() for item in
                     str(ctx.tool_opt("regions", "") or "").split(",") if item.strip()]
        if not requested and "," in base_region:
            requested = [item.strip() for item in base_region.split(",") if item.strip()]
            base_region = requested[0]
        regions: list[str] = []
        if requested:
            regions = list(dict.fromkeys(requested))[:MAX_REGIONS]
        else:
            try:
                discovery = session.client("ec2", region_name=base_region)
                found = [r.get("RegionName") for r in discovery.describe_regions(
                    AllRegions=False).get("Regions", []) if r.get("RegionName")]
                regions = list(dict.fromkeys(found))[:MAX_REGIONS] or [base_region]
            except Exception as exc:
                limitations.append(f"region discovery failed ({type(exc).__name__}); "
                                   f"using {base_region}")
                regions = [base_region]
        summary["regions"] = regions

        global_clients: dict[str, Any] = {}
        for service in GLOBAL_SERVICES:
            try:
                global_clients[service] = session.client(service, region_name=base_region)
            except Exception as exc:
                limitations.append(f"{service}: {type(exc).__name__}")

        account = "unknown"
        try:
            sts = global_clients.get("sts") or session.client("sts", region_name=base_region)
            identity = sts.get_caller_identity()
            account = str((identity or {}).get("Account") or "unknown")
        except Exception as exc:
            limitations.append(f"identity: {type(exc).__name__}")
        summary["account"] = account

        if not any(global_clients.values()):
            summary["duration_s"] = round(time.monotonic() - started, 2)
            return ToolOutcome(ok=False, error="no AWS service client could be created",
                               summary=summary)

        global_facts = aws.collect_global(global_clients, limitations)
        regional_facts: list[dict] = []
        region_failures: dict[str, int] = {}
        for region in regions:
            clients: dict[str, Any] = {}
            for service in REGIONAL_SERVICES:
                try:
                    clients[service] = session.client(service, region_name=region)
                except Exception as exc:
                    limitations.append(f"{region}/{service}: {type(exc).__name__}")
            facts_region = aws.collect_region(clients, limitations, region)
            regional_facts.append(facts_region)
            # Failures per region are what an operator triages first.
            region_failures[region] = len(aws.RULES)
        facts = aws.aggregate(global_facts, regional_facts, regions)
        results = aws.evaluate(facts)
        counts = aws.summary(results)
        summary.update({"pass": counts["pass"], "fail": counts["fail"],
                        "unknown": counts["unknown"],
                        "coverage": "complete" if not counts["unknown"] else "partial"})

        target = f"aws:{account}"
        findings = []
        # One finding per affected resource/region. A rule that fails on 88
        # security groups is 88 findings, not one — that is what makes the report
        # actionable and matches how the prior audit was counted.
        for item in results:
            if item["result"] != "fail":
                continue
            actual = item.get("actual")
            entries = actual if isinstance(actual, list) and actual else [None]
            for entry in entries:
                if len(findings) >= MAX_FINDINGS:
                    break
                suffix = f" — {entry}" if entry is not None else ""
                findings.append(make_finding(
                    name=f"[{item['rule']}] {item['title']}{suffix}",
                    severity=item["severity"], target=target, host=target,
                    service="aws", tool=self.name, phase=self.phase,
                    template_id=item["rule"],
                    description=(f"{item['title']}. Expected {item['expected']!r}, observed "
                                 f"{entry if entry is not None else actual!r} "
                                 f"in account {account}. Authority: {item['authority']}."),
                    evidence=f"fact {item['fact']} = {entry if entry is not None else actual!r}",
                    remediation=item["remediation"],
                    fingerprint=f"aws_audit:{account}:{item['rule']}:{entry or ''}",
                    validation_status="observed",
                    validation_method="read-only AWS API description"))
        summary["findings"] = len(findings)
        if len(findings) >= MAX_FINDINGS:
            summary["findings_truncated"] = True
        summary["unknown"] = counts["unknown"]
        failure_results = [item for item in results if item["result"] == "fail"]
        by_region: dict[str, int] = {}
        for item in failure_results:
            actual = item.get("actual")
            if isinstance(actual, list):
                for entry in actual:
                    candidate = str(entry).split(":", 1)[0]
                    # Only real region-prefixed items (sg, EBS, NACL...) count;
                    # bucket, log-group and IAM names are account-wide.
                    region = candidate if re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", candidate) \
                        else "global"
                    by_region[region] = by_region.get(region, 0) + 1
        if by_region:
            summary["findings_by_region"] = dict(sorted(by_region.items()))

        from .. import assurance

        evidence_info = assurance.record_check_run(
            ctx, provider="assay-aws", asset_identity=target, host="",
            facts=facts, results=results, profile=aws.PROFILE,
            engine_version="assay-aws-audit/1", schema_version="aws-cis/1",
            coverage=summary["coverage"], privilege="sufficient",
            limitations=limitations, summary=summary)
        if evidence_info:
            summary["evidence"] = evidence_info
        summary["duration_s"] = round(time.monotonic() - started, 2)
        return ToolOutcome(findings=findings, summary=summary)
