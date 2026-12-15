"""Shared persistence for authenticated/cloud check runs.

Both the SSH collector (``tools/linux_audit.py``) and the AWS collector
(``tools/aws_audit.py``) produce the same shape: facts, a list of rule decisions,
and a scan that already carries an authorization. This module turns that into the
assessment-assurance records once, so the two adapters cannot drift.

Storage is best-effort: a failure returns ``None`` and the caller records it in the
step summary. Evidence trouble must never fail a scan.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from .. import db
from . import evidence


def facts_digest(facts: dict[str, Any]) -> str:
    canonical = json.dumps(facts, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _asset_id(project_id: str, host: str) -> str:
    if not host:
        return ""
    try:
        row = db.query_one("SELECT id FROM assets WHERE project_id = ? AND lower(host) = ?",
                           (project_id, host.lower()))
        return row["id"] if row else ""
    except Exception:
        return ""


def record_check_run(ctx, *, provider: str, asset_identity: str, host: str,
                     facts: dict[str, Any], results: list[dict], profile: str,
                     engine_version: str, schema_version: str, coverage: str,
                     privilege: str, limitations: list[str],
                     summary: dict[str, Any], authentication: str = "attested",
                     observation_fact=None) -> dict | None:
    """Record one collector run as an assessment and return its identifiers."""
    try:
        scan = db.query_one("SELECT authorization_id FROM scans WHERE id = ?",
                            (ctx.scan_id,)) or {}
        authorization_id = scan.get("authorization_id") or ""
        if not authorization_id:
            summary["evidence_skipped"] = "scan has no authorization record"
            return None

        assessment, created = evidence.open_assessment(
            ctx.project_id, authorization_id=authorization_id, provider=provider,
            external_ref=ctx.scan_id, declared_scope=[asset_identity],
            authentication=authentication, privilege=privilege,
            coverage={"configuration": coverage}, attestation_source="internal")

        artifact, artifact_created = evidence.deposit_artifact(
            assessment["id"], sha256=facts_digest(facts),
            content_type="application/json", size=len(json.dumps(facts, default=str)),
            source=provider, schema_version=schema_version,
            verification="collector-attested")
        if not artifact_created:
            return {"assessment_id": assessment["id"], "artifact_id": artifact["id"],
                    "replayed": True, "created": created}

        asset_id = _asset_id(ctx.project_id, host)
        observation_ids: list[str] = []
        for item in results:
            fact_payload = observation_fact(item) if observation_fact else {
                "expected": item["expected"], "actual": item["actual"],
                "authority": item.get("authority", ""),
            }
            observation = evidence.record_observation(
                artifact["id"], asset_id=asset_id, component=item["rule"],
                domain=item["domain"], fact=fact_payload,
                evidence_ref=f"checks:{item['rule']}", limitations=limitations)
            observation_ids.append(observation["id"])
            evidence.record_evaluation(
                observation["id"], result=item["result"], policy_revision=profile,
                engine_version=engine_version,
                rationale=(f"{item['title']}: expected {item['expected']!r}, "
                           f"observed {item['actual']!r}"),
                reviewer=provider)
            if item["result"] == "fail":
                evidence.ensure_issue(
                    ctx.project_id, asset_identity=asset_identity, control=item["rule"],
                    title=item["title"], severity=item["severity"],
                    aliases=[(f"{provider}:{item['rule']}", provider)])
        return {"assessment_id": assessment["id"], "artifact_id": artifact["id"],
                "observations": len(observation_ids), "created": created}
    except Exception as exc:  # evidence must never fail the scan step
        summary["evidence_error"] = f"{type(exc).__name__}: {exc}"[:300]
        return None
