"""Assessment assurance API (engineering prompt 01 section 4).

Additive to the existing inventory endpoints: everything here is project-scoped,
idempotent on provider references and refuses provenance elevation.
"""
from __future__ import annotations

import hashlib
import json

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse

from .. import db
from ..core import evidence
from ..models import (AuthorizationCreate, ContentRegistration, ContentReview,
                      EvidenceCommit, IssueUpdate, ReportSnapshotCreate)

router = APIRouter(tags=["evidence"])


def _claim(project_id: str, payload: "EvidenceCommit") -> dict:
    endpoint = (payload.declared_scope or [""])[0]
    return evidence.attestation_claim(
        project_id=project_id, provider=payload.provider,
        external_ref=payload.external_ref, observed_at=payload.observed_at,
        endpoint=endpoint, artifact_sha256=payload.artifact.sha256)


def _attestation_state(project_id: str, payload: "EvidenceCommit") -> str:
    """absent | verified | invalid (no anchor configured counts as invalid)."""
    if payload.attestation is None:
        return "absent"
    claim = _claim(project_id, payload)
    return "verified" if evidence.verify_attestation(claim, payload.attestation.signature) \
        else "invalid"


def _fail(exc: evidence.EvidenceError) -> HTTPException:
    return HTTPException(getattr(exc, "status", 422), str(exc))


def _review_digest(payload: EvidenceCommit) -> str:
    """Digest of exactly what was reviewed; commit must present the same one."""
    canonical = json.dumps(payload.model_dump(mode="json"), sort_keys=True,
                           separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------- authorization

@router.post("/projects/{project_id}/authorizations", status_code=201)
def create_authorization(project_id: str, payload: AuthorizationCreate):
    try:
        return evidence.create_authorization(
            project_id, purpose=payload.purpose, approver=payload.approver,
            hosts=payload.hosts,
            effective_from=payload.effective_from.isoformat() if payload.effective_from else None,
            effective_to=payload.effective_to.isoformat() if payload.effective_to else None,
            limitations=payload.limitations)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc


@router.get("/projects/{project_id}/authorizations")
def list_authorizations(project_id: str, include_expired: bool = False):
    try:
        evidence._project(project_id)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc
    rows = db.query("SELECT * FROM authorizations WHERE project_id = ? "
                    "ORDER BY created_at DESC", (project_id,))
    items = [{**row, "live": evidence.authorization_live(row)} for row in rows]
    if not include_expired:
        items = [item for item in items if item["live"]]
    return {"items": items, "total": len(items)}


@router.post("/projects/{project_id}/authorizations/{authorization_id}/revoke")
def revoke_authorization(project_id: str, authorization_id: str,
                         reason: str = Query(default="", max_length=500)):
    try:
        return evidence.revoke_authorization(project_id, authorization_id, reason=reason)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc


# -------------------------------------------------------------------- receipts

@router.post("/projects/{project_id}/evidence/preview")
def preview_evidence(project_id: str, payload: EvidenceCommit):
    """Validate a bounded receipt without writing anything."""
    errors: list[str] = []
    warnings: list[str] = []
    try:
        evidence._project(project_id)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc

    if not payload.authorization_id:
        errors.append("authorization_id is required")
    else:
        try:
            row = evidence.get_authorization(project_id, payload.authorization_id)
            if not evidence.authorization_live(row, payload.observed_at):
                errors.append("authorization is expired or revoked")
        except evidence.EvidenceError as exc:
            errors.append(str(exc))

    known_assets = {row["id"] for row in
                    db.query("SELECT id FROM assets WHERE project_id = ?", (project_id,))}
    for index, observation in enumerate(payload.observations):
        if observation.asset_id and observation.asset_id not in known_assets:
            errors.append(f"observation[{index}] asset is not in this project")
    if payload.observations and not payload.artifact.sha256:
        errors.append("an artifact digest is required to bind observations")
    if payload.authentication == "unverified":
        warnings.append("authentication is unverified: no coverage claim will be made")
    if payload.privilege == "unknown":
        warnings.append("privilege coverage is unknown: policy checks may be inconclusive")
    if len(payload.declared_scope) == 0:
        warnings.append("declared scope is empty")

    attestation = _attestation_state(project_id, payload)
    if attestation == "invalid":
        errors.append("attestation signature is invalid or no trust anchor is "
                      "configured for this provider")
    elif attestation == "verified":
        warnings = [w for w in warnings if "authentication is unverified" not in w]

    seen = {row["sha256"] for row in db.query(
        "SELECT a.sha256 FROM artifacts a JOIN assessments s ON s.id = a.assessment_id "
        "WHERE s.project_id = ? AND s.provider = ? AND s.external_ref = ?",
        (project_id, payload.provider, payload.external_ref))}
    if seen and payload.artifact.sha256 not in seen:
        errors.append("this external reference was already received with different bytes")

    return {
        "review_digest": _review_digest(payload),
        "provider": payload.provider, "external_ref": payload.external_ref,
        "artifact_digest": payload.artifact.sha256,
        "observations": len(payload.observations),
        "evaluations": len(payload.evaluations),
        "duplicate_receipt": bool(seen) and payload.artifact.sha256 in seen,
        "attestation": attestation,
        "errors": errors, "warnings": warnings,
        "valid": not errors,
    }


@router.post("/projects/{project_id}/evidence/commit", status_code=201)
def commit_evidence(project_id: str, payload: EvidenceCommit, review_digest: str = ""):
    """Deposit a reviewed receipt atomically.

    Re-submitting the same receipt returns the original records; submitting a
    different digest for the same provider reference is a conflict (409).
    """
    try:
        evidence._project(project_id)
        if review_digest and review_digest != _review_digest(payload):
            raise evidence.EvidenceConflict(
                "the receipt changed since review; preview again before committing")

        attestation = _attestation_state(project_id, payload)
        if attestation == "invalid":
            raise evidence.EvidenceError(
                "attestation signature is invalid or no trust anchor is configured "
                "for this provider")
        # Assurance is derived here, never taken from the client body.
        authentication = "attested" if attestation == "verified" else payload.authentication

        assessment, assessment_created = evidence.open_assessment(
            project_id, authorization_id=payload.authorization_id,
            provider=payload.provider, external_ref=payload.external_ref,
            observed_at=payload.observed_at,
            declared_scope=payload.declared_scope,
            authentication=authentication, privilege=payload.privilege,
            coverage=payload.coverage, attestation_verified=attestation == "verified",
            cancellation=(payload.cancellation.model_dump()
                          if payload.cancellation else None))

        existing = {row["sha256"] for row in evidence.list_artifacts(assessment["id"])}
        if existing and payload.artifact.sha256 not in existing:
            raise evidence.EvidenceConflict(
                "external reference already recorded with different evidence")

        artifact, artifact_created = evidence.deposit_artifact(
            assessment["id"], sha256=payload.artifact.sha256,
            content_type=payload.artifact.content_type, size=payload.artifact.size,
            source=payload.provider, schema_version=payload.artifact.schema_version,
            verification=payload.artifact.verification,
            retention_class=payload.artifact.retention_class,
            redacted=payload.artifact.redacted)

        if not artifact_created:
            # Same receipt: return what was recorded the first time. Re-depositing
            # would duplicate observations and rewrite the review history.
            stored = evidence.list_observations(artifact["id"])
            observation_ids = [row["id"] for row in stored]
            evaluation_ids: list[str] = []
            if observation_ids:
                marks = ",".join("?" for _ in observation_ids)
                evaluation_ids = [row["id"] for row in db.query(
                    f"SELECT id FROM evaluations WHERE observation_id IN ({marks}) "
                    f"ORDER BY decided_at, rowid", observation_ids)]
            db.audit("evidence.replayed",
                     f"provider={payload.provider} ref={payload.external_ref}",
                     project_id=project_id)
            return {
                "assessment_id": assessment["id"], "artifact_id": artifact["id"],
                "observation_ids": observation_ids, "evaluation_ids": evaluation_ids,
                "outcome": assessment.get("outcome"),
                "assessment_created": assessment_created,
                "artifact_created": False, "idempotent_replay": True,
                "supplied_observations": len(payload.observations),
                "stored_observations": len(observation_ids),
            }

        observation_ids = []
        for observation in payload.observations:
            if observation.asset_id:
                evidence.validate_asset(project_id, observation.asset_id)
            record = evidence.record_observation(
                artifact["id"], asset_id=observation.asset_id,
                component=observation.component, domain=observation.domain,
                fact=observation.fact, units=observation.units,
                evidence_ref=observation.evidence_ref,
                limitations=observation.limitations, observed_at=observation.observed_at)
            observation_ids.append(record["id"])

        evaluation_ids: list[str] = []
        for evaluation in payload.evaluations:
            if evaluation.observation_index >= len(observation_ids):
                raise evidence.EvidenceError(
                    "evaluation references an observation that was not supplied")
            record = evidence.record_evaluation(
                observation_ids[evaluation.observation_index],
                result=evaluation.result, policy_revision=evaluation.policy_revision,
                policy_digest=evaluation.policy_digest,
                engine_version=evaluation.engine_version,
                rationale=evaluation.rationale, reviewer="receipt")
            evaluation_ids.append(record["id"])

        db.audit("evidence.committed",
                 f"provider={payload.provider} ref={payload.external_ref} "
                 f"observations={len(observation_ids)} evaluations={len(evaluation_ids)}",
                 project_id=project_id)
        return {
            "assessment_id": assessment["id"], "artifact_id": artifact["id"],
            "observation_ids": observation_ids, "evaluation_ids": evaluation_ids,
            "outcome": assessment.get("outcome"),
            "assessment_created": assessment_created, "artifact_created": artifact_created,
            "authentication": authentication, "attestation": attestation,
            "idempotent_replay": not assessment_created and not artifact_created,
        }
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc


# -------------------------------------------------------------------- coverage

@router.get("/projects/{project_id}/coverage")
def project_coverage(project_id: str, stale_days: int = Query(default=30, ge=1, le=3650)):
    try:
        return evidence.project_coverage(project_id, stale_days=stale_days)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc


@router.get("/assets/{asset_id}/evaluations")
def asset_evaluations(asset_id: str, limit: int = Query(default=50, ge=1, le=500),
                      offset: int = Query(default=0, ge=0)):
    """Historical evaluations for an asset, newest decision first."""
    asset = db.query_one("SELECT * FROM assets WHERE id = ?", (asset_id,))
    if not asset:
        raise HTTPException(404, "asset not found")
    rows = db.query(
        """SELECT o.id AS observation_id, o.component, o.domain, o.fact, o.units,
                  o.evidence_ref, o.observed_at, o.limitations,
                  e.result, e.rationale, e.policy_revision, e.reviewer, e.decided_at
           FROM observations o
           LEFT JOIN evaluations e ON e.observation_id = o.id
           WHERE o.asset_id = ?
           ORDER BY o.observed_at DESC, o.rowid DESC, e.decided_at DESC
           LIMIT ? OFFSET ?""", (asset_id, limit, offset))
    total = db.query_one("SELECT COUNT(*) AS c FROM observations WHERE asset_id = ?",
                         (asset_id,)) or {"c": 0}
    return {"items": [dict(row) for row in rows], "total": int(total["c"]),
            "limit": limit, "offset": offset}


# ----------------------------------------------------------------------- issues

@router.get("/projects/{project_id}/issues")
def list_issues(project_id: str, status: str = "", severity: str = "",
                limit: int = Query(default=100, ge=1, le=500),
                offset: int = Query(default=0, ge=0)):
    try:
        return evidence.list_issues(project_id, status=status or None,
                                    severity=severity or None, limit=limit, offset=offset)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc


@router.patch("/projects/{project_id}/issues/{issue_id}")
def update_issue(project_id: str, issue_id: str, payload: IssueUpdate):
    try:
        return evidence.update_issue(project_id, issue_id, status=payload.status,
                                     owner=payload.owner, due_date=payload.due_date)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc


# -------------------------------------------------------------- report snapshots

@router.post("/projects/{project_id}/report-snapshots", status_code=201)
def create_snapshot(project_id: str, payload: ReportSnapshotCreate):
    try:
        return evidence.create_report_snapshot(
            project_id, audience=payload.audience, filters=payload.filters)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc


@router.get("/projects/{project_id}/report-snapshots")
def list_snapshots(project_id: str):
    try:
        items = evidence.list_report_snapshots(project_id)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc
    return {"items": items, "total": len(items)}


@router.get("/projects/{project_id}/report-snapshots/{snapshot_id}/download")
def download_snapshot(project_id: str, snapshot_id: str, format: str = "html"):
    from pathlib import Path

    from .. import config

    try:
        row = evidence.get_report_snapshot(project_id, snapshot_id)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc
    payload = db.loads(row.get("payload"), {}) or {}
    artifacts = {item.get("format"): item for item in payload.get("artifacts", []) or []}
    chosen = artifacts.get(format)
    if chosen is None:
        # Snapshots recorded before per-audience artifacts only have the HTML file.
        chosen = {"path": row.get("path"), "format": "html"}
        if format != "html":
            raise HTTPException(404, f"format {format!r} is not part of this snapshot")
    base = (config.REPORTS_DIR / "snapshots").resolve()
    try:
        path = Path(chosen.get("path") or "").resolve()
    except OSError:
        raise HTTPException(404, "snapshot artifact is not available") from None
    if base != path and base not in path.parents:
        raise HTTPException(404, "snapshot artifact is not available")
    if not path.is_file():
        raise HTTPException(404, "snapshot artifact is not available")
    media = {"html": "text/html", "json": "application/json", "csv": "text/csv"}.get(
        format, "application/octet-stream")
    return FileResponse(str(path), media_type=media,
                        filename=f"{snapshot_id}.{format}")


# ------------------------------------------------------------- content registry

@router.post("/content/benchmarks", status_code=201)
def register_content(payload: ContentRegistration):
    try:
        return evidence.register_content(**payload.model_dump())
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc


@router.get("/content/benchmarks")
def list_content(product: str = "", status: str = ""):
    return evidence.list_content(product=product, status=status)


@router.post("/content/benchmarks/{content_id}/review")
def review_content(content_id: str, payload: ContentReview):
    try:
        return evidence.review_content(content_id, reviewer=payload.reviewer,
                                       approve=payload.approve, notes=payload.notes)
    except evidence.EvidenceError as exc:
        raise _fail(exc) from exc
