"""Quality gates from prompt 01 §11 that the current model can prove.

Implemented here:
  Q06 — the same hostname in two projects never matches across them.
  Q20 — a change of asset identity does not close or inherit evidence.

Q01/Q11/Q12/Q13 live in their feature test modules (attestation, replay, append-only
evaluations, coverage arithmetic).
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import db
from app.core import delta, evidence
from app.main import app

API_KEY = "test-only-key"


def _client() -> TestClient:
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _project(client, name: str) -> str:
    return client.post("/api/projects", json={"name": name}).json()["id"]


def _asset(project_id: str, host: str) -> str:
    asset_id = db.uid("ast_")
    now = db.now()
    db.insert("assets", {"id": asset_id, "project_id": project_id, "host": host,
                         "ip": "", "hostname": host, "os_family": "linux", "os_name": "",
                         "os_version": "", "os_accuracy": 0, "owner": "",
                         "criticality": "medium", "exposure": "internal",
                         "source": "test", "tags": "[]", "first_seen": now,
                         "last_seen": now, "created_at": now, "updated_at": now})
    return asset_id


def _evidence_for(project_id: str, host: str, component: str = "SSH-1") -> None:
    authorization = evidence.create_authorization(
        project_id, purpose="q-gate", approver="ciso", hosts=[host])
    assessment, _ = evidence.open_assessment(
        project_id, authorization_id=authorization["id"], provider="assay-agent",
        external_ref=f"run-{project_id}", declared_scope=[host],
        authentication="attested", privilege="sufficient", attestation_source="internal")
    artifact, _ = evidence.deposit_artifact(assessment["id"], sha256="5" * 64)
    observation = evidence.record_observation(
        artifact["id"], asset_id="", component=component, domain="ssh",
        fact={"expected": "no", "actual": "yes"})
    evidence.record_evaluation(observation["id"], result="fail", policy_revision="cis-1.0")


# --------------------------------------------------------------------------- Q06

def test_q06_same_hostname_in_two_projects_does_not_match():
    with _client() as client:
        project_a = _project(client, "Tenant A")
        project_b = _project(client, "Tenant B")
        _asset(project_a, "shared.example.test")
        asset_b = _asset(project_b, "shared.example.test")
        _evidence_for(project_a, "shared.example.test")

        coverage_a = client.get(f"/api/projects/{project_a}/coverage").json()
        coverage_b = client.get(f"/api/projects/{project_b}/coverage").json()
        assert coverage_a["assets"]["with_evidence"] == 0  # observation had no asset id
        assert coverage_a["observations_by_domain"] == {"ssh": 1}
        assert coverage_b["observations_by_domain"] == {}
        assert coverage_b["assessments"] == []

        # The evaluation endpoint for tenant B's asset sees nothing from tenant A.
        evaluations = client.get(f"/api/assets/{asset_b}/evaluations").json()
        assert evaluations["total"] == 0


# --------------------------------------------------------------------------- Q20

def _scan(project_id: str, scan_id: str, created_at: str) -> None:
    db.insert("scans", {"id": scan_id, "project_id": project_id, "name": scan_id,
                        "profile": "custom", "status": "completed", "progress": 100,
                        "enabled_tools": db.dumps(["linux_audit"]), "options": "{}",
                        "stats": "{}", "error": None, "authorization_note": "",
                        "created_at": created_at, "started_at": created_at,
                        "finished_at": created_at})
    db.insert("scan_steps", {"id": db.uid("stp_"), "scan_id": scan_id, "key": "linux_audit",
                             "name": "Linux audit", "phase": "enumeration",
                             "tool": "linux_audit", "status": "completed",
                             "started_at": created_at, "finished_at": created_at,
                             "exit_code": 0, "command": "checks", "output_file": "",
                             "summary": "{}", "findings_count": 0, "error": "", "ord": 1})


def _finding(project_id: str, scan_id: str, fingerprint: str, host: str) -> None:
    db.insert("findings", {
        "id": db.uid("fnd_"), "scan_id": scan_id, "project_id": project_id,
        "target": host, "host": host, "tool": "linux_audit", "phase": "enumeration",
        "template_id": "SSH-1", "name": "[SSH-1] SSH root login is disabled",
        "severity": "high", "status": "open", "fingerprint": fingerprint,
        "created_at": db.now(),
    })


def test_q20_identity_change_does_not_resolve_or_inherit():
    project_id = db.uid("prj_")
    now = db.now()
    db.insert("projects", {"id": project_id, "name": "Identity change", "client": "",
                           "description": "", "status": "active", "tags": "[]",
                           "created_at": now, "updated_at": now})

    _scan(project_id, "scn_q20_first", "2026-12-01T00:00:00+00:00")
    _scan(project_id, "scn_q20_second", "2026-12-02T00:00:00+00:00")
    _finding(project_id, "scn_q20_first", "linux_audit:old.example.test:SSH-1",
             "old.example.test")
    _finding(project_id, "scn_q20_second", "linux_audit:new.example.test:SSH-1",
             "new.example.test")

    # The hostname changed between observations: the project now declares only the
    # new identity, so the old evidence must not be inherited or auto-closed.
    db.insert("targets", {"id": db.uid("tgt_"), "project_id": project_id,
                          "kind": "domain", "value": "new.example.test", "label": "",
                          "tags": "[]", "created_at": now})

    payload = delta.compare("scn_q20_second")
    assert payload["counts"]["new"] == 1
    assert payload["counts"]["recurring"] == 0
    assert payload["counts"]["resolved"] == 0, payload["resolved"]
    assert payload["counts"]["untested"] == 1
    assert payload["untested"][0]["host"] == "old.example.test"
    assert payload["untested"][0]["delta"] == "untested"


# --------------------------------------------------------------------------- Q10

def _finding_for(project_id: str) -> str:
    finding_id = db.uid("fnd_")
    db.insert("findings", {
        "id": finding_id, "scan_id": "scn_q10", "project_id": project_id,
        "target": "10.7.7.7", "host": "10.7.7.7", "tool": "linux_audit",
        "template_id": "SSH-1", "name": "[SSH-1] SSH root login is disabled",
        "severity": "high", "status": "open", "fingerprint": f"fp-{finding_id}",
        "created_at": db.now(),
    })
    return finding_id


def test_q10_expired_manual_review_reopens_with_history_retained():
    with _client() as client:
        project_id = _project(client, "Review expiry")
        finding_id = _finding_for(project_id)

        accepted = client.post(f"/api/findings/{finding_id}/reviews", json={
            "decision": "accepted_risk",
            "rationale": "compensating control until Q2",
            "actor": "anna",
            "expires_at": "2026-12-01T00:00:00Z",
        })
        assert accepted.status_code == 201, accepted.text
        assert accepted.json()["expires_at"].startswith("2026-12-01")

        reopened = evidence.expire_reviews(at="2026-12-14T00:00:00Z")
        assert reopened == 1
        assert db.query_one("SELECT status FROM findings WHERE id = ?",
                            (finding_id,))["status"] == "open"

        history = db.query("SELECT * FROM finding_reviews WHERE finding_id = ? "
                           "ORDER BY rowid", (finding_id,))
        assert [row["decision"] for row in history] == ["accepted_risk", "manual"]
        assert history[0]["actor"] == "anna"
        assert history[1]["actor"] == "system"
        assert "expired" in history[1]["rationale"]
        assert evidence.expire_reviews(at="2026-12-15T00:00:00Z") == 0


def test_q10_review_with_future_expiry_stays_closed():
    with _client() as client:
        project_id = _project(client, "Future expiry")
        finding_id = _finding_for(project_id)
        client.post(f"/api/findings/{finding_id}/reviews", json={
            "decision": "accepted_risk", "rationale": "valid until 2027",
            "expires_at": "2027-06-30T00:00:00Z"})
        assert evidence.expire_reviews(at="2026-12-14T00:00:00Z") == 0
        assert db.query_one("SELECT status FROM findings WHERE id = ?",
                            (finding_id,))["status"] == "accepted_risk"


# --------------------------------------------------------------------------- Q19

def _cancellation_receipt(auth_id: str, ref: str, acknowledged: bool) -> dict:
    return {
        "provider": "openscap", "external_ref": ref, "authorization_id": auth_id,
        "declared_scope": ["10.2.2.2"],
        "artifact": {"sha256": ("a" if acknowledged else "b") * 64, "size": 5},
        "observations": [{"component": "SSH-1", "domain": "ssh", "fact": {"x": 1}}],
        "evaluations": [{"observation_index": 0, "result": "unknown"}],
        "cancellation": {"requested": True, "acknowledged": acknowledged},
    }


def test_q19_cancellation_without_acknowledgement_is_unconfirmed():
    with _client() as client:
        project_id = _project(client, "Cancellation")
        auth = client.post(f"/api/projects/{project_id}/authorizations", json={
            "purpose": "cancellation test", "approver": "ciso", "hosts": ["10.2.2.2"],
            "effective_to": "2030-01-01T00:00:00Z"}).json()

        unconfirmed = client.post(f"/api/projects/{project_id}/evidence/commit",
                                  json=_cancellation_receipt(auth["id"], "run-cancel-1", False))
        assert unconfirmed.status_code == 201, unconfirmed.text
        assert unconfirmed.json()["outcome"] == "cancelled_unconfirmed"

        confirmed = client.post(f"/api/projects/{project_id}/evidence/commit",
                                json=_cancellation_receipt(auth["id"], "run-cancel-2", True))
        assert confirmed.status_code == 201
        assert confirmed.json()["outcome"] == "cancelled_confirmed"

        coverage = client.get(f"/api/projects/{project_id}/coverage").json()
        outcomes = {(row["outcome"], row["authentication"]): row["c"]
                    for row in coverage["assessments"]}
        assert ("cancelled_unconfirmed", "unverified") in outcomes
        assert ("cancelled_confirmed", "unverified") in outcomes


def test_q19_replay_keeps_the_original_cancellation_state():
    with _client() as client:
        project_id = _project(client, "Cancellation replay")
        auth = client.post(f"/api/projects/{project_id}/authorizations", json={
            "purpose": "replay", "approver": "ciso", "hosts": ["10.2.2.2"],
            "effective_to": "2030-01-01T00:00:00Z"}).json()
        receipt = _cancellation_receipt(auth["id"], "run-cancel-3", False)
        first = client.post(f"/api/projects/{project_id}/evidence/commit", json=receipt)
        second = client.post(f"/api/projects/{project_id}/evidence/commit", json=receipt)
        assert second.json()["idempotent_replay"] is True
        assert second.json()["outcome"] == "cancelled_unconfirmed"
        assert db.query_one("SELECT COUNT(*) AS c FROM assessments WHERE project_id = ?",
                            (project_id,))["c"] == 1


# --------------------------------------------------------------------------- Q05

def test_q05_ambiguous_profile_draft_is_rejected():
    """No inheritance model exists, so the gate applies to ambiguous drafts.

    A draft that repeats a rule, or mixes OVAL and non-OVAL checks, must be
    rejected before it can be published; the source document stays with the
    reviewer (``Profile`` is a strict pydantic model, so nothing is coerced).
    """
    from pydantic import ValidationError

    from app.core.policies import Profile

    base = dict(platform="linux", product="Ubuntu", release="24.04",
                benchmark="CIS", revision="1.0", profile="Level 1")
    duplicate = [{"rule": "1.1", "title": "Ensure X", "expected": True},
                 {"rule": "1.1", "title": "Ensure X again", "expected": True}]
    with pytest.raises(ValidationError, match="Duplicate profile rule"):
        Profile(**base, rules=duplicate)

    mixed = [{"rule": "1.1", "title": "Ensure X", "expected": True},
             {"rule": "1.2", "title": "OVAL check", "expected": True, "oval_version": 1}]
    with pytest.raises(ValidationError, match="separate profile for OVAL"):
        Profile(**base, rules=mixed)

    # A well-formed draft is accepted, proving the rejections are specific.
    Profile(**base, rules=[{"rule": "1.1", "title": "Ensure X", "expected": True}])
