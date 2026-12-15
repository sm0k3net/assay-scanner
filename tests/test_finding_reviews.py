"""Finding evidence view and append-only review decisions (prompt 01 section 4)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import db
from app.core import evidence
from app.main import app

API_KEY = "test-only-key"


def _client() -> TestClient:
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _seed(client, *, with_evidence: bool = True) -> tuple[str, str, str]:
    project_id = client.post("/api/projects", json={"name": "Reviews"}).json()["id"]
    asset_id = db.uid("ast_")
    now = db.now()
    db.insert("assets", {"id": asset_id, "project_id": project_id, "host": "10.6.6.6",
                         "ip": "10.6.6.6", "hostname": "db1", "os_family": "linux",
                         "os_name": "Debian", "os_version": "12", "os_accuracy": 90,
                         "owner": "", "criticality": "high", "exposure": "internal",
                         "source": "test", "tags": "[]", "first_seen": now,
                         "last_seen": now, "created_at": now, "updated_at": now})
    finding_id = db.uid("fnd_")
    db.insert("findings", {
        "id": finding_id, "scan_id": "scn_review", "project_id": project_id,
        "target": "10.6.6.6", "host": "10.6.6.6", "tool": "linux_audit",
        "phase": "enumeration", "template_id": "SSH-1", "name": "[SSH-1] SSH root login is disabled",
        "severity": "high", "status": "open", "fingerprint": "linux_audit:10.6.6.6:SSH-1",
        "created_at": now, "asset_id": asset_id,
    })
    if with_evidence:
        authorization = evidence.create_authorization(
            project_id, purpose="review test", approver="ciso", hosts=["10.6.6.6"])
        assessment, _ = evidence.open_assessment(
            project_id, authorization_id=authorization["id"], provider="assay-agent",
            external_ref="scn_review", declared_scope=["10.6.6.6"],
            authentication="attested", privilege="sufficient", attestation_source="internal")
        artifact, _ = evidence.deposit_artifact(assessment["id"], sha256="7" * 64)
        observation = evidence.record_observation(
            artifact["id"], asset_id=asset_id, component="SSH-1", domain="ssh",
            fact={"expected": "no", "actual": "yes"})
        evidence.record_evaluation(observation["id"], result="fail",
                                   policy_revision="assay-linux-baseline/1",
                                   rationale="PermitRootLogin yes")
        evidence.ensure_issue(project_id, asset_identity="10.6.6.6", control="SSH-1",
                              title="SSH root login is disabled", severity="high")
    return project_id, finding_id, asset_id


def test_evidence_view_links_observation_evaluation_and_issue():
    with _client() as client:
        project_id, finding_id, _ = _seed(client)
        body = client.get(f"/api/findings/{finding_id}/evidence").json()
        assert body["evidence_state"] == "linked"
        assert len(body["observations"]) == 1
        assert body["observations"][0]["component"] == "SSH-1"
        assert len(body["evaluations"]) == 1
        assert body["evaluations"][0]["result"] == "fail"
        assert body["issue"] is not None and body["issue"]["severity"] == "high"
        assert body["reviews"] == []


def test_evidence_view_for_a_finding_without_supporting_observation():
    with _client() as client:
        _, finding_id, _ = _seed(client, with_evidence=False)
        body = client.get(f"/api/findings/{finding_id}/evidence").json()
        assert body["evidence_state"] == "no_linked_observation"
        assert body["observations"] == []


def test_review_appends_and_updates_lifecycle():
    with _client() as client:
        project_id, finding_id, _ = _seed(client)

        manual = client.post(f"/api/findings/{finding_id}/reviews",
                             json={"decision": "manual", "rationale": "needs a second look",
                                   "actor": "anna"})
        assert manual.status_code == 201, manual.text
        assert manual.json()["status_after"] == "open"

        applied = client.post(f"/api/findings/{finding_id}/reviews",
                              json={"decision": "verified_fixed",
                                    "rationale": "sshd_config changed and re-tested",
                                    "actor": "boris", "expected_status": "open"})
        assert applied.status_code == 201, applied.text
        assert applied.json()["status_before"] == "open"
        assert applied.json()["status_after"] == "verified_fixed"

        current = db.query_one("SELECT status FROM findings WHERE id = ?", (finding_id,))
        assert current["status"] == "verified_fixed"

        history = client.get(f"/api/findings/{finding_id}/evidence").json()["reviews"]
        assert [row["decision"] for row in history] == ["verified_fixed", "manual"]


def test_review_rejects_stale_expected_status():
    with _client() as client:
        _, finding_id, _ = _seed(client)
        client.post(f"/api/findings/{finding_id}/reviews",
                    json={"decision": "verified_fixed", "rationale": "fixed"})
        stale = client.post(f"/api/findings/{finding_id}/reviews",
                            json={"decision": "triaged", "rationale": "late",
                                  "expected_status": "open"})
        assert stale.status_code == 409
        assert "finding changed" in stale.text


def test_review_on_unknown_finding_is_404():
    with _client() as client:
        assert client.post("/api/findings/fnd_missing/reviews",
                           json={"decision": "manual"}).status_code == 404
        assert client.get("/api/findings/fnd_missing/evidence").status_code == 404
