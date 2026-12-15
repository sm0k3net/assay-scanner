"""HTTP contract for the assessment-assurance endpoints (prompt 01 section 4)."""
from __future__ import annotations

import hashlib
import json

from fastapi.testclient import TestClient

from app import db
from app.main import app

API_KEY = "test-only-key"


def _client() -> TestClient:
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _project(client) -> str:
    response = client.post("/api/projects", json={"name": "Evidence API"})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _asset(project_id: str, host: str = "10.9.9.9") -> str:
    asset_id = db.uid("ast_")
    now = db.now()
    db.insert("assets", {"id": asset_id, "project_id": project_id, "host": host,
                         "ip": host, "hostname": "", "os_family": "linux", "os_name": "",
                         "os_version": "", "os_accuracy": 0, "owner": "",
                         "criticality": "medium", "exposure": "internal",
                         "source": "test", "tags": "[]", "first_seen": now,
                         "last_seen": now, "created_at": now, "updated_at": now})
    return asset_id


def _authorization(client, project_id: str) -> dict:
    response = client.post(f"/api/projects/{project_id}/authorizations", json={
        "purpose": "quarterly assessment", "approver": "ciso@example.test",
        "hosts": ["10.9.9.9"], "effective_to": "2030-01-01T00:00:00Z",
    })
    assert response.status_code == 201, response.text
    return response.json()


def _receipt(auth_id: str, digest: str, *, asset_id: str = "", external_ref: str = "run-1"):
    return {
        "provider": "openscap", "external_ref": external_ref,
        "authorization_id": auth_id, "declared_scope": ["10.9.9.9"],
        "authentication": "unverified", "privilege": "unknown",
        "coverage": {"packages": "complete", "settings": "partial"},
        "artifact": {"sha256": digest, "content_type": "application/xml", "size": 1234,
                     "schema_version": "1.0", "verification": "digest-only"},
        "observations": [{"asset_id": asset_id, "component": "openssh-server",
                          "domain": "packages", "fact": {"name": "openssh", "version": "9.6"}}],
        "evaluations": [{"observation_index": 0, "result": "fail",
                         "policy_revision": "cis-1.0", "rationale": "old version"}],
    }


def _digest(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def test_authorization_lifecycle():
    with _client() as client:
        project_id = _project(client)
        auth = _authorization(client, project_id)
        assert auth["asset_count"] == 1 and len(auth["asset_digest"]) == 64

        listed = client.get(f"/api/projects/{project_id}/authorizations").json()
        assert listed["total"] == 1 and listed["items"][0]["live"] is True

        revoked = client.post(
            f"/api/projects/{project_id}/authorizations/{auth['id']}/revoke",
            params={"reason": "engagement closed"})
        assert revoked.status_code == 200 and revoked.json()["revoked_at"]

        live_only = client.get(f"/api/projects/{project_id}/authorizations").json()
        assert live_only["total"] == 0
        everything = client.get(f"/api/projects/{project_id}/authorizations",
                                params={"include_expired": True}).json()
        assert everything["total"] == 1 and everything["items"][0]["live"] is False


def test_preview_then_commit_is_review_bound_and_idempotent():
    with _client() as client:
        project_id = _project(client)
        auth = _authorization(client, project_id)
        asset_id = _asset(project_id)
        payload = _receipt(auth["id"], "a" * 64, asset_id=asset_id)

        preview = client.post(f"/api/projects/{project_id}/evidence/preview", json=payload)
        assert preview.status_code == 200, preview.text
        body = preview.json()
        assert body["valid"] is True, body
        assert body["warnings"], "unverified authentication must be flagged"

        commit = client.post(f"/api/projects/{project_id}/evidence/commit",
                             params={"review_digest": body["review_digest"]}, json=payload)
        assert commit.status_code == 201, commit.text
        first = commit.json()
        assert first["assessment_created"] is True and first["artifact_created"] is True
        assert len(first["observation_ids"]) == 1 and len(first["evaluation_ids"]) == 1

        replay = client.post(f"/api/projects/{project_id}/evidence/commit",
                             params={"review_digest": body["review_digest"]}, json=payload)
        assert replay.status_code == 201
        assert replay.json()["assessment_id"] == first["assessment_id"]
        assert replay.json()["idempotent_replay"] is True

        # Exactly one assessment / artifact / observation: the replay added nothing.
        assert db.query_one("SELECT COUNT(*) AS c FROM assessments WHERE project_id = ?",
                            (project_id,))["c"] == 1
        assert db.query_one("SELECT COUNT(*) AS c FROM observations WHERE asset_id = ?",
                            (asset_id,))["c"] == 1


def test_commit_rejects_changed_receipt_after_review():
    with _client() as client:
        project_id = _project(client)
        auth = _authorization(client, project_id)
        asset_id = _asset(project_id)
        payload = _receipt(auth["id"], "b" * 64, asset_id=asset_id)
        preview = client.post(f"/api/projects/{project_id}/evidence/preview", json=payload).json()

        tampered = dict(payload, coverage={"packages": "partial"})
        response = client.post(f"/api/projects/{project_id}/evidence/commit",
                               params={"review_digest": preview["review_digest"]}, json=tampered)
        assert response.status_code == 409, response.text
        assert "preview again" in response.text


def test_self_attested_authentication_is_rejected_at_the_schema():
    """Q01: the request model has no `attested` value to send."""
    with _client() as client:
        project_id = _project(client)
        auth = _authorization(client, project_id)
        payload = _receipt(auth["id"], "c" * 64)
        payload["authentication"] = "attested"
        response = client.post(f"/api/projects/{project_id}/evidence/preview", json=payload)
        assert response.status_code == 422


def test_cross_project_asset_and_authorization_are_refused():
    with _client() as client:
        project_a = _project(client)
        project_b = _project(client)
        auth_a = _authorization(client, project_a)
        foreign_asset = _asset(project_b, "10.8.8.8")

        payload = _receipt(auth_a["id"], "d" * 64, asset_id=foreign_asset)
        preview = client.post(f"/api/projects/{project_a}/evidence/preview", json=payload).json()
        assert preview["valid"] is False
        assert any("not in this project" in error for error in preview["errors"])

        # Authorization from another project is simply not found.
        other = _receipt("aut_from_elsewhere", "e" * 64)
        response = client.post(f"/api/projects/{project_a}/evidence/commit", json=other)
        assert response.status_code in {404, 422}
        assert "authorization not found" in response.text


def test_conflicting_bytes_for_one_reference_are_a_conflict():
    with _client() as client:
        project_id = _project(client)
        auth = _authorization(client, project_id)
        first = _receipt(auth["id"], "1" * 64)
        assert client.post(f"/api/projects/{project_id}/evidence/commit",
                           json=first).status_code == 201
        conflicting = _receipt(auth["id"], "2" * 64)
        response = client.post(f"/api/projects/{project_id}/evidence/commit", json=conflicting)
        assert response.status_code == 409, response.text
        assert "different evidence" in response.text


def test_coverage_and_asset_evaluations_are_exposed():
    with _client() as client:
        project_id = _project(client)
        auth = _authorization(client, project_id)
        asset_id = _asset(project_id)
        payload = _receipt(auth["id"], "3" * 64, asset_id=asset_id)
        assert client.post(f"/api/projects/{project_id}/evidence/commit",
                           json=payload).status_code == 201

        coverage = client.get(f"/api/projects/{project_id}/coverage").json()
        assert coverage["assets"] == {"total": 1, "with_evidence": 1}
        assert coverage["observations_by_domain"] == {"packages": 1}
        assert coverage["stale_assessments"] == 0

        evaluations = client.get(f"/api/assets/{asset_id}/evaluations").json()
        assert evaluations["total"] == 1
        item = evaluations["items"][0]
        assert item["result"] == "fail" and item["component"] == "openssh-server"
