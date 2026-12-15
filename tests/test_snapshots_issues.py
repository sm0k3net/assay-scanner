"""Report snapshots and issue workflow endpoints.

Covers prompt 01 sections 4 (immutable report snapshot, issue workflow) and 7
(stable issue identity surfaced to operators).
"""
from __future__ import annotations

import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from app import db
from app.core import evidence
from app.main import app

API_KEY = "test-only-key"


def _client() -> TestClient:
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _seed_project(client) -> tuple[str, str]:
    """Project with one assessment, one observation and one evaluated failure."""
    project_id = client.post("/api/projects", json={"name": "Snapshots"}).json()["id"]
    auth = client.post(f"/api/projects/{project_id}/authorizations", json={
        "purpose": "snapshot test", "approver": "ciso", "hosts": ["10.4.4.4"],
        "effective_to": "2030-01-01T00:00:00Z"}).json()
    receipt = {
        "provider": "openscap", "external_ref": "run-snapshot-1",
        "authorization_id": auth["id"], "declared_scope": ["10.4.4.4"],
        "authentication": "unverified", "privilege": "limited",
        "coverage": {"packages": "complete"},
        "artifact": {"sha256": "a" * 64, "content_type": "application/xml", "size": 10},
        "observations": [{"asset_id": "", "component": "SSH-1", "domain": "ssh",
                          "fact": {"expected": "no", "actual": "yes"}}],
        "evaluations": [{"observation_index": 0, "result": "fail",
                         "policy_revision": "cis-1.0", "rationale": "root login enabled"}],
    }
    assert client.post(f"/api/projects/{project_id}/evidence/commit",
                       json=receipt).status_code == 201
    issue = evidence.ensure_issue(project_id, asset_identity="10.4.4.4",
                                  control="SSH-1", title="SSH root login is disabled",
                                  severity="high",
                                  aliases=[("cis-linux:SSH-1", "cis-linux")])
    return project_id, issue["id"]


# ------------------------------------------------------------------- snapshots

def test_snapshot_is_reproducible_and_scoped():
    with _client() as client:
        project_id, _ = _seed_project(client)
        created = client.post(f"/api/projects/{project_id}/report-snapshots",
                              json={"audience": "technical", "filters": {"severity": "high"}})
        assert created.status_code == 201, created.text
        snapshot = created.json()
        assert snapshot["template_revision"] == evidence.TEMPLATE_REVISION
        assert len(snapshot["evidence_digest"]) == 64

        download = client.get(
            f"/api/projects/{project_id}/report-snapshots/{snapshot['id']}/download")
        assert download.status_code == 200
        body = download.content
        assert hashlib.sha256(body).hexdigest() == snapshot["sha256"]
        assert b"Technical assessment" in body and b"SSH-1" in body

        # Re-rendering the frozen payload must reproduce the downloaded bytes
        # exactly: that is what makes the snapshot reproducible after the DB moves on.
        row = evidence.get_report_snapshot(project_id, snapshot["id"])
        payload = json.loads(row["payload"])
        assert evidence.render_snapshot_html(payload).encode("utf-8") == body

        listed = client.get(f"/api/projects/{project_id}/report-snapshots").json()
        assert listed["total"] == 1 and listed["items"][0]["id"] == snapshot["id"]


def test_snapshot_survives_new_evidence_without_changing():
    with _client() as client:
        project_id, _ = _seed_project(client)
        first = client.post(f"/api/projects/{project_id}/report-snapshots",
                            json={"audience": "executive"}).json()
        before = client.get(
            f"/api/projects/{project_id}/report-snapshots/{first['id']}/download").content

        # New evidence arrives after the freeze.
        auth = client.post(f"/api/projects/{project_id}/authorizations", json={
            "purpose": "second run", "approver": "ciso", "hosts": ["10.4.4.5"],
            "effective_to": "2030-01-01T00:00:00Z"}).json()
        client.post(f"/api/projects/{project_id}/evidence/commit", json={
            "provider": "openscap", "external_ref": "run-snapshot-2",
            "authorization_id": auth["id"], "declared_scope": ["10.4.4.5"],
            "artifact": {"sha256": "b" * 64, "size": 1},
            "observations": [{"component": "KRN-1", "domain": "kernel",
                              "fact": {"actual": 2}}],
            "evaluations": [{"observation_index": 0, "result": "pass"}]})

        after = client.get(
            f"/api/projects/{project_id}/report-snapshots/{first['id']}/download").content
        assert before == after

        second = client.post(f"/api/projects/{project_id}/report-snapshots",
                             json={"audience": "executive"}).json()
        assert second["evidence_digest"] != first["evidence_digest"]


def test_snapshot_is_project_scoped():
    with _client() as client:
        project_a, _ = _seed_project(client)
        project_b = client.post("/api/projects", json={"name": "Other"}).json()["id"]
        snapshot = client.post(f"/api/projects/{project_a}/report-snapshots",
                               json={"audience": "technical"}).json()
        response = client.get(
            f"/api/projects/{project_b}/report-snapshots/{snapshot['id']}/download")
        assert response.status_code == 404


def test_snapshot_of_an_empty_project_states_no_results():
    with _client() as client:
        project_id = client.post("/api/projects", json={"name": "Empty"}).json()["id"]
        snapshot = client.post(f"/api/projects/{project_id}/report-snapshots",
                               json={"audience": "technical"}).json()
        body = client.get(
            f"/api/projects/{project_id}/report-snapshots/{snapshot['id']}/download").text
        assert "No observations" in body
        # An empty snapshot must not claim a result distribution.
        assert "pass" not in body.lower().replace("passage", "")


# ---------------------------------------------------------------------- issues

def test_issue_listing_and_workflow():
    with _client() as client:
        project_id, issue_id = _seed_project(client)

        listed = client.get(f"/api/projects/{project_id}/issues").json()
        assert listed["total"] == 1
        issue = listed["items"][0]
        assert issue["status"] == "open" and issue["severity"] == "high"

        updated = client.patch(f"/api/projects/{project_id}/issues/{issue_id}",
                               json={"status": "assigned", "owner": "platform-team",
                                     "due_date": "2027-01-31T00:00:00Z"})
        assert updated.status_code == 200, updated.text
        assert updated.json()["status"] == "assigned"
        assert updated.json()["owner"] == "platform-team"

        filtered = client.get(f"/api/projects/{project_id}/issues",
                              params={"status": "assigned"}).json()
        assert filtered["total"] == 1
        assert client.get(f"/api/projects/{project_id}/issues",
                          params={"status": "verified_fixed"}).json()["total"] == 0


def test_issue_update_validates_and_scopes():
    with _client() as client:
        project_id, issue_id = _seed_project(client)
        other = client.post("/api/projects", json={"name": "Other"}).json()["id"]

        bad = client.patch(f"/api/projects/{project_id}/issues/{issue_id}",
                           json={"status": "done"})
        assert bad.status_code == 422

        cross = client.patch(f"/api/projects/{other}/issues/{issue_id}",
                             json={"status": "triaged"})
        assert cross.status_code == 404
