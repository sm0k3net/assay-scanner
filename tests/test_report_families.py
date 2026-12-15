"""Four audience-specific report families from one frozen snapshot (prompt 01 §10).

Each family must be reproducible from the stored payload, must not invent a claim
the evidence does not support, and must stay safe for a client deliverable
(escaped HTML, formula-neutralized CSV).
"""
from __future__ import annotations

import csv
import hashlib
import io
import json

import pytest
from fastapi.testclient import TestClient

from app import db
from app.core import evidence
from app.main import app

API_KEY = "test-only-key"


def _client() -> TestClient:
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _seed(client, *, title="[SSH-1] SSH root login is disabled") -> str:
    project_id = client.post("/api/projects", json={"name": "Families"}).json()["id"]
    auth = client.post(f"/api/projects/{project_id}/authorizations", json={
        "purpose": "report family test", "approver": "ciso", "hosts": ["10.3.3.3"],
        "effective_to": "2030-01-01T00:00:00Z"}).json()
    receipt = {
        "provider": "openscap", "external_ref": "run-families-1",
        "authorization_id": auth["id"], "declared_scope": ["10.3.3.3"],
        "authentication": "unverified", "privilege": "limited",
        "coverage": {"configuration": "partial"},
        "artifact": {"sha256": "3" * 64, "content_type": "application/xml", "size": 10},
        "observations": [
            {"component": "SSH-1", "domain": "ssh",
             "fact": {"expected": "no", "actual": "yes"}},
            {"component": "KRN-1", "domain": "kernel",
             "fact": {"expected": 2, "actual": 2}},
        ],
        "evaluations": [
            {"observation_index": 0, "result": "fail", "policy_revision": "cis-1.0",
             "rationale": "PermitRootLogin yes"},
            {"observation_index": 1, "result": "pass", "policy_revision": "cis-1.0",
             "rationale": "randomize_va_space=2"},
        ],
    }
    assert client.post(f"/api/projects/{project_id}/evidence/commit",
                       json=receipt).status_code == 201
    issue = evidence.ensure_issue(project_id, asset_identity="10.3.3.3", control="SSH-1",
                                  title=title, severity="high")
    client.patch(f"/api/projects/{project_id}/issues/{issue['id']}",
                 json={"owner": "platform-team", "due_date": "2027-01-31T00:00:00Z"})
    return project_id


def _snapshot(client, project_id: str, audience: str) -> dict:
    response = client.post(f"/api/projects/{project_id}/report-snapshots",
                           json={"audience": audience})
    assert response.status_code == 201, response.text
    return response.json()


def _download(client, project_id: str, snapshot_id: str, fmt: str) -> bytes:
    response = client.get(
        f"/api/projects/{project_id}/report-snapshots/{snapshot_id}/download",
        params={"format": fmt})
    assert response.status_code == 200, response.text
    return response.content


def test_each_audience_produces_its_artifact_set():
    with _client() as client:
        project_id = _seed(client)
        expected = {"executive": ["html"], "technical": ["html"],
                    "compliance": ["html", "json"], "remediation": ["csv", "json"]}
        for audience, formats in expected.items():
            snapshot = _snapshot(client, project_id, audience)
            assert snapshot["formats"] == formats
            for fmt in formats:
                body = _download(client, project_id, snapshot["id"], fmt)
                assert body, f"{audience}/{fmt} was empty"
                artifact = next(a for a in snapshot["artifacts"] if a["format"] == fmt)
                assert hashlib.sha256(body).hexdigest() == artifact["sha256"]


def test_executive_review_states_conclusions_and_gaps():
    with _client() as client:
        project_id = _seed(client)
        snapshot = _snapshot(client, project_id, "executive")
        body = _download(client, project_id, snapshot["id"], "html").decode()
        assert "Executive review" in body
        assert "What needs a decision" in body
        assert "platform-team" in body          # owner surfaced
        assert "What we could not assess" in body
        # Unverified authentication must be stated, not implied as attested.
        assert "unverified" in body


def test_compliance_export_uses_percentages_and_never_claims_certification():
    with _client() as client:
        project_id = _seed(client)
        snapshot = _snapshot(client, project_id, "compliance")
        document = json.loads(_download(client, project_id, snapshot["id"], "json"))
        assert document["schema"] == "assay-compliance-evidence/1"
        domains = {row["domain"]: row for row in document["domains"]}
        assert domains["ssh"]["coverage"] == 100.0      # one assessed check
        assert domains["ssh"]["counts"]["failed"] == 1
        assert domains["kernel"]["counts"]["passed"] == 1
        assert "no certification claim" in document["limitations"]

        html = _download(client, project_id, snapshot["id"], "html").decode()
        assert "not a certification claim" in html
        assert "100.0%" in html


def test_empty_compliance_snapshot_shows_unavailable_not_100_percent():
    with _client() as client:
        project_id = client.post("/api/projects", json={"name": "Empty"}).json()["id"]
        snapshot = _snapshot(client, project_id, "compliance")
        document = json.loads(_download(client, project_id, snapshot["id"], "json"))
        assert document["domains"] == []
        html = _download(client, project_id, snapshot["id"], "html").decode()
        # No result row and no percentage; the stylesheet's width:100% is irrelevant.
        assert "No evaluated checks." in html
        assert "100.0%" not in html


def test_remediation_register_is_csv_safe_and_json_versioned():
    with _client() as client:
        # A hostile issue title must not become a spreadsheet formula.
        project_id = _seed(client, title="=HYPERLINK(\"http://evil.example\",\"x\")")
        snapshot = _snapshot(client, project_id, "remediation")

        csv_body = _download(client, project_id, snapshot["id"], "csv").decode()
        rows = list(csv.reader(io.StringIO(csv_body)))
        assert rows[0][0] == "issue_id"
        data = rows[1]
        assert data[1].startswith("'="), data[1]
        assert "platform-team" in data

        document = json.loads(_download(client, project_id, snapshot["id"], "json"))
        assert document["schema"] == "assay-remediation-register/1"
        assert document["issues"][0]["severity"] == "high"


def test_snapshot_artifacts_are_reproducible_from_the_payload():
    with _client() as client:
        project_id = _seed(client)
        for audience in ("executive", "technical", "compliance", "remediation"):
            snapshot = _snapshot(client, project_id, audience)
            row = evidence.get_report_snapshot(project_id, snapshot["id"])
            payload = json.loads(row["payload"])
            for artifact in snapshot["artifacts"]:
                renderer = evidence._RENDERERS[(audience, artifact["format"])]
                rendered = renderer(payload).encode()
                assert hashlib.sha256(rendered).hexdigest() == artifact["sha256"], (
                    f"{audience}/{artifact['format']} is not reproducible from the payload")
                stored = _download(client, project_id, snapshot["id"], artifact["format"])
                assert stored == rendered


def test_unknown_format_is_404():
    with _client() as client:
        project_id = _seed(client)
        snapshot = _snapshot(client, project_id, "executive")
        response = client.get(
            f"/api/projects/{project_id}/report-snapshots/{snapshot['id']}/download",
            params={"format": "csv"})
        assert response.status_code == 404
