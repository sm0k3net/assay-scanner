"""Core API tests (no external tools are executed)."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app


def _client():
    return TestClient(app, headers={"X-API-Key": "test-only-key"})


def test_health_and_meta():
    with _client() as client:
        health = client.get("/api/health")
        assert health.status_code == 200 and health.json()["status"] == "ok"
        meta = client.get("/api/system/meta").json()
        assert meta["version"] and "phases" in meta and meta["profiles"]["deep"]


def test_project_target_lifecycle():
    with _client() as client:
        created = client.post("/api/projects", json={
            "name": "API Test", "client": "Internal", "description": "unit test"
        })
        assert created.status_code == 201, created.text
        project_id = created.json()["id"]

        added = client.post(f"/api/projects/{project_id}/targets", json={
            "values": ["example.com\n10.0.0.0/30", "not a target"]})
        assert added.status_code == 201, added.text
        payload = added.json()
        assert len(payload["items"]) == 2
        assert payload["rejected"]

        detail = client.get(f"/api/projects/{project_id}").json()
        assert detail["target_count"] == 2
        assert detail["targets"][0]["kind"] in {"domain", "cidr"}

        validation = client.post(f"/api/projects/{project_id}/targets/validate", json={
            "values": ["10.0.0.1-5", "https://x.example.com/a?b=1"]}).json()
        assert validation["items"][0]["hosts_count"] == 5
        assert validation["items"][1]["kind"] == "url"

        target_id = payload["items"][0]["id"]
        assert client.delete(f"/api/targets/{target_id}").json()["ok"] is True
        assert client.delete(f"/api/projects/{project_id}").json()["ok"] is True
        assert client.get(f"/api/projects/{project_id}").status_code == 404


def test_scan_requires_authorization():
    with _client() as client:
        project = client.post("/api/projects", json={"name": "Authz Test"}).json()
        client.post(f"/api/projects/{project['id']}/targets", json={"values": ["example.com"]})
        blocked = client.post("/api/scans", json={
            "project_id": project["id"], "profile": "quick",
            "authorization": {"confirmed": False}})
        assert blocked.status_code == 400
        assert "authorization" in blocked.json()["detail"].lower()
        client.delete(f"/api/projects/{project['id']}")
