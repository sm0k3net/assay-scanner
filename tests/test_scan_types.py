"""Scan types and cloud credentials (items 1 and 2 of the 2026-12-14 request)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import config, db
from app.core import credentials, evidence
from app.main import app

API_KEY = "test-only-key"


def _client() -> TestClient:
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _project(client, name="Scan types") -> str:
    return client.post("/api/projects", json={"name": name}).json()["id"]


def _target(client, project_id: str, value="10.5.5.5") -> str:
    response = client.post(f"/api/projects/{project_id}/targets", json={"values": [value]})
    assert response.status_code == 201, response.text
    return response.json()["items"][0]["id"]


def _scan(client, project_id, target_ids, **overrides):
    payload = {"project_id": project_id, "profile": "custom", "target_ids": target_ids,
               "authorization": {"confirmed": True, "note": "types test"}}
    payload.update(overrides)
    return client.post("/api/scans", json=payload)


# ------------------------------------------------------------------ scan types

def test_scan_types_are_declared_with_disjoint_tool_sets():
    assert set(config.SCAN_TYPES) == {"vulnerability", "infrastructure", "cloud"}
    vulnerability = set(config.SCAN_TYPES["vulnerability"]["tools"])
    infrastructure = set(config.SCAN_TYPES["infrastructure"]["tools"])
    cloud = set(config.SCAN_TYPES["cloud"]["tools"])
    assert cloud == {"aws_audit", "azure_audit"}
    # Audit tooling never leaks into the vulnerability type and vice versa.
    assert not cloud & vulnerability
    assert {"linux_audit", "windows_audit"} <= infrastructure
    assert not {"linux_audit", "windows_audit"} & vulnerability


def test_cloud_scan_defaults_to_aws_audit():
    with _client() as client:
        project_id = _project(client)
        target_id = _target(client, project_id)
        response = _scan(client, project_id, [target_id], scan_type="cloud")
        assert response.status_code == 201, response.text
        scan = response.json()
        assert scan["scan_type"] == "cloud"
        assert scan["enabled_tools"] == ["aws_audit"]


def test_infrastructure_scan_defaults_to_host_audit_tools():
    with _client() as client:
        project_id = _project(client)
        target_id = _target(client, project_id)
        response = _scan(client, project_id, [target_id], scan_type="infrastructure")
        assert response.status_code == 201, response.text
        tools = set(response.json()["enabled_tools"])
        assert {"nmap", "linux_audit", "windows_audit", "ssh_inventory"} <= tools
        assert "nuclei" not in tools


def test_tools_outside_the_scan_type_are_refused():
    with _client() as client:
        project_id = _project(client)
        target_id = _target(client, project_id)

        cloud_with_nmap = _scan(client, project_id, [target_id], scan_type="cloud",
                                tools=["aws_audit", "nmap"])
        assert cloud_with_nmap.status_code == 400
        assert "outside the 'cloud' scan type" in cloud_with_nmap.text

        infra_with_nuclei = _scan(client, project_id, [target_id],
                                  scan_type="infrastructure", tools=["nuclei"])
        assert infra_with_nuclei.status_code == 400

        vuln_with_audit = _scan(client, project_id, [target_id],
                                scan_type="vulnerability", tools=["linux_audit"])
        assert vuln_with_audit.status_code == 400


def test_scan_type_is_persisted_and_listed():
    with _client() as client:
        project_id = _project(client)
        target_id = _target(client, project_id)
        scan = _scan(client, project_id, [target_id], scan_type="infrastructure").json()
        listed = client.get("/api/scans", params={"project_id": project_id}).json()["items"]
        assert listed[0]["scan_type"] == "infrastructure"
        assert client.get(f"/api/scans/{scan['id']}").json()["scan_type"] == "infrastructure"


# ----------------------------------------------------------- AWS credentials

def test_aws_credential_is_stored_encrypted_and_never_returned():
    with _client() as client:
        project_id = _project(client, "Cloud credentials")
        created = client.post(f"/api/projects/{project_id}/credentials", json={
            "name": "AWS audit role", "username": "AKIAEXAMPLEKEYID",
            "auth_type": "aws", "secret": "super-secret-key",
            "passphrase": "session-token-value", "target": "eu-central-1",
            "port": 443})
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["auth_type"] == "aws" and body["protocol"] == "aws"
        assert body["has_secret"] is True and body["has_passphrase"] is True
        blob = str(body)
        assert "super-secret-key" not in blob and "session-token-value" not in blob

        row = db.query_one("SELECT * FROM credentials WHERE id = ?", (body["id"],))
        assert "super-secret-key" not in row["secret_enc"]
        assert row["target"] == "eu-central-1"

        resolved = credentials.get_scan_credential(project_id, body["id"])
        assert resolved["username"] == "AKIAEXAMPLEKEYID"
        assert resolved["secret"] == "super-secret-key"
        assert resolved["passphrase"] == "session-token-value"


def test_aws_credential_requires_a_secret():
    with _client() as client:
        project_id = _project(client, "Cloud credentials")
        response = client.post(f"/api/projects/{project_id}/credentials", json={
            "name": "broken", "username": "AKIA", "auth_type": "aws"})
        assert response.status_code == 400
        assert "secret is required" in response.text


def test_cloud_scan_binds_the_aws_credential():
    with _client() as client:
        project_id = _project(client, "Cloud binding")
        target_id = _target(client, project_id)
        credential = client.post(f"/api/projects/{project_id}/credentials", json={
            "name": "AWS", "username": "AKIAEXAMPLEKEYID", "auth_type": "aws",
            "secret": "super-secret-key", "target": "eu-central-1"}).json()
        response = _scan(client, project_id, [target_id], scan_type="cloud",
                         options={"credential_id": credential["id"], "tool_timeout": 60})
        assert response.status_code == 201, response.text
        scan_id = response.json()["id"]
        stored = db.query_one("SELECT options FROM scans WHERE id = ?", (scan_id,))
        assert credential["id"] in stored["options"]
        # The decrypted secret must never reach the persisted scan options.
        assert "super-secret-key" not in stored["options"]


def test_credential_from_another_project_is_refused():
    with _client() as client:
        owner = _project(client, "Owner")
        other = _project(client, "Other")
        credential = client.post(f"/api/projects/{owner}/credentials", json={
            "name": "AWS", "username": "AKIA", "auth_type": "aws",
            "secret": "s3cret"}).json()
        target_id = _target(client, other)
        response = _scan(client, other, [target_id], scan_type="cloud",
                         options={"credential_id": credential["id"]})
        assert response.status_code == 400
        assert "credential" in response.text.lower()


# ------------------------------------------------- credential routing and editing

def test_select_credential_respects_transport():
    from app.core.credentials import select_credential

    ssh = {"auth_type": "password", "target": "10.0.0.1", "id": "crd_ssh"}
    windows = {"auth_type": "windows", "target": "10.0.0.2", "id": "crd_win"}
    aws = {"auth_type": "aws", "target": "eu-central-1", "id": "crd_aws"}
    pool = [ssh, windows, aws]

    assert select_credential(pool, "ssh")["id"] == "crd_ssh"
    assert select_credential(pool, "winrm")["id"] == "crd_win"
    assert select_credential(pool, "aws")["id"] == "crd_aws"
    # An exact target match wins over declaration order.
    assert select_credential(pool, "ssh", "10.0.0.2")["id"] == "crd_ssh"  # no ssh cred for that host
    assert select_credential([windows], "ssh") is None
    assert select_credential([], "aws") is None


def test_windows_credential_uses_the_winrm_protocol():
    with _client() as client:
        project_id = _project(client, "Windows credentials")
        created = client.post(f"/api/projects/{project_id}/credentials", json={
            "name": "Windows host", "username": "Administrator",
            "auth_type": "windows", "secret": "win-secret",
            "target": "10.0.0.20", "port": 5985})
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["auth_type"] == "windows" and body["protocol"] == "winrm"
        assert "win-secret" not in str(body)


def test_cloud_scan_binds_aws_credential_without_forcing_ssh_inventory():
    """The original bug: selecting a credential used to add ssh_inventory, which
    is illegal for a cloud scan and blocked the run."""
    with _client() as client:
        project_id = _project(client, "Cloud fix")
        target_id = _target(client, project_id)
        credential = client.post(f"/api/projects/{project_id}/credentials", json={
            "name": "AWS", "username": "AKIAEXAMPLE", "auth_type": "aws",
            "secret": "aws-secret", "target": "us-east-1"}).json()

        response = client.post("/api/scans", json={
            "project_id": project_id, "profile": "custom", "scan_type": "cloud",
            "target_ids": [target_id], "credential_ids": [credential["id"]],
            "options": {"tool_timeout": 60},
            "authorization": {"confirmed": True, "note": "cloud fix"}})
        assert response.status_code == 201, response.text
        scan = response.json()
        assert scan["scan_type"] == "cloud"
        assert scan["enabled_tools"] == ["aws_audit"]
        assert "ssh_inventory" not in scan["enabled_tools"]
        stored = db.query_one("SELECT options FROM scans WHERE id = ?", (scan["id"],))
        assert credential["id"] in stored["options"]
        assert "aws-secret" not in stored["options"]


def test_infrastructure_scan_can_bind_both_ssh_and_windows_credentials():
    with _client() as client:
        project_id = _project(client, "Mixed infrastructure")
        target_id = _target(client, project_id)
        ssh = client.post(f"/api/projects/{project_id}/credentials", json={
            "name": "Linux", "username": "auditor", "auth_type": "password",
            "secret": "ssh-secret", "target": "10.5.5.5"}).json()
        windows = client.post(f"/api/projects/{project_id}/credentials", json={
            "name": "Windows", "username": "Administrator", "auth_type": "windows",
            "secret": "win-secret", "target": "10.5.5.6", "port": 5985}).json()

        response = client.post("/api/scans", json={
            "project_id": project_id, "profile": "custom", "scan_type": "infrastructure",
            "target_ids": [target_id], "tools": ["linux_audit", "windows_audit"],
            "credential_ids": [ssh["id"], windows["id"]],
            "authorization": {"confirmed": True, "note": "mixed"}})
        assert response.status_code == 201, response.text
        stored = db.query_one("SELECT options FROM scans WHERE id = ?",
                              (response.json()["id"],))
        assert ssh["id"] in stored["options"] and windows["id"] in stored["options"]
        assert "ssh-secret" not in stored["options"]
        assert "win-secret" not in stored["options"]


def test_credential_can_be_edited_without_revealing_or_losing_the_secret():
    with _client() as client:
        project_id = _project(client, "Editing")
        credential = client.post(f"/api/projects/{project_id}/credentials", json={
            "name": "Old name", "username": "AKIAOLD", "auth_type": "aws",
            "secret": "old-secret", "target": "eu-west-1"}).json()

        renamed = client.patch(f"/api/credentials/{credential['id']}", json={
            "name": "New name", "target": "eu-central-1"})
        assert renamed.status_code == 200, renamed.text
        body = renamed.json()
        assert body["name"] == "New name" and body["target"] == "eu-central-1"
        assert body["has_secret"] is True and "old-secret" not in str(body)

        rotated = client.patch(f"/api/credentials/{credential['id']}",
                               json={"secret": "rotated-secret"})
        assert rotated.status_code == 200
        resolved = credentials.get_scan_credential(project_id, credential["id"])
        assert resolved["secret"] == "rotated-secret"
        assert resolved["username"] == "AKIAOLD"   # untouched by a secret rotation


def test_vulnerability_profiles_never_include_audit_tools():
    """Regression: standard/deep used to carry ssh_inventory/linux_audit, so a
    vulnerability scan without a credential could not be created."""
    with _client() as client:
        project_id = _project(client, "Vuln profiles")
        target_id = _target(client, project_id)
        for profile in ("quick", "standard", "deep"):
            response = _scan(client, project_id, [target_id], scan_type="vulnerability",
                             profile=profile)
            assert response.status_code == 201, (profile, response.text)
            tools = set(response.json()["enabled_tools"])
            assert not tools & {"ssh_inventory", "linux_audit", "windows_audit",
                                "linpeas", "winpeas", "aws_audit"}, (profile, tools)
