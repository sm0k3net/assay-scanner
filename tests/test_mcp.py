"""MCP endpoint (/mcp): JSON-RPC 2.0 permissions, tool catalogue and tool calls."""
from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app.main import app

API_KEY = "test-only-key"


def _client(with_key: bool = True) -> TestClient:
    headers = {"X-API-Key": API_KEY} if with_key else {}
    return TestClient(app, headers=headers)


def _rpc(client, method: str, params: dict | None = None, request_id: int = 1):
    body = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        body["params"] = params
    return client.post("/mcp", json=body)


def _call(client, name: str, arguments: dict | None = None):
    response = _rpc(client, "tools/call", {"name": name, "arguments": arguments or {}})
    assert response.status_code == 200, response.text
    return response.json()["result"]


def _payload(result: dict) -> dict:
    return json.loads(result["content"][0]["text"])


# ------------------------------------------------------------------ protocol

def test_initialize_handshake():
    with _client() as client:
        response = _rpc(client, "initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"}})
        assert response.status_code == 200
        result = response.json()["result"]
        assert result["protocolVersion"] == "2025-06-18"
        assert result["serverInfo"]["name"] == "assay"
        assert "tools" in result["capabilities"]


def test_tools_list_exposes_assessment_workflow():
    with _client() as client:
        tools = _rpc(client, "tools/list").json()["result"]["tools"]
        names = {item["name"] for item in tools}
        assert {"system_status", "list_projects", "create_scan", "wait_scan",
                "list_findings", "list_issues", "get_coverage",
                "create_report_snapshot"} <= names
        entry = next(item for item in tools if item["name"] == "create_scan")
        assert entry["inputSchema"]["required"] == [
            "project_id", "scan_type", "authorization_note"]
        assert all(item.get("description") for item in tools)


def test_notification_is_accepted_without_body():
    with _client() as client:
        response = client.post("/mcp", json={"jsonrpc": "2.0",
                                             "method": "notifications/initialized"})
        assert response.status_code == 202


def test_mcp_requires_the_instance_key():
    with _client(with_key=False) as client:
        response = _rpc(client, "tools/list")
        assert response.status_code == 401


def test_unknown_method_and_tool_are_errors():
    with _client() as client:
        unknown = _rpc(client, "does/not/exist").json()
        assert unknown["error"]["code"] == -32601

        result = _call(client, "nope_not_a_tool")
        assert result["isError"] is True

        bad = client.post("/mcp", content=b"not json", headers={"content-type": "application/json"})
        assert bad.status_code == 400 and bad.json()["error"]["code"] == -32700


# --------------------------------------------------------------------- tools

def test_system_status_reports_scan_types():
    with _client() as client:
        result = _call(client, "system_status")
        assert result["isError"] is False
        payload = _payload(result)
        assert payload["version"]
        assert {"vulnerability", "infrastructure", "cloud"} <= set(payload["scan_types"])
        assert payload["tools_total"] >= 20


def test_project_target_and_scan_creation_through_mcp():
    with _client() as client:
        created = _payload(_call(client, "create_project", {"name": "MCP project"}))
        project_id = created["id"]

        added = _payload(_call(client, "add_targets", {
            "project_id": project_id, "values": ["10.0.0.1", "not a target"]}))
        assert len(added["added"]) == 1 and added["rejected"]

        targets = _payload(_call(client, "list_targets", {"project_id": project_id}))
        target_id = targets["targets"][0]["id"]

        # Missing authorization note must be refused as a tool error, not a crash.
        refused = _call(client, "create_scan", {
            "project_id": project_id, "scan_type": "cloud", "target_ids": [target_id]})
        assert refused["isError"] is True

        # A tool outside the scan type is refused by the same validation as the API.
        wrong_type = _call(client, "create_scan", {
            "project_id": project_id, "scan_type": "cloud", "target_ids": [target_id],
            "tools": ["nmap"], "authorization_note": "mcp test"})
        assert wrong_type["isError"] is True

        scan = _payload(_call(client, "create_scan", {
            "project_id": project_id, "scan_type": "cloud", "target_ids": [target_id],
            "authorization_note": "mcp test authorization",
            "options": {"tool_timeout": 30}}))
        assert scan["scan_type"] == "cloud" and scan["tools"] == ["aws_audit"]

        listed = _payload(_call(client, "list_findings", {"project_id": project_id}))
        assert "findings" in listed
        coverage = _payload(_call(client, "get_coverage", {"project_id": project_id}))
        assert "assessments" in coverage


def test_issue_and_snapshot_tools_work_on_empty_project():
    with _client() as client:
        project_id = _payload(_call(client, "create_project", {"name": "MCP empty"}))["id"]
        snapshot = _payload(_call(client, "create_report_snapshot",
                                  {"project_id": project_id, "audience": "compliance"}))
        assert snapshot["formats"] == ["html", "json"]
        assert snapshot["download_path"].endswith("download?format=")

        issues = _payload(_call(client, "list_issues", {"project_id": project_id}))
        assert issues["total"] == 0

        missing = _call(client, "update_issue", {"project_id": project_id,
                                                 "issue_id": "iss_missing"})
        assert missing["isError"] is True
