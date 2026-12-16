"""Offline Microsoft Defender contract and pipeline tests."""
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from app import db
from app.core import pipeline, scanning
from app.core.tools import azure_audit as azure
from app.main import app


def row(name, **props):
    return {"name": name, "properties": props}


@pytest.fixture
def project(monkeypatch):
    monkeypatch.setattr(scanning.manager, "submit", lambda sid: None)
    with TestClient(app, headers={"X-API-Key": "test-only-key"}) as client:
        pid = client.post("/api/projects", json={"name": db.uid("Azure")}).json()["id"]
        data = dict(name="Defender", username=str(uuid4()), target=str(uuid4()),
                    passphrase=str(uuid4()), secret="fixture-only", auth_type="azure")
        path = f"/api/projects/{pid}/credentials"
        assert client.post(path, json=dict(data, target="not a UUID")).status_code == 400
        response = client.post(path, json=data)
        assert response.status_code == 201
        assert data["secret"] not in response.text and data["passphrase"] not in response.text
        credential = response.json()
        assert credential["protocol"] == "azure"
        args = dict(project_id=pid, scan_type="cloud", tools=["azure_audit"], profile="custom",
                    credential_ids=[credential["id"]], authorization={"confirmed": True})
        yield client, args, data


def test_scope_and_mixed_credentials(project):
    client, args, _ = project
    for override in ({"credential_ids": []}, {"tools": ["aws_audit", "azure_audit"]},
                     {"target_ids": ["irrelevant"]}, {"tools": ["aws_audit"]}):
        assert client.post("/api/scans", json={**args, **override}).status_code == 400
    response = client.patch("/api/credentials/" + args["credential_ids"][0], json={"target": str(uuid4())})
    assert response.status_code == 400


@pytest.mark.parametrize("mode", ["normal", "denied", "escape", "unassigned", "manual", "incomplete", "empty"])
def test_defender_audit(project, monkeypatch, mode):
    client, args, data = project
    response = client.post("/api/scans", json=args)
    assert response.status_code == 201, response.text
    scan = response.json()
    assert scan["targets"][0]["value"] == "azure:" + data["target"]
    monkeypatch.setattr(pipeline, "_probe_web_urls", lambda *_: pytest.fail("cloud web probe"))
    seen = []

    def respond(req):
        seen.append(req.url.host)
        if req.url.host == "login.microsoftonline.com":
            assert req.method == "POST" and data["passphrase"] in req.url.path
            return httpx.Response(200, json={"access_token": "fixture-token"})
        assert req.url.host == "management.azure.com"
        assert req.method == "GET" and data["target"] in req.url.path
        assert req.headers["authorization"] == "Bearer fixture-token"
        if req.url.path.endswith("Standards"):
            if mode == "denied":
                return httpx.Response(403, text="fixture-token")
            if mode == "escape":
                return httpx.Response(200, json={"value": [], "nextLink": "https://example.test/read"})
            if "page" not in req.url.params:
                return httpx.Response(200, json={"value": [row("MCSB")], "nextLink": str(req.url) + "&page=2"})
            records = [] if mode == "unassigned" else [row("CIS-Azure-Foundations-v2.1.0")]
        elif req.url.path.endswith("Controls"):
            records = [row("1.1", state="Failed", failedAssessments=1, description="Policy review"),
                       row("2.1", state="Passed", passedAssessments=1)]
            if mode == "manual":
                records.append(row("3.1", state="Unsupported"))
        else:
            failed = "/1.1/" in req.url.path
            if not failed and mode == "incomplete":
                return httpx.Response(403, text="fixture-token")
            if not failed and mode == "empty":
                return httpx.Response(200, json={"value": []})
            records = [row("policy", state="Failed" if failed else "Passed", failedResources=int(failed))]
        return httpx.Response(200, json={"value": records})

    real = httpx.Client
    monkeypatch.setattr(azure.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(respond), **kw))
    pipeline.execute_scan(scan["id"])
    result = scanning.get_scan(scan["id"])
    assert seen and "fixture-token" not in str(result) and data["secret"] not in str(result)
    step = next(s for s in result["steps"] if s["tool"] == "azure_audit")
    summary = step["summary"]
    if mode in {"incomplete", "empty"}:
        assert step["status"] == summary["coverage"] == "partial"
        assert summary["pass"] == 0 and summary["unknown"] == 1
        assert summary["fail"] == result["finding_count"] == 1
        assert summary["limitations"]
    elif mode in {"normal", "manual"}:
        from app.core import reports
        context = reports._load_context(scan["id"], "preview", db.now())
        report = reports._render_html(context)
        assert "Azure CIS evidence" in report and "Policy review" in report
        assert data["secret"] not in report and "fixture-token" not in report
        assert summary["pass"] == summary["fail"] == result["finding_count"] == 1, summary
        assert summary["evidence"]["observations"] == summary["rules"]
        assert summary["manual"] == int(mode == "manual")
        assert step["status"] == ("partial" if mode == "manual" else "completed")
    else:
        assert step["status"] == "failed"
        assert result["finding_count"] == 0 and summary["coverage"] == "none"
