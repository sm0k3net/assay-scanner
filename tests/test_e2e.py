"""End-to-end scan test against the local vulnerable lab.

Skipped by default; enable with ``AEGIS_E2E=1``. Normal `pytest` stays fast.

    ./scripts/dev_lab.sh                 # optional: the test starts the lab if needed
    AEGIS_E2E=1 .venv/bin/pytest tests/test_e2e.py -q

The test drives the real FastAPI app (lifespan + scan worker + tool adapters),
runs nmap/ffuf/sqlmap through the configured executor against
http://127.0.0.1:9090/, then asserts normalized findings and generated reports.
It only ever touches 127.0.0.1.
"""
from __future__ import annotations

import csv
import html as html_lib
import io
import os
import time

import pytest
from fastapi.testclient import TestClient

from app.main import app
from tests.helpers import ensure_lab, env_flag

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(
        not env_flag("AEGIS_E2E"),
        reason="set AEGIS_E2E=1 to run the real end-to-end scan",
    ),
]

TERMINAL = {"completed", "failed", "cancelled", "partial"}
TOOLS = ["nmap", "ffuf", "sqlmap"]


def _finding_text(finding: dict) -> str:
    return " ".join(str(finding.get(key) or "") for key in
                    ("name", "description", "evidence", "template_id")).lower()


def test_e2e_scan_findings_and_reports():
    started_at = time.monotonic()
    with ensure_lab(9090) as (lab_url, _started_here):
        with TestClient(app, headers={"X-API-Key": "test-only-key"}) as client:
            project = client.post("/api/projects", json={
                "name": f"E2E pytest {os.getpid()}-{int(time.time())}",
                "client": "Aegis QA", "description": "pytest e2e",
                "tags": ["e2e"],
            })
            assert project.status_code == 201, project.text
            project_id = project.json()["id"]
            scan_id = ""
            try:
                # Root for content discovery + a query-bearing endpoint with a
                # confirmed injection point for sqlmap.
                target = client.post(f"/api/projects/{project_id}/targets", json={
                    "values": [lab_url, f"{lab_url.rstrip('/')}/item?id=1"],
                    "label": "lab",
                })
                assert target.status_code == 201, target.text
                target_ids = [item["id"] for item in target.json()["items"]]
                assert target_ids

                # Authorization is mandatory.
                blocked = client.post("/api/scans", json={
                    "project_id": project_id, "profile": "custom",
                    "target_ids": target_ids, "tools": ["nmap"],
                    "authorization": {"confirmed": False},
                })
                assert blocked.status_code == 400, blocked.text

                created = client.post("/api/scans", json={
                    "project_id": project_id,
                    "name": "pytest e2e scan",
                    "profile": "custom",
                    "target_ids": target_ids,
                    "tools": TOOLS,
                    "options": {"ports": "9090", "tool_timeout": 180,
                                "scan_timeout": 240},
                    "authorization": {"confirmed": True,
                                      "note": "pytest e2e against local lab only"},
                })
                assert created.status_code == 201, created.text
                scan_id = created.json()["id"]

                deadline = time.monotonic() + 240
                progress = {}
                while time.monotonic() < deadline:
                    resp = client.get(f"/api/scans/{scan_id}/progress")
                    assert resp.status_code == 200, resp.text
                    progress = resp.json()
                    if progress.get("status") in TERMINAL:
                        break
                    time.sleep(1)
                assert progress.get("status") in TERMINAL, f"scan did not finish: {progress}"
                assert progress["status"] == "completed", progress

                scan = client.get(f"/api/scans/{scan_id}").json()
                assert scan["status"] == "completed"
                assert scan["stats"]["tools_run"] == len(TOOLS), scan["stats"]
                assert scan["stats"]["tools_failed"] == 0, scan["stats"]

                findings = client.get(f"/api/scans/{scan_id}/findings").json()["items"]
                assert findings, "scan produced no findings"
                tools_seen = {finding["tool"] for finding in findings}
                assert "ffuf" in tools_seen, tools_seen
                assert "sqlmap" in tools_seen, tools_seen

                ffuf_text = " ".join(_finding_text(f) for f in findings
                                     if f["tool"] == "ffuf")
                assert ".git/config" in ffuf_text, ffuf_text[:500]
                assert "backup.zip" in ffuf_text, ffuf_text[:500]

                sqlmap = [f for f in findings if f["tool"] == "sqlmap"
                          and "sql injection" in f["name"].lower()]
                assert sqlmap, "sqlmap did not report SQL injection"
                assert "q" in _finding_text(sqlmap[0]) or "/search" in _finding_text(sqlmap[0]), \
                    sqlmap[0].get("evidence", "")[:500]

                reports = client.get(f"/api/scans/{scan_id}/reports").json()["items"]
                by_format = {report["format"]: report for report in reports}
                assert "html" in by_format and "csv" in by_format, by_format.keys()

                html = client.get(f"/api/reports/{by_format['html']['id']}/download")
                assert html.status_code == 200
                assert "text/html" in html.headers.get("content-type", "")
                html_text = html.text
                assert len(html_text) > 2000
                plain_html = html_lib.unescape(html_text)
                for finding in findings:
                    assert finding["name"] in plain_html, finding["name"]

                csv_resp = client.get(f"/api/reports/{by_format['csv']['id']}/download")
                assert csv_resp.status_code == 200
                assert "text/csv" in csv_resp.headers.get("content-type", "")
                rows = list(csv.reader(io.StringIO(
                    csv_resp.content.decode("utf-8-sig"))))
                assert len(rows) == len(findings) + 1, (len(rows), len(findings))
                assert rows[0][:4] == ["id", "severity", "confidence", "cvss"]

                # Finding triage must persist.
                first = findings[0]
                patched = client.patch(f"/api/findings/{first['id']}",
                                       json={"status": "triaged", "ticket_ref": "E2E-1"})
                assert patched.status_code == 200, patched.text
                assert patched.json()["status"] == "triaged"
                confirmed = client.get(
                    f"/api/scans/{scan_id}/findings?status=triaged").json()["items"]
                assert first["id"] in {item["id"] for item in confirmed}

                assert time.monotonic() - started_at < 300, "e2e scan exceeded 5 minutes"
            finally:
                if scan_id:
                    state = client.get(f"/api/scans/{scan_id}/progress")
                    if state.status_code == 200 and \
                            state.json().get("status") in {"queued", "running"}:
                        client.post(f"/api/scans/{scan_id}/cancel")
                        for _ in range(15):
                            if client.get(f"/api/scans/{scan_id}/progress").json()[
                                    "status"] not in {"queued", "running"}:
                                break
                            time.sleep(1)
                client.delete(f"/api/projects/{project_id}")
                assert client.get(f"/api/projects/{project_id}").status_code == 404
