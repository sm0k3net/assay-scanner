"""Verify console totals and drilldowns against synthetic rows only."""
import csv
from io import StringIO

import pytest
from fastapi.testclient import TestClient

from app import db
from app.main import app


@pytest.fixture
def workspace():
    with TestClient(app, headers={"X-API-Key": "test-only-key"}) as client:
        pid = client.post("/api/projects", json={"name": "Console QA"}).json()["id"]
        stamp = db.now()
        sid = db.uid("scan_")
        db.insert("scans", dict(id=sid, project_id=pid, name="Day one", status="partial",
                                profile="standard", created_at=stamp))
        try:
            yield client, pid, sid, stamp
        finally:
            client.delete(f"/api/projects/{pid}")


def test_findings_query_and_export(workspace):
    client, pid, sid, stamp = workspace
    for port, owner, validation in [(443, "Web Team", "validated"), (4430, "Ops", "observed")]:
        db.insert("findings", dict(id=db.uid("f_"), project_id=pid, scan_id=sid,
                                   name="100% QA_sample", host="finance.example.test", port=port,
                                   tool="example", owner=owner, validation_status=validation,
                                   created_at=stamp, cvss=8, epss=0.6, patch_status="available"))
    base = {"project_id": pid}
    query = dict(base, q='host:FINANCE port:443 owner:"Web Team" "100% QA_"', min_cvss=7,
                 validation="validated", patch_status="update_available,available", min_epss=0.5)
    result = client.get("/api/findings", params=query).json()
    assert result["total"] == 1 and result["items"][0]["port"] == 443
    export = client.get("/api/findings/export", params=query)
    rows = list(csv.DictReader(StringIO(export.content.decode("utf-8-sig"))))
    assert len(rows) == 1 and rows[0]["owner"] == "Web Team"
    assert client.get("/api/findings", params=dict(base, q="port:443")).json()["total"] == 1
    assert client.get("/api/findings", params=dict(base, q="QA%")).json()["total"] == 0
    assert client.get("/api/findings", params=dict(base, q="x " * 17)).status_code == 422
    data = client.get("/api/findings", params=dict(base, owner="Ops")).json()
    assert data["facets"]["owner"] == {"Web Team": 1, "Ops": 1}


def test_scan_activity_all_pages_and_day_filter(workspace):
    client, pid, _, stamp = workspace
    with db.get_conn() as conn:
        conn.executemany("INSERT INTO scans(id, project_id, name, profile, status, created_at) "
                         "VALUES(?,?,?,'quick','completed',?)",
                         [(db.uid(), pid, "Daily QA", stamp) for _ in range(209)])
        conn.execute("INSERT INTO scans(id,project_id,name,profile,status,created_at) "
                     "VALUES(?,?,'Historic','quick','cancelled','2020-01-01T01:00:00Z')", (db.uid(), pid))
    params = {"project_id": pid, "limit": 50, "activity": True}
    page = client.get("/api/scans", params=params).json()
    assert page["total"] == 211 and len(page["items"]) == 50
    assert page["activity"][-1] == dict(date=stamp[:10], completed=209, total=210, partial=1)
    day = client.get("/api/scans", params=dict(params, day="2020-01-01")).json()
    assert day["total"] == 1 and day["items"][0]["status"] == "cancelled"
    assert day["activity"] == page["activity"]
    profile = client.get("/api/scans", params=dict(params, q="Daily", profile="quick")).json()
    assert len(profile["activity"]) == 1 and profile["total"] == 209
    dash = client.get("/api/dashboard", params=dict(project_id=pid, days=7)).json()
    assert dash["scan_trend"][-1]["partial"] == 1 and dash["scan_trend"][-1]["total"] == 210
