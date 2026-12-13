"""Aegis v3 tests: assets, credentials, schedules, lifecycle, delta, status.

Seeds the temporary conftest DB directly, then exercises the HTTP API through
FastAPI's TestClient. No external scanner, SSH connection or network feed is
required: scan execution is replaced by a no-op submit and intel calls are
guarded/monkeypatched.
"""
from __future__ import annotations

import json
import os
import stat
import sys
import threading
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import config, db
from app.core import credentials, delta, scanning, scheduler
from app.core.pipeline import StepLogger, _persist_findings, _run_integrations
from app.main import app

VP = "prj_vm_assets"
VP2 = "prj_vm_other"
VPD = "prj_vm_delta"
VS1 = "scn_vm_assets_1"
VS2 = "scn_vm_assets_2"
DS1 = "scn_vm_delta_1"
DS2 = "scn_vm_delta_2"
DS3 = "scn_vm_delta_3"
DS4 = "scn_vm_delta_4"

NOW = datetime.now(timezone.utc)


def _iso(days_ago: int = 0, hour: int = 12) -> str:
    day = (NOW - timedelta(days=days_ago)).date()
    return datetime.combine(day, datetime.min.time(), tzinfo=timezone.utc) \
        .replace(hour=hour).isoformat()


def _project(project_id: str, name: str) -> None:
    if db.query_one("SELECT id FROM projects WHERE id = ?", (project_id,)):
        return
    ts = _iso(30)
    db.insert("projects", {"id": project_id, "name": name, "client": "VM Test",
                           "description": "", "status": "active", "tags": "[]",
                           "created_at": ts, "updated_at": ts})


def _target(target_id: str, project_id: str, value: str) -> None:
    if db.query_one("SELECT id FROM targets WHERE id = ?", (target_id,)):
        return
    db.insert("targets", {"id": target_id, "project_id": project_id, "kind": "domain",
                          "value": value, "label": "", "tags": "[]",
                          "created_at": _iso(30)})


def _scan(scan_id: str, project_id: str, status: str, created: str,
          tools: list[str]) -> None:
    if db.query_one("SELECT id FROM scans WHERE id = ?", (scan_id,)):
        return
    db.insert("scans", {"id": scan_id, "project_id": project_id, "name": scan_id,
                        "profile": "custom", "status": status, "progress": 100,
                        "enabled_tools": db.dumps(tools), "options": db.dumps({}),
                        "stats": db.dumps({}), "error": None,
                        "authorization_note": "test", "created_at": created,
                        "started_at": created, "finished_at": created})


def _asset(asset_id: str, project_id: str, host: str, *, ip: str = "",
           os_family: str = "", os_name: str = "", os_version: str = "",
           owner: str = "", criticality: str = "medium",
           exposure: str = "external") -> None:
    if db.query_one("SELECT id FROM assets WHERE id = ?", (asset_id,)):
        return
    ts = _iso(1)
    db.insert("assets", {
        "id": asset_id, "project_id": project_id, "host": host, "ip": ip,
        "hostname": host.split(".")[0], "os_family": os_family, "os_name": os_name,
        "os_version": os_version, "os_accuracy": 95 if os_family else 0,
        "owner": owner, "criticality": criticality, "exposure": exposure,
        "source": "test", "tags": db.dumps([]), "first_seen": ts, "last_seen": ts,
        "created_at": ts, "updated_at": ts,
    })


def _service(service_id: str, asset_id: str, port: int, service: str,
             product: str = "", version: str = "") -> None:
    if db.query_one("SELECT id FROM asset_services WHERE id = ?", (service_id,)):
        return
    db.insert("asset_services", {
        "id": service_id, "asset_id": asset_id, "port": port, "protocol": "tcp",
        "service": service, "product": product, "version": version,
        "banner": f"{product} {version}".strip(), "cpe": db.dumps([]),
        "state": "open", "first_seen": _iso(1), "last_seen": _iso(1),
    })


def _finding(finding_id: str, scan_id: str, project_id: str, *, host: str,
             fingerprint: str, severity: str = "high", tool: str = "nmap",
             name: str | None = None, status: str = "open", cvss: float | None = 7.5,
             created: str | None = None, **overrides) -> None:
    if db.query_one("SELECT id FROM findings WHERE id = ?", (finding_id,)):
        return
    ts = created or _iso(1)
    row = {
        "id": finding_id, "scan_id": scan_id, "project_id": project_id,
        "target": host, "host": host, "port": 443, "service": "https",
        "tool": tool, "phase": "vulnerability-analysis", "template_id": f"{tool}-tpl",
        "name": name or finding_id, "severity": severity, "cvss": cvss,
        "cve": "", "cwe": "", "owasp": "", "description": "seed", "evidence": "seed",
        "remediation": "", "refs": db.dumps([]), "status": status,
        "fingerprint": fingerprint, "confidence": "likely", "created_at": ts,
        "owner": "", "due_date": "", "asset_id": "", "kev": 0, "epss": None,
        "risk_score": None, "cvss_vector": "", "fixed_version": "", "eol": 0,
        "first_seen": ts, "last_seen": ts, "scan_count": 1, "is_new": 1,
        "patch_status": "",
    }
    row.update(overrides)
    db.insert("findings", row)


def _seed() -> None:
    db.init_db()
    _project(VP, "VM Assets")
    _project(VP2, "VM Other")
    _project(VPD, "VM Delta")
    _target("tgt_vm_app", VP, "app.example.com")
    _target("tgt_vm_db", VP, "db.example.com")
    _target("tgt_vm_web", VP2, "web.example.com")
    _target("tgt_vm_delta", VPD, "app.example.com")

    _asset("ast_vm_app", VP, "app.example.com", ip="10.0.0.10",
           os_family="linux", os_name="Ubuntu", os_version="22.04",
           criticality="high", exposure="external")
    _asset("ast_vm_db", VP, "db.example.com", ip="10.0.0.11",
           os_family="linux", os_name="Debian", os_version="12",
           criticality="critical", exposure="internal")
    _asset("ast_vm_web", VP2, "web.example.com", ip="10.0.0.20",
           os_family="windows", os_name="Windows Server", os_version="2019",
           criticality="low", exposure="external")
    _service("svc_vm_ssh", "ast_vm_app", 22, "ssh", "OpenSSH", "8.9")
    _service("svc_vm_https", "ast_vm_app", 443, "https", "nginx", "1.24")

    _scan(VS1, VP, "completed", _iso(1), ["nmap", "nuclei"])
    _scan(VS2, VP, "completed", _iso(0), ["nmap", "nuclei"])
    _finding("fnd_vm_crit", VS1, VP, host="app.example.com",
             fingerprint="fp_vm_crit", severity="critical", tool="nmap",
             name="Unpatched OpenSSH RCE", cvss=9.8, asset_id="ast_vm_app",
             kev=1, epss=0.9, risk_score=100.0, cve="CVE-2024-0001",
             fixed_version="OpenSSH 9.6", patch_status="available",
             confidence="confirmed", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    _finding("fnd_vm_high", VS1, VP, host="app.example.com",
             fingerprint="fp_vm_high", severity="high", tool="nuclei",
             name="Reflected XSS", cvss=7.5)
    _finding("fnd_vm_fp", VS1, VP, host="app.example.com",
             fingerprint="fp_vm_fp", severity="critical", tool="nmap",
             name="False positive banner", status="false_positive",
             asset_id="ast_vm_app")
    _finding("fnd_vm_eol", VS1, VP, host="db.example.com",
             fingerprint="fp_vm_eol", severity="medium", tool="nmap",
             name="End-of-life software", asset_id="ast_vm_db", eol=1)
    _finding("fnd_vm_web", VS2, VP2, host="web.example.com",
             fingerprint="fp_vm_web", severity="high")

    # Delta project: DS1 baseline, DS2 current, DS3 partial (no never-resolve).
    _scan(DS1, VPD, "completed", "2026-01-01T10:00:00+00:00", ["nmap", "nuclei"])
    _scan(DS2, VPD, "completed", "2026-01-02T10:00:00+00:00", ["nmap", "nuclei"])
    _scan(DS3, VPD, "partial", "2026-01-03T10:00:00+00:00", ["nmap", "nuclei"])
    _scan(DS4, VPD, "queued", "2026-01-04T10:00:00+00:00", ["nmap", "nuclei"])
    db.update("scans", DS2, {"stats": db.dumps({
        "delta": {"new": 1, "recurring": 1, "resolved": 1, "untested": 1,
                  "total": 4},
        "asset_count": 2})})
    _finding("fnd_delta_a1", DS1, VPD, host="app.example.com",
             fingerprint="fp_delta_a", created="2026-01-01T10:00:00+00:00")
    _finding("fnd_delta_b1", DS1, VPD, host="app.example.com",
             fingerprint="fp_delta_b", tool="nuclei",
             created="2026-01-01T10:00:00+00:00")
    _finding("fnd_delta_c1", DS1, VPD, host="off.example.com",
             fingerprint="fp_delta_c", created="2026-01-01T10:00:00+00:00")
    _finding("fnd_delta_a2", DS2, VPD, host="app.example.com",
             fingerprint="fp_delta_a", created="2026-01-02T10:00:00+00:00",
             first_seen="2026-01-01T10:00:00+00:00", scan_count=2, is_new=0)
    _finding("fnd_delta_d2", DS2, VPD, host="app.example.com",
             fingerprint="fp_delta_d", tool="nuclei",
             created="2026-01-02T10:00:00+00:00")


@pytest.fixture(scope="module")
def client():
    _seed()
    with TestClient(app, headers={"X-API-Key": "test-only-key"}) as test_client:
        scheduler.stop_scheduler()  # no background ticks during schedule tests
        yield test_client
        scheduler.stop_scheduler()


@pytest.fixture(autouse=True)
def no_scan_execution(monkeypatch):
    """Never execute a real scan: creation stays a queued DB row."""
    monkeypatch.setattr(scanning.manager, "submit", lambda scan_id: None)


def _asset_by_host(items: list[dict], host: str) -> dict:
    return next(item for item in items if item["host"] == host)


# ------------------------------------------------------------------- assets


def test_asset_list_filters_facets_and_counts(client):
    payload = client.get("/api/assets", params={"project_id": VP}).json()
    assert payload["total"] == 2
    app_asset = _asset_by_host(payload["items"], "app.example.com")
    assert app_asset["service_count"] == 2
    # false_positive is excluded from finding_count and severity
    assert app_asset["finding_count"] == 2
    assert app_asset["severity"]["critical"] == 1
    assert app_asset["severity"]["high"] == 1
    assert app_asset["os_family"] == "linux"
    db_asset = _asset_by_host(payload["items"], "db.example.com")
    assert db_asset["finding_count"] == 1 and db_asset["criticality"] == "critical"

    facets = payload["facets"]
    assert facets["os_family"]["linux"] == 2
    assert facets["criticality"] == {"critical": 1, "high": 1, "medium": 0, "low": 0}
    assert facets["exposure"]["internal"] == 1
    assert facets["project"][VP]["count"] == 2

    def total(**params):
        return client.get("/api/assets", params={"project_id": VP, **params}).json()["total"]

    assert total(q="app.example") == 1
    assert total(os_family="linux") == 2
    assert total(os_family="windows") == 0
    assert total(criticality="critical") == 1
    assert total(exposure="internal") == 1
    page = client.get("/api/assets", params={"project_id": VP, "limit": 1,
                                             "offset": 1}).json()
    assert page["total"] == 2 and len(page["items"]) == 1
    assert page["limit"] == 1 and page["offset"] == 1


def test_asset_detail_services_findings_and_patch(client):
    detail = client.get("/api/assets/ast_vm_app").json()
    assert len(detail["services"]) == 2
    ports = sorted(item["port"] for item in detail["services"])
    assert ports == [22, 443]
    assert len(detail["findings"]) == 2
    assert all(item["status"] != "false_positive" for item in detail["findings"])

    patched = client.patch("/api/assets/ast_vm_app", json={
        "owner": "soc-team", "criticality": "critical", "exposure": "internal",
        "tags": ["pci", "prod"],
    })
    assert patched.status_code == 200, patched.text
    body = patched.json()
    assert body["owner"] == "soc-team"
    assert body["criticality"] == "critical" and body["exposure"] == "internal"
    assert body["tags"] == ["pci", "prod"]
    audit = db.query_one("SELECT * FROM audit WHERE action = 'asset.updated' "
                         "AND detail LIKE '%ast_vm_app%'")
    assert audit and "owner" in audit["detail"]

    invalid = client.patch("/api/assets/ast_vm_app", json={"criticality": "urgent"})
    assert invalid.status_code == 422
    assert client.get("/api/assets/ast_missing").status_code == 404


def test_scan_assets_endpoint(client):
    payload = client.get(f"/api/scans/{VS1}/assets").json()
    assert payload["scan_id"] == VS1 and payload["total"] == 2
    hosts = {item["host"] for item in payload["items"]}
    assert hosts == {"app.example.com", "db.example.com"}
    app_asset = _asset_by_host(payload["items"], "app.example.com")
    assert app_asset["id"] == "ast_vm_app" and app_asset["service_count"] == 2

    # A summary record without an ingested asset row is still exposed.
    db.insert("scan_steps", {
        "id": "stp_vm_assets", "scan_id": VS1, "key": "nmap", "name": "nmap",
        "phase": "enumeration", "tool": "nmap", "status": "completed",
        "summary": db.dumps({"assets": [{"host": "edge.example.com",
                                        "os_family": "linux",
                                        "services": [{"port": 80}]}]}),
        "ord": 1,
    })
    payload = client.get(f"/api/scans/{VS1}/assets").json()
    assert "edge.example.com" in {item["host"] for item in payload["items"]}
    assert client.get("/api/scans/scn_missing/assets").status_code == 404


# -------------------------------------------------------------- credentials


def test_credential_encryption_and_no_secret_leak(client):
    secret = "S3cret!passphrase"
    created = client.post(f"/api/projects/{VP}/credentials", json={
        "name": "SSH app", "username": "aegis", "auth_type": "password",
        "secret": secret, "target": "app.example.com", "port": 22,
    })
    assert created.status_code == 201, created.text
    body = created.json()
    credential_id = body["id"]
    assert body["has_secret"] is True and body["has_passphrase"] is False
    assert "secret" not in body and "secret_enc" not in body
    assert secret not in created.text

    row = db.query_one("SELECT * FROM credentials WHERE id = ?", (credential_id,))
    assert row["secret_enc"] and row["secret_enc"] != secret
    assert secret not in row["secret_enc"]
    assert credentials.decrypt(row["secret_enc"]) == secret

    key_path = config.CREDENTIAL_KEY_PATH
    assert key_path.exists()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600

    listed = client.get(f"/api/projects/{VP}/credentials").json()
    assert listed["total"] == 1
    assert secret not in json.dumps(listed)
    assert "secret_enc" not in json.dumps(listed)

    decrypted = credentials.get_scan_credential(VP, credential_id)
    assert decrypted == {"username": "aegis", "secret": secret,
                         "auth_type": "password", "passphrase": "",
                         "target": "app.example.com", "port": 22}
    with pytest.raises(ValueError):
        credentials.get_scan_credential(VP2, credential_id)

    rotated = client.patch(f"/api/credentials/{credential_id}",
                           json={"secret": "Rotated#2"})
    assert rotated.status_code == 200 and rotated.json()["has_secret"] is True
    assert credentials.get_scan_credential(VP, credential_id)["secret"] == "Rotated#2"

    audit = db.query("SELECT * FROM audit WHERE action LIKE 'credential.%'")
    assert any(item["action"] == "credential.created" for item in audit)
    assert all(secret not in (item["detail"] or "") for item in audit)
    assert all("Rotated#2" not in (item["detail"] or "") for item in audit)


def test_credential_scan_binding_and_validation(client):
    created = client.post(f"/api/projects/{VP}/credentials", json={
        "name": "SSH key", "username": "root", "auth_type": "key",
        "secret": "-----BEGIN KEY-----", "passphrase": "kp",
        "target": "app.example.com", "port": 22,
    }).json()
    credential_id = created["id"]
    assert created["has_passphrase"] is True

    scan = client.post("/api/scans", json={
        "project_id": VP, "profile": "custom", "tools": ["nmap"],
        "options": {"credential_id": credential_id},
        "authorization": {"confirmed": True, "note": "test credential binding"},
    })
    assert scan.status_code == 201, scan.text
    options = scan.json()["options"]
    assert options["credential_id"] == credential_id
    assert "_credential" not in options
    assert "-----BEGIN KEY-----" not in scan.text

    other = client.post(f"/api/projects/{VP2}/credentials", json={
        "name": "Other", "username": "x", "auth_type": "password", "secret": "x",
    }).json()
    wrong = client.post("/api/scans", json={
        "project_id": VP, "profile": "custom", "tools": ["nmap"],
        "options": {"credential_id": other["id"]},
        "authorization": {"confirmed": True, "note": "wrong project"},
    })
    assert wrong.status_code == 400
    assert "credential" in wrong.json()["detail"].lower()

    invalid = client.post(f"/api/projects/{VP}/credentials", json={
        "name": "bad", "username": "x", "auth_type": "password", "secret": ""})
    assert invalid.status_code == 400, "validation errors must not echo secrets"

    assert client.delete(f"/api/credentials/{credential_id}").json()["ok"] is True
    assert client.get(f"/api/credentials/{credential_id}").status_code == 404
    assert client.delete(f"/api/credentials/{created['id']}").status_code == 404


# ---------------------------------------------------------------- schedules


def test_schedule_lifecycle_and_fake_clock(client):
    assert client.post("/api/schedules", json={"project_id": VP, "name": "unapproved"}).status_code == 400
    created = client.post("/api/schedules", json={
        "authorization": {"confirmed": True},
        "project_id": VP, "name": "nightly assets", "profile": "custom",
        "tools": ["nmap"], "interval_hours": 2, "enabled": True,
    })
    assert created.status_code == 201, created.text
    schedule = created.json()
    schedule_id = schedule["id"]
    assert schedule["target_ids"]
    assert client.patch(f"/api/schedules/{schedule_id}", json={"profile": "deep"}).status_code == 400
    next_run = datetime.fromisoformat(schedule["next_run_at"])
    delta_h = next_run - datetime.now(timezone.utc)
    assert timedelta(hours=1, minutes=50) < delta_h <= timedelta(hours=2, minutes=5)

    listed = client.get("/api/schedules", params={"project_id": VP}).json()
    assert schedule_id in {item["id"] for item in listed["items"]}

    patched = client.patch(f"/api/schedules/{schedule_id}",
                           json={"interval_hours": 6}).json()
    assert patched["interval_hours"] == 6
    assert datetime.fromisoformat(patched["next_run_at"]) > next_run

    disabled = client.patch(f"/api/schedules/{schedule_id}",
                            json={"enabled": False}).json()
    assert disabled["enabled"] is False and disabled["next_run_at"] is None
    enabled = client.patch(f"/api/schedules/{schedule_id}",
                           json={"enabled": True}).json()
    assert enabled["enabled"] is True and enabled["next_run_at"]

    run = client.post(f"/api/schedules/{schedule_id}/run-now")
    assert run.status_code == 200, run.text
    scan_id = run.json()["last_scan_id"]
    assert scan_id and run.json()["last_run_at"]
    scan = client.get(f"/api/scans/{scan_id}").json()
    assert scan["authorization_note"] == "Scheduled: nightly assets"
    assert scan["status"] == "queued"

    duplicate = client.post(f"/api/schedules/{schedule_id}/run")
    assert duplicate.status_code == 400
    assert "queued or running" in duplicate.json()["detail"]

    # Fake clock: a due schedule creates exactly one scan, and never duplicates
    # while that scan is still queued.
    db.update("scans", scan_id, {"status": "completed"})
    db.update("schedules", schedule_id,
              {"next_run_at": "2000-01-01T00:00:00+00:00"})
    made = scheduler.process_due(now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert len(made) == 1
    first_scan = made[0]["last_scan_id"]
    assert first_scan != scan_id
    again = scheduler.process_due(now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert again == []
    assert scheduler.status()["due"] >= 0

    # Missing project disables the schedule instead of failing forever.
    orphan = client.post("/api/schedules", json={
        "authorization": {"confirmed": True},
        "project_id": VP2, "name": "orphan", "profile": "custom",
        "tools": ["nmap"], "interval_hours": 1, "enabled": True,
    }).json()
    assert client.delete(f"/api/projects/{VP2}").json()["ok"] is True
    db.update("schedules", orphan["id"],
              {"next_run_at": "2000-01-01T00:00:00+00:00", "enabled": 1})
    scheduler.process_due(now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    orphan_row = db.query_one("SELECT * FROM schedules WHERE id = ?", (orphan["id"],))
    assert orphan_row["enabled"] == 0 and orphan_row["next_run_at"] is None
    assert client.delete(f"/api/schedules/{schedule_id}").json()["ok"] is True


def test_scheduler_thread_is_singleton():
    started = scheduler.start_scheduler()
    assert started in (True, False)
    assert scheduler.start_scheduler() is False, "scheduler must not start twice"
    workers = [t for t in threading.enumerate() if t.name == "aegis-scheduler"]
    assert len(workers) <= 1
    assert scheduler.stop_scheduler() in (True, False)
    assert scheduler.is_running() is False


# ---------------------------------------------------------------- lifecycle


def test_finding_lifecycle_patch_audit_and_filters(client):
    patched = client.patch("/api/findings/fnd_vm_high", json={
        "status": "assigned", "owner": "alice", "due_date": "2027-01-31",
        "confidence": "confirmed", "ticket_ref": "SEC-1234",
    })
    assert patched.status_code == 200, patched.text
    body = patched.json()
    assert body["status"] == "assigned" and body["owner"] == "alice"
    assert body["due_date"] == "2027-01-31"
    assert body["kev"] in (0, 1) and "risk_score" in body and "first_seen" in body

    audit = db.query_one(
        "SELECT * FROM audit WHERE action = 'finding.updated' AND detail LIKE ? "
        "ORDER BY ts DESC", ("%fnd_vm_high%",))
    assert audit and "owner=alice" in audit["detail"]
    assert "due_date=2027-01-31" in audit["detail"] and "status=assigned" in audit["detail"]

    bad_date = client.patch("/api/findings/fnd_vm_high",
                            json={"due_date": "not-a-date"})
    assert bad_date.status_code == 422
    legacy = client.patch("/api/findings/fnd_vm_high",
                          json={"status": "confirmed"}).json()
    assert legacy["status"] == "triaged"

    def total(**params):
        return client.get("/api/findings",
                          params={"project_id": VP, **params}).json()["total"]

    assert total(kev=1) == 1
    assert total(eol=1) == 1
    assert total(owner="alice") == 1
    assert total(patch_status="available") == 1
    assert total(min_cvss=9) == 1
    assert total(min_epss=0.5) == 1

    risk = client.get("/api/findings", params={
        "project_id": VP, "sort": "risk", "order": "desc"}).json()["items"]
    assert risk[0]["id"] == "fnd_vm_crit" and risk[0]["risk_score"] == 100.0

    facets = client.get("/api/findings", params={"project_id": VP}).json()["facets"]
    assert facets["kev"] == {"0": 3, "1": 1}
    assert facets["eol"] == {"0": 3, "1": 1}
    assert set(facets["lifecycle"]) == set(db.LIFECYCLE_STATUSES)
    assert facets["lifecycle"]["false_positive"] == 1

    scan = client.get(f"/api/scans/{VS1}").json()
    assert scan["severity"]["critical"] == 1, "false positive excluded"
    assert scan["finding_count"] == 3


def test_csv_export_has_v3_columns(client):
    response = client.get("/api/findings/export", params={"project_id": VP})
    assert response.status_code == 200
    rows = list(__import__("csv").reader(
        __import__("io").StringIO(response.content.decode("utf-8-sig"), newline="")))
    header = rows[0]
    for column in ("owner", "due_date", "kev", "epss", "risk_score",
                   "fixed_version", "eol", "first_seen", "last_seen", "scan_count"):
        assert column in header, column
    crit = next(row for row in rows[1:] if row[header.index("id")] == "fnd_vm_crit")
    assert crit[header.index("kev")] == "1"
    assert crit[header.index("risk_score")] == "100.0"
    assert crit[header.index("fixed_version")] == "OpenSSH 9.6"
    eol = next(row for row in rows[1:] if row[header.index("id")] == "fnd_vm_eol")
    assert eol[header.index("eol")] == "1"


# -------------------------------------------------------------------- delta


def test_delta_new_recurring_resolved_untested(client):
    payload = client.get(f"/api/scans/{DS2}/delta").json()
    assert payload["baseline_scan_id"] == DS1
    assert payload["counts"] == {"new": 1, "recurring": 1, "resolved": 1,
                                 "untested": 1, "total": 4}
    assert [item["fingerprint"] for item in payload["new"]] == ["fp_delta_d"]
    assert [item["fingerprint"] for item in payload["recurring"]] == ["fp_delta_a"]
    assert [item["fingerprint"] for item in payload["resolved"]] == ["fp_delta_b"]
    assert [item["fingerprint"] for item in payload["untested"]] == ["fp_delta_c"]
    recurring = payload["recurring"][0]
    assert recurring["is_new"] == 0 and recurring["scan_count"] == 2

    # A non-completed scan cannot resolve anything: everything is untested.
    partial = client.get(f"/api/scans/{DS3}/delta").json()
    assert partial["counts"]["resolved"] == 0
    assert partial["counts"]["untested"] == 2
    assert client.get("/api/scans/scn_missing/delta").status_code == 404

    scan = client.get(f"/api/scans/{DS2}").json()
    assert scan["stats"]["delta"]["new"] == 1
    assert scan["asset_count"] == 2
    assert "delta" in scan and "asset_count" in scan


def test_persist_findings_uses_previous_completed_scan(tmp_path):
    history = delta.persist_history(VPD, DS4)["fingerprints"]
    assert history["fp_delta_a"]["scan_count"] == 2
    logger = StepLogger(tmp_path / "persist.log")
    try:
        inserted = _persist_findings(DS4, VPD, [
            {"name": "seed", "severity": "high", "host": "app.example.com",
             "tool": "nmap", "fingerprint": "fp_delta_a", "cve": "CVE-2024-9",
             "cvss": 8.8, "cvss_vector": "CVSS:3.1/AV:N", "fixed_version": "1.2.3",
             "patch_status": "available", "eol": 0, "kev": 1, "epss": 0.4},
            {"name": "brand new", "severity": "low", "host": "app.example.com",
             "tool": "nmap", "fingerprint": "fp_delta_new"},
        ], set(), logger, history)
    finally:
        logger.close()
    assert inserted == 2
    recurring = db.query_one("SELECT * FROM findings WHERE scan_id = ? AND fingerprint = ?",
                             (DS4, "fp_delta_a"))
    assert recurring["is_new"] == 0 and recurring["scan_count"] == 3
    assert recurring["first_seen"] == "2026-01-01T10:00:00+00:00"
    assert recurring["last_seen"]
    assert recurring["cvss_vector"] == "CVSS:3.1/AV:N"
    assert recurring["fixed_version"] == "1.2.3" and recurring["kev"] == 1
    assert recurring["epss"] == 0.4 and recurring["patch_status"] == "available"
    fresh = db.query_one("SELECT * FROM findings WHERE scan_id = ? AND fingerprint = ?",
                         (DS4, "fp_delta_new"))
    assert fresh["is_new"] == 1 and fresh["scan_count"] == 1


def test_integrations_are_called_guarded(monkeypatch, tmp_path):
    calls: dict = {}

    import app.core.assets as assets_module
    import app.core.intel as intel_module

    def fake_assets(project_id, scan_id, shared, summaries):
        calls["assets"] = (project_id, scan_id, shared, summaries)
        return 2

    def fake_intel(scan_id):
        calls["intel"] = scan_id
        return {"updated": 1}

    monkeypatch.setattr(assets_module, "ingest_scan_assets", fake_assets)
    monkeypatch.setattr(intel_module, "enrich_scan", fake_intel)
    logger = StepLogger(tmp_path / "integrations.log")
    try:
        result = _run_integrations(VS1, VP, {"services": []},
                                   [{"assets": [{"host": "app.example.com"}]}], logger)
    finally:
        logger.close()
    assert calls["assets"][0] == VP and calls["assets"][1] == VS1
    assert calls["intel"] == VS1
    assert result["errors"] == [] and result["assets"] == 2


# --------------------------------------------------------------- dashboard


def test_dashboard_v3_fields_exclude_false_positives(client):
    dash = client.get("/api/dashboard", params={"days": 30, "project_id": VP}).json()
    totals = dash["totals"]
    assert totals["critical"] == 1, "false positive excluded from actionable totals"
    assert totals["assets"] == 2
    assert totals["kev"] == 1 and totals["eol"] == 1 and totals["patchable"] == 1
    assert totals["verified_fixed"] == 0
    assert dash["severity"]["critical"] == 1
    assert dash["statuses"]["false_positive"] == 1
    assert len(dash["asset_trend"]) == 30
    yesterday = (NOW - timedelta(days=1)).date().isoformat()
    bucket = next(item for item in dash["asset_trend"] if item["date"] == yesterday)
    assert bucket["count"] == 2, "unique assets observed that day"
    assert dash["top_risks"] and dash["top_risks"][0]["id"] == "fnd_vm_crit"
    assert dash["top_risks"][0]["kev"] == 1 and dash["top_risks"][0]["cve"]
    assert all(item["status"] != "false_positive" for item in dash["top_risks"])
    assert any(item["host"] == "db.example.com" for item in dash["eol_assets"])
    assert dash["patch_backlog"] == 1
    assert set(dash["schedules"]) >= {"enabled", "due_soon"}
    for key in ("assets", "kev", "eol", "patchable", "verified_fixed"):
        assert key in totals


# ------------------------------------------------------------------ status


def test_status_endpoint_shape(client):
    payload = client.get("/api/status").json()
    assert payload["version"] == config.VERSION == "1.3.0"
    assert payload["uptime_s"] >= 0
    db_status = payload["db"]
    assert db_status["ok"] is True and db_status["path"]
    assert "findings" in db_status["counts"]
    assert db_status["counts"]["assets"] >= 2
    assert db_status["size_bytes"] > 0
    assert "wal_bytes" in db_status
    executor = payload["executor"]
    assert {"mode", "container", "docker", "tools_ready", "tools_total"} <= set(executor)
    assert executor["tools_total"] >= executor["tools_ready"]
    schedule = payload["scheduler"]
    assert {"enabled", "due", "next_run", "running"} <= set(schedule)
    assert {"kev", "epss"} <= set(payload["feeds"])
    assert {"present", "updated", "cves"} <= set(payload["feeds"]["kev"])
    assert payload["disk"]["free"] > 0 and payload["disk"]["total"] > 0
    assert payload["docs"] == "/api/docs"

    openapi = client.get("/api/openapi.json").json()
    assert openapi["info"]["version"] == "1.3.0"
    assert openapi["info"]["title"] == "Assay API"
    assert client.get("/api/docs").status_code == 200
    for path in ("/api/assets", "/api/schedules", "/api/status",
                 "/api/projects/{project_id}/credentials"):
        assert path in openapi["paths"]


def test_enrich_and_intel_refresh(client, monkeypatch):
    import app.core.intel as intel

    monkeypatch.setattr(intel, "enrich_scan",
                        lambda scan_id: {"scan_id": scan_id, "updated": 2})
    enriched = client.post(f"/api/scans/{VS1}/enrich")
    assert enriched.status_code == 200
    assert enriched.json()["ok"] is True

    monkeypatch.setattr(intel, "refresh_kev",
                        lambda *args, **kwargs: {"cves": 3, "updated": "now"})
    monkeypatch.setattr(intel, "enrich_findings",
                        lambda rows: [{**row, "kev": 1, "risk_score": 50.0}
                                      for row in rows])
    refresh = client.post("/api/intel/refresh")
    assert refresh.status_code == 200, refresh.text
    body = refresh.json()
    assert body["kev"]["cves"] == 3
    assert body["enriched"]["updated"] >= 1

    # Missing intel module -> 503 with an explanatory detail (guarded import).
    import app.core
    monkeypatch.setitem(sys.modules, "app.core.intel", None)
    monkeypatch.delattr(app.core, "intel", raising=False)
    for path in (f"/api/scans/{VS1}/enrich", "/api/intel/refresh"):
        response = client.post(path)
        assert response.status_code == 503
        assert "intel" in response.json()["detail"].lower()


def test_findings_summary_and_service_previews(client):
    data = client.get("/api/assets", params={"project_id": VP}).json()
    asset = _asset_by_host(data["items"], "app.example.com")
    assert [s["port"] for s in asset["service_preview"]] == [22, 443]
    for severity in ("critical", "high"):
        _finding(f"metric_{severity}", VS1, VP, host=asset["host"], severity=severity,
                 fingerprint=f"metric_{severity}", tool="metric-test",
                 due_date="2000-01-01" if severity == "high" else "")
    params = {"asset_id": asset["id"], "tool": "metric-test", "status": "open", "limit": 1}
    response = client.get("/api/findings", params=params).json()
    summary = response["summary"]
    assert len(response["items"]) == 1 and summary["total"] == 2
    assert summary["high"] == summary["critical"] == summary["overdue"] == 1
    params["deadline"] = "overdue"
    assert client.get("/api/findings", params=params).json()["total"] == 1
    csv = client.get("/api/findings/export", params=params).text
    assert "metric_high" in csv and "metric_critical" not in csv


def test_due_windows_and_sort(client):
    for label, delta in [("today", 0), ("week", 6), ("later", 7), ("unset", None)]:
        due = "" if delta is None else (datetime.now(timezone.utc) + timedelta(days=delta)).date().isoformat()
        _finding("due_" + label, VS1, VP, host="app.example.com", fingerprint="due_" + label,
                 tool="due-test", due_date=due)
    params = {"project_id": VP, "tool": "due-test", "sort": "deadline", "order": "asc"}
    result = client.get("/api/findings", params=params).json()
    assert [r["id"] for r in result["items"]] == ["due_today", "due_week", "due_later", "due_unset"]
    for key, expected in {"week": 2, "later": 1, "unset": 1}.items():
        assert result["summary"][key] == expected
        assert client.get("/api/findings", params=dict(params, deadline=key)).json()["total"] == expected
