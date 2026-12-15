"""Regression tests for the deep-dive security fixes.

Each test pins one defect from DEEP-DIVE.md so it cannot come back:
  * scan logs may only be read from the scan directory (D6)
  * request bodies are capped for every mutating method (body-cap gap)
  * recovered credentials are never persisted in findings (D4)
  * adapter option coercion cannot raise out of a tool (D8)
  * the committed dev probe page is gone (D11)
"""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app import config, db
from app.core.tools.hydra import _credential_evidence, secret_marker
from app.core.tools.wapiti import _int
from app.main import app

API_KEY = "test-only-key"


def _client() -> TestClient:
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _seed_scan(scan_id: str = "scn_log_test") -> str:
    db.query("SELECT 1")  # ensures init_db() ran under the app lifespan
    project = db.query_one("SELECT id FROM projects LIMIT 1")
    if not project:
        db.insert("projects", {"id": "prj_log_test", "name": "log test",
                               "client": "", "description": "", "status": "active",
                               "tags": "[]", "created_at": db.now(), "updated_at": db.now()})
        project_id = "prj_log_test"
    else:
        project_id = project["id"]
    if not db.query_one("SELECT id FROM scans WHERE id = ?", (scan_id,)):
        db.insert("scans", {
            "id": scan_id, "project_id": project_id, "name": "log test", "profile": "custom",
            "status": "completed", "progress": 100, "enabled_tools": "[]", "options": "{}",
            "stats": "{}", "error": None, "authorization_note": "", "created_at": db.now(),
            "started_at": db.now(), "finished_at": db.now(),
        })
    return project_id


def _seed_step(scan_id: str, step_id: str, output_file: str) -> None:
    db.insert("scan_steps", {
        "id": step_id, "scan_id": scan_id, "key": "nmap", "name": "Nmap", "phase": "discovery",
        "tool": "nmap", "status": "completed", "started_at": db.now(),
        "finished_at": db.now(), "exit_code": 0, "command": "nmap", "output_file": output_file,
        "summary": "{}", "findings_count": 0, "error": "", "ord": 1,
    })


def test_log_endpoint_refuses_paths_outside_the_scan_directory():
    with _client() as client:
        scan_id = "scn_log_escape"
        _seed_scan(scan_id)
        _seed_step(scan_id, "stp_log_escape", "/etc/passwd")
        response = client.get(f"/api/scans/{scan_id}/log/stp_log_escape")
        assert response.status_code == 404, response.text
        assert "root:" not in response.text


def test_log_endpoint_refuses_relative_traversal():
    with _client() as client:
        scan_id = "scn_log_rel"
        _seed_scan(scan_id)
        _seed_step(scan_id, "stp_log_rel", "../../../../etc/hostname")
        assert client.get(f"/api/scans/{scan_id}/log/stp_log_rel").status_code == 404


def test_log_endpoint_serves_a_log_inside_the_scan_directory():
    with _client() as client:
        scan_id = "scn_log_ok"
        _seed_scan(scan_id)
        log_dir = config.SCANS_DIR / scan_id
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "01-nmap.log"
        log_file.write_text("[10:00:00] scanner started\n[10:00:01] 22/tcp open ssh\n")
        _seed_step(scan_id, "stp_log_ok", str(log_file))
        body = client.get(f"/api/scans/{scan_id}/log/stp_log_ok").json()
        assert body["content"] == ["[10:00:00] scanner started", "[10:00:01] 22/tcp open ssh"]


def test_request_body_is_capped_for_plain_json():
    """A 9 MiB JSON body to /api/projects must be refused with 413, not buffered."""
    with _client() as client:
        oversized = "x" * (9 * 1024 * 1024)
        response = client.post("/api/projects", json={"name": "big", "description": oversized})
        assert response.status_code == 413, response.status_code


def test_recovered_password_is_never_written_to_finding_evidence():
    evidence = _credential_evidence("10.0.0.9", 22, "ssh", "admin", "Sup3rSecret!",
                                    {"port": 22, "service": "ssh"})
    assert "Sup3rSecret!" not in evidence
    assert "admin" in evidence
    assert secret_marker("Sup3rSecret!") in evidence


def test_secret_marker_is_stable_and_non_reversible():
    assert secret_marker("abc") == secret_marker("abc")
    assert secret_marker("abc") != secret_marker("abd")
    assert not secret_marker("abc").startswith("abc")
    assert len(secret_marker("abc")) <= 32


def test_wapiti_int_coercion_cannot_raise():
    assert _int("abc", 2, 1, 5) == 2
    assert _int(None, 2, 1, 5) == 2
    assert _int("9", 2, 1, 5) == 5
    assert _int("0", 2, 1, 5) == 1
    assert _int(3, 2, 1, 5) == 3


def test_dev_probe_page_is_not_shipped():
    assert not (Path(__file__).parent.parent / "app" / "static" / "_probe.html").exists()
