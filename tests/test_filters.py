"""API v2 filter/facet/dashboard tests (contract sections 2-3).

Seeds two projects, three scans and six findings directly into the temporary
test DB, then exercises the read APIs through FastAPI's TestClient. No external
network or tool execution is involved.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime, time, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import config, db
from app.api import findings as findings_api
from app.core import scanning
from app.main import app

P1 = "prj_filters_alpha"
P2 = "prj_filters_beta"
SCAN_A = "scn_filters_a"
SCAN_B = "scn_filters_b"
SCAN_C = "scn_filters_c"
REPORT_ID = "rep_filters_1"

TODAY = datetime.now(timezone.utc).date()


def _stamp(days_ago: int, hour: int = 12) -> str:
    day = TODAY - timedelta(days=days_ago)
    return datetime.combine(day, time(hour), tzinfo=timezone.utc).isoformat()


def _insert_project(project_id: str, name: str, tags: list[str], status: str = "active") -> None:
    if db.query_one("SELECT id FROM projects WHERE id = ?", (project_id,)):
        return
    ts = _stamp(60)
    db.insert("projects", {
        "id": project_id, "name": name, "client": "Filters Test",
        "description": f"{name} project", "status": status,
        "tags": db.dumps(tags), "created_at": ts, "updated_at": ts,
    })


def _insert_scan(scan_id: str, project_id: str, name: str, profile: str, status: str,
                 days_ago: int) -> None:
    if db.query_one("SELECT id FROM scans WHERE id = ?", (scan_id,)):
        return
    ts = _stamp(days_ago)
    db.insert("scans", {
        "id": scan_id, "project_id": project_id, "name": name, "profile": profile,
        "status": status, "progress": 100, "enabled_tools": db.dumps([]),
        "options": db.dumps({}), "stats": db.dumps({}), "error": None,
        "authorization_note": "test", "created_at": ts, "started_at": ts,
        "finished_at": ts,
    })


def _insert_finding(finding_id: str, scan_id: str, project_id: str, *, severity: str,
                    confidence: str, tool: str, host: str, name: str, status: str,
                    days_ago: int, cvss: float | None = None) -> None:
    if db.query_one("SELECT id FROM findings WHERE id = ?", (finding_id,)):
        return
    db.insert("findings", {
        "id": finding_id, "scan_id": scan_id, "project_id": project_id,
        "target": host, "host": host, "port": 443, "service": "https",
        "tool": tool, "phase": "vulnerability-analysis", "template_id": f"{tool}-tpl",
        "name": name, "severity": severity, "cvss": cvss, "cve": "", "cwe": "",
        "owasp": "", "description": f"{name} description", "evidence": "proof",
        "remediation": "fix it", "refs": db.dumps([]), "status": status,
        "fingerprint": finding_id, "confidence": confidence,
        "created_at": _stamp(days_ago),
    })


def _insert_step(step_id: str, scan_id: str, ord_: int, tool: str, summary: dict,
                 days_ago: int) -> None:
    if db.query_one("SELECT id FROM scan_steps WHERE id = ?", (step_id,)):
        return
    db.insert("scan_steps", {
        "id": step_id, "scan_id": scan_id, "key": tool, "name": tool,
        "phase": "enumeration", "tool": tool, "status": "completed",
        "started_at": _stamp(days_ago), "finished_at": _stamp(days_ago),
        "exit_code": 0, "command": "", "output_file": "",
        "summary": db.dumps(summary), "findings_count": 0, "error": "", "ord": ord_,
    })


def _seed() -> None:
    db.init_db()
    _insert_project(P1, "Alpha", ["web", "prod"])
    _insert_project(P2, "Beta", ["api"])
    _insert_scan(SCAN_A, P1, "Alpha standard scan", "standard", "completed", 1)
    _insert_scan(SCAN_B, P1, "Alpha quick scan", "quick", "failed", 10)
    _insert_scan(SCAN_C, P2, "Beta deep scan", "deep", "completed", 2)

    _insert_finding("fnd_filters_1", SCAN_A, P1, severity="critical", confidence="confirmed",
                    tool="ffuf", host="a.example.com", name="critical rce",
                    status="open", days_ago=1, cvss=9.8)
    _insert_finding("fnd_filters_2", SCAN_A, P1, severity="high", confidence="likely",
                    tool="nuclei", host="a.example.com", name="high xss",
                    status="open", days_ago=2, cvss=7.5)
    _insert_finding("fnd_filters_3", SCAN_A, P1, severity="medium", confidence="likely",
                    tool="ffuf", host="b.example.com", name="medium sqli",
                    status="confirmed", days_ago=3, cvss=5.0)
    _insert_finding("fnd_filters_4", SCAN_B, P1, severity="low", confidence="informational",
                    tool="nikto", host="b.example.com", name="low cors",
                    status="false_positive", days_ago=10)
    _insert_finding("fnd_filters_5", SCAN_B, P1, severity="info", confidence="informational",
                    tool="nikto", host="c.example.com", name="info header",
                    status="accepted", days_ago=40)
    _insert_finding("fnd_filters_6", SCAN_C, P2, severity="high", confidence="confirmed",
                    tool="nuclei", host="z.example.com", name="high beta xss",
                    status="open", days_ago=1, cvss=8.1)

    _insert_step("stp_filters_1", SCAN_A, 1, "ffuf", {
        "host": "a.example.com",
        "discovered_paths": [
            {"path": "/admin", "status": 200, "length": 123,
             "content_type": "text/html", "kind": "page"},
            {"path": "/.env", "status": 403, "length": 63,
             "content_type": "text/plain", "kind": "config"},
        ],
    }, 1)
    _insert_step("stp_filters_2", SCAN_A, 2, "ffuf", {
        "discovered_paths": [
            {"path": "/admin", "status": 200, "length": 123,
             "content_type": "text/html", "kind": "page"},
            {"path": "/backup.zip", "status": 200, "length": 4096,
             "content_type": "application/zip", "kind": "archive"},
        ],
    }, 1)

    if not db.query_one("SELECT id FROM reports WHERE id = ?", (REPORT_ID,)):
        db.insert("reports", {
            "id": REPORT_ID, "scan_id": SCAN_A, "format": "csv",
            "path": str(config.REPORTS_DIR / SCAN_A / "aegis-filters.csv"),
            "size": 1024, "created_at": _stamp(1),
        })


@pytest.fixture(scope="module")
def client():
    _seed()
    with TestClient(app, headers={"X-API-Key": "test-only-key"}) as test_client:
        yield test_client


# ------------------------------------------------------------------- findings


def test_finding_filters_and_pagination(client):
    payload = client.get("/api/findings", params={"project_id": P1}).json()
    assert payload["total"] == 5
    assert payload["limit"] == 50 and payload["offset"] == 0
    assert all(item["project_name"] == "Alpha" for item in payload["items"])
    assert all(item["scan_name"] for item in payload["items"])
    assert all(item["confidence"] in {"confirmed", "likely", "informational"}
               for item in payload["items"])

    def total(**params):
        return client.get("/api/findings", params={"project_id": P1, **params}).json()["total"]

    assert total(severity="critical") == 1
    assert total(severity="critical,high") == 2
    assert total(status="confirmed") == 1
    assert total(tool="ffuf") == 2
    assert total(confidence="informational") == 2
    assert total(confidence="confirmed,likely") == 3
    assert total(q="a.example") == 2
    assert total(date_from=(TODAY - timedelta(days=3)).isoformat()) == 3
    assert total(date_to=(TODAY - timedelta(days=10)).isoformat()) == 2
    assert total(date_from=(TODAY - timedelta(days=10)).isoformat(),
                 date_to=(TODAY - timedelta(days=2)).isoformat()) == 3

    page1 = client.get("/api/findings", params={"project_id": P1, "limit": 2,
                                                "offset": 0}).json()
    page2 = client.get("/api/findings", params={"project_id": P1, "limit": 2,
                                                "offset": 2}).json()
    ids1 = {item["id"] for item in page1["items"]}
    ids2 = {item["id"] for item in page2["items"]}
    assert len(ids1) == 2 and len(ids2) == 2 and not ids1 & ids2
    assert page1["total"] == page2["total"] == 5

    clamped = client.get("/api/findings", params={"project_id": P1, "limit": 9999}).json()
    assert clamped["limit"] == 500


def test_finding_facets_respect_other_filters(client):
    facets = client.get("/api/findings", params={"project_id": P1}).json()["facets"]
    assert facets["severity"] == {"critical": 1, "high": 1, "medium": 1,
                                  "low": 1, "info": 1}
    assert facets["status"] == {"open": 2, "triaged": 1, "assigned": 0,
                                "accepted_risk": 1, "mitigated": 0,
                                "verified_fixed": 0, "false_positive": 1}
    assert facets["lifecycle"] == facets["status"]
    assert facets["kev"] == {"0": 5, "1": 0}
    assert facets["eol"] == {"0": 5, "1": 0}
    assert facets["confidence"] == {"confirmed": 1, "likely": 2, "informational": 2}
    assert facets["tool"] == {"ffuf": 2, "nikto": 2, "nuclei": 1}
    assert facets["project"][P1] == {"id": P1, "name": "Alpha", "count": 5}
    # The project facet ignores the project filter itself (other filters apply).
    assert facets["project"][P2]["count"] == 1

    critical = client.get("/api/findings",
                          params={"project_id": P1, "severity": "critical"}).json()
    assert critical["total"] == 1
    # The severity facet ignores the severity filter itself.
    assert critical["facets"]["severity"] == {"critical": 1, "high": 1, "medium": 1,
                                              "low": 1, "info": 1}
    assert critical["facets"]["confidence"] == {"confirmed": 1, "likely": 0,
                                                "informational": 0}
    assert critical["facets"]["status"]["open"] == 1

    informational = client.get(
        "/api/findings", params={"project_id": P1, "confidence": "informational"}).json()
    assert informational["total"] == 2
    assert informational["facets"]["confidence"] == {"confirmed": 1, "likely": 2,
                                                     "informational": 2}
    assert informational["facets"]["severity"] == {"critical": 0, "high": 0, "medium": 0,
                                                   "low": 1, "info": 1}


def test_finding_sorting(client):
    def items(**params):
        return client.get("/api/findings",
                          params={"project_id": P1, **params}).json()["items"]

    by_severity = items()
    assert [item["severity"] for item in by_severity] == \
        ["critical", "high", "medium", "low", "info"]

    by_cvss = items(sort="cvss", order="desc")
    assert by_cvss[0]["cvss"] == 9.8
    assert by_cvss[-1]["cvss"] is None

    by_name = items(sort="name", order="asc")
    names = [item["name"] for item in by_name]
    assert names == sorted(names)

    for column, field in (("asset", "host"), ("tool", "tool"), ("status", "status")):
        for direction in ("asc", "desc"):
            values = [r[field].lower() for r in items(sort=column, order=direction)]
            assert values == sorted(values, reverse=direction == "desc")
    rank = {"confirmed": 3, "likely": 2, "informational": 1}
    confidence = [rank[r["confidence"]] for r in items(sort="confidence", order="desc")]
    assert confidence == sorted(confidence, reverse=True)
    oldest = items(sort="age", order="desc")
    assert oldest[0]["name"] == "info header"
    by_created = items(sort="created", order="asc")
    assert by_created[0]["name"] == "info header"
    assert by_created[-1]["name"] == "critical rce"


def test_finding_csv_export(client):
    response = client.get("/api/findings/export", params={"project_id": P1})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]
    raw = response.content
    assert raw.startswith(b"\xef\xbb\xbf"), "CSV must start with a UTF-8 BOM"
    assert b"\r\n" in raw, "CSV must use CRLF line endings"
    rows = list(csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline="")))
    assert rows[0] == findings_api.EXPORT_COLUMNS
    assert rows[0][1:3] == ["severity", "confidence"]
    assert len(rows) == 6
    confidence = rows[0].index("confidence")
    assert sorted(row[confidence] for row in rows[1:]) == \
        ["confirmed", "informational", "informational", "likely", "likely"]

    filtered = client.get("/api/findings/export",
                          params={"project_id": P1, "severity": "critical"})
    filtered_rows = list(csv.reader(
        io.StringIO(filtered.content.decode("utf-8-sig"), newline="")))
    assert len(filtered_rows) == 2


# ---------------------------------------------------------------------- scans


def test_scan_filters_and_facets(client):
    payload = client.get("/api/scans", params={"project_id": P1}).json()
    assert payload["total"] == 2
    assert {item["id"] for item in payload["items"]} == {SCAN_A, SCAN_B}
    assert all("confidence" in item for item in payload["items"])
    assert payload["facets"]["status"] == {"pending_approval": 0, "queued": 0, "running": 0, "completed": 1,
                                           "failed": 1, "partial": 0, "cancelled": 0}
    assert payload["facets"]["profile"] == {"quick": 1, "standard": 1, "deep": 0,
                                            "custom": 0}
    assert payload["facets"]["project"][P1]["count"] == 2

    completed = client.get("/api/scans", params={"project_id": P1,
                                                 "status": "completed"}).json()
    assert completed["total"] == 1
    assert completed["items"][0]["id"] == SCAN_A
    # Status facet ignores the status filter itself.
    assert completed["facets"]["status"]["failed"] == 1

    quick = client.get("/api/scans", params={"project_id": P1, "profile": "quick"}).json()
    assert [item["id"] for item in quick["items"]] == [SCAN_B]

    searched = client.get("/api/scans", params={"q": "quick"}).json()
    assert SCAN_B in {item["id"] for item in searched["items"]}

    dated = client.get("/api/scans", params={
        "project_id": P1, "date_from": (TODAY - timedelta(days=5)).isoformat()}).json()
    assert [item["id"] for item in dated["items"]] == [SCAN_A]

    page = client.get("/api/scans", params={"project_id": P1, "limit": 1,
                                            "offset": 1}).json()
    assert len(page["items"]) == 1 and page["total"] == 2


def test_scan_detail_and_discovered_paths(client):
    detail = client.get(f"/api/scans/{SCAN_A}").json()
    assert detail["confidence"] == {"confirmed": 1, "likely": 2, "informational": 0}
    assert detail["severity"]["critical"] == 1
    assert detail["steps"]

    payload = client.get(f"/api/scans/{SCAN_A}/discovered").json()
    assert payload["total"] == 3
    pairs = {(item["host"], item["path"]) for item in payload["items"]}
    assert ("a.example.com", "/admin") in pairs
    assert ("a.example.com", "/.env") in pairs
    assert ("", "/backup.zip") in pairs
    env = next(item for item in payload["items"] if item["path"] == "/.env")
    assert env["status"] == 403 and env["length"] == 63
    assert env["content_type"] == "text/plain" and env["kind"] == "config"

    # Finalize-time helpers used for `stats.discovered_paths` / `stats.confidence`.
    assert scanning.discovered_paths_count(SCAN_A) == 4
    assert scanning.confidence_counts([SCAN_A])[SCAN_A] == {
        "confirmed": 1, "likely": 2, "informational": 0}

    missing = client.get("/api/scans/scn_filters_missing/discovered")
    assert missing.status_code == 404


# ------------------------------------------------------------------ dashboard


def test_dashboard_trends_deltas_and_top_assets(client):
    dash = client.get("/api/dashboard", params={"days": 7, "project_id": P1}).json()
    assert dash["range_days"] == 7 and dash["project_id"] == P1
    totals = dash["totals"]
    assert totals["findings"] == 3
    assert totals["open"] == 2
    assert (totals["critical"], totals["high"], totals["medium"]) == (1, 1, 1)
    assert (totals["low"], totals["info"]) == (0, 0)
    assert totals["scans"] == 1
    assert totals["projects"] == 1
    assert (totals["confirmed"], totals["likely"], totals["informational"]) == (1, 2, 0)
    assert dash["severity"] == {"critical": 1, "high": 1, "medium": 1,
                                "low": 0, "info": 0}
    assert dash["confidence"] == {"confirmed": 1, "likely": 2, "informational": 0}
    assert dash["statuses"] == {"open": 2, "triaged": 1, "assigned": 0,
                                "accepted_risk": 0, "mitigated": 0,
                                "verified_fixed": 0, "false_positive": 0}
    # baseline window only held the false positive, so there is no actionable baseline.
    assert dash["deltas"]["findings_pct"] is None
    assert dash["deltas"]["scans_pct"] == 0.0
    assert dash["deltas"]["critical_pct"] is None

    expected_days = [(TODAY - timedelta(days=ago)).isoformat() for ago in range(6, -1, -1)]
    assert [day["date"] for day in dash["trend"]] == expected_days
    assert sum(day["total"] for day in dash["trend"]) == 3
    assert all({"critical", "high", "medium", "low", "info", "total"} <= set(day)
               for day in dash["trend"])
    assert [day["date"] for day in dash["scan_trend"]] == expected_days
    assert sum(day["total"] for day in dash["scan_trend"]) == 1
    assert dash["scan_trend"][5]["completed"] == 1

    assert dash["top_assets"][0] == {
        "host": "a.example.com", "findings": 2, "critical": 1, "high": 1,
        "medium": 0, "low": 0, "risk_score": 15,
    }
    assert dash["top_assets"][1]["host"] == "b.example.com"
    assert dash["tool_activity"][0]["tool"] == "ffuf"
    assert dash["tool_activity"][0]["findings"] == 2
    assert dash["scan_status"]["completed"] == 1
    assert dash["scan_profiles"] == [{"profile": "standard", "count": 1}]
    assert dash["version"] == config.VERSION == "1.3.0"

    # Existing compatibility fields stay present.
    for key in ("projects", "scans", "targets", "findings", "all_findings",
                "recent_scans", "recent_findings", "top_tools", "active_scans",
                "tools_available", "disk_free"):
        assert key in dash

    fallback = client.get("/api/dashboard", params={"days": 15}).json()
    assert fallback["range_days"] == 30


# ------------------------------------------------------------ projects/reports


def test_project_and_report_filters(client):
    active = client.get("/api/projects", params={"status": "active"}).json()["items"]
    active_ids = {item["id"] for item in active}
    assert {P1, P2} <= active_ids

    tagged = client.get("/api/projects", params={"tag": "web"}).json()["items"]
    assert P1 in {item["id"] for item in tagged}
    assert P2 not in {item["id"] for item in tagged}

    searched = client.get("/api/projects", params={"q": "Alpha"}).json()["items"]
    assert [item["id"] for item in searched] == [P1]

    reports = client.get("/api/reports", params={"project_id": P1, "format": "csv",
                                                 "q": "Alpha"}).json()
    assert reports["total"] == 1
    assert reports["items"][0]["id"] == REPORT_ID
    assert reports["limit"] == 200 and reports["offset"] == 0

    empty = client.get("/api/reports", params={"project_id": P2, "format": "csv"}).json()
    assert empty["total"] == 0

    page = client.get("/api/reports", params={"limit": 1, "offset": 0}).json()
    assert len(page["items"]) == 1 and page["total"] >= 1


# ---------------------------------------------------------------------- triage


def test_patch_confidence(client):
    response = client.patch(f"/api/findings/fnd_filters_4",
                            json={"confidence": "confirmed"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["confidence"] == "confirmed"
    assert body["status"] == "false_positive", "confidence must not touch status"

    audit = db.query_one(
        "SELECT * FROM audit WHERE action = 'finding.updated' AND scan_id = ? "
        "ORDER BY ts DESC", (SCAN_B,))
    assert audit and "confidence=confirmed" in audit["detail"]

    invalid = client.patch("/api/findings/fnd_filters_4",
                           json={"confidence": "certain"})
    assert invalid.status_code == 422

    both = client.patch("/api/findings/fnd_filters_4",
                        json={"status": "accepted", "confidence": "informational",
                              "triage_reason": "Compensating control approved",
                              "acceptance_ref": "RISK-42",
                              "acceptance_approved_by": "CISO"})
    assert both.status_code == 200
    # legacy v2 `accepted` is normalized to the v3 lifecycle value.
    assert both.json()["status"] == "accepted_risk"
    assert both.json()["confidence"] == "informational"
