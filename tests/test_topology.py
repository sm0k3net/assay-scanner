"""Topology API tests: scope selection, severity/KEV/EOL, Mermaid and 404s.

Rows are seeded directly into the temporary test DB (same pattern as the other
API tests); no scanners, external network access or credentials are involved.
"""
from __future__ import annotations

import json
import re

import pytest
from fastapi.testclient import TestClient

from app import db
from app.core import topology
from app.main import app

P1 = "prj_topo_alpha"
P2 = "prj_topo_beta"
P3 = "prj_topo_empty"
P4 = "prj_topo_odd"
S1 = "scn_topo_alpha_1"
S2 = "scn_topo_alpha_2"
S3 = "scn_topo_beta_1"

A1 = "ast_topo_a1"
A2 = "ast_topo_a2"
A3 = "ast_topo_a3"
A4 = "ast_topo_a4"
A5 = "ast_topo_a5"

SVC1 = "svc_topo_1"
SVC2 = "svc_topo_2"
SVC3 = "svc_topo_3"
SVC4 = "svc_topo_4"

T1 = "tgt_topo_cidr"

NODE_LINE = re.compile(
    r'^  (?:project|network|asset|svc)_[0-9a-f]{8}\["[^"\[\]{}|]*"\]$')
EDGE_LINE = re.compile(
    r'^  (?:project|network|asset|svc)_[0-9a-f]{8} -->\|[^|\r\n]+\| '
    r'(?:project|network|asset|svc)_[0-9a-f]{8}$')
CLASS_DEF_LINE = re.compile(r'^  classDef [a-z_]+ [^;]+;$')
CLASS_LINE = re.compile(r'^  class (?:project|network|asset|svc)_[0-9a-f]{8} '
                        r'[a-z_,]+;$')


def _insert_project(project_id: str, name: str, client_name: str = "Aegis") -> None:
    if db.query_one("SELECT id FROM projects WHERE id = ?", (project_id,)):
        return
    ts = db.now()
    db.insert("projects", {
        "id": project_id, "name": name, "client": client_name,
        "description": f"{name} project", "status": "active", "tags": db.dumps([]),
        "created_at": ts, "updated_at": ts,
    })


def _insert_scan(scan_id: str, project_id: str, name: str) -> None:
    if db.query_one("SELECT id FROM scans WHERE id = ?", (scan_id,)):
        return
    ts = db.now()
    db.insert("scans", {
        "id": scan_id, "project_id": project_id, "name": name, "profile": "standard",
        "status": "completed", "progress": 100, "enabled_tools": db.dumps(["nmap"]),
        "options": db.dumps({}), "stats": db.dumps({}), "error": None,
        "authorization_note": "topology test", "created_at": ts, "started_at": ts,
        "finished_at": ts,
    })


def _insert_target(target_id: str, project_id: str, kind: str, value: str) -> None:
    if db.query_one("SELECT id FROM targets WHERE id = ?", (target_id,)):
        return
    db.insert("targets", {
        "id": target_id, "project_id": project_id, "kind": kind, "value": value,
        "label": "", "tags": db.dumps([]), "created_at": db.now(),
    })


def _link_target(scan_id: str, target_id: str) -> None:
    if db.query_one("SELECT 1 FROM scan_targets WHERE scan_id = ? AND target_id = ?",
                    (scan_id, target_id)):
        return
    db.insert("scan_targets", {"scan_id": scan_id, "target_id": target_id})


def _insert_asset(asset_id: str, project_id: str, host: str, *, ip: str = "",
                  os_name: str = "", os_version: str = "", os_family: str = "",
                  criticality: str = "medium", exposure: str = "external") -> None:
    if db.query_one("SELECT id FROM assets WHERE id = ?", (asset_id,)):
        return
    ts = db.now()
    db.insert("assets", {
        "id": asset_id, "project_id": project_id, "host": host, "ip": ip,
        "hostname": "", "os_family": os_family, "os_name": os_name,
        "os_version": os_version, "os_accuracy": 90, "owner": "",
        "criticality": criticality, "exposure": exposure, "source": "",
        "tags": db.dumps([]), "first_seen": ts, "last_seen": ts,
        "created_at": ts, "updated_at": ts,
    })


def _insert_service(service_id: str, asset_id: str, port: int, service: str,
                    product: str = "", version: str = "") -> None:
    if db.query_one("SELECT id FROM asset_services WHERE id = ?", (service_id,)):
        return
    ts = db.now()
    db.insert("asset_services", {
        "id": service_id, "asset_id": asset_id, "port": port, "protocol": "tcp",
        "service": service, "product": product, "version": version, "banner": "",
        "cpe": db.dumps([]), "state": "open", "first_seen": ts, "last_seen": ts,
    })


def _insert_finding(finding_id: str, scan_id: str, project_id: str, host: str, *,
                    asset_id: str = "", severity: str = "info", status: str = "open",
                    kev: int = 0, eol: int = 0, name: str = "test finding") -> None:
    if db.query_one("SELECT id FROM findings WHERE id = ?", (finding_id,)):
        return
    db.insert("findings", {
        "id": finding_id, "scan_id": scan_id, "project_id": project_id,
        "target": host, "host": host, "port": 443, "service": "https",
        "tool": "nmap", "phase": "vulnerability-analysis", "template_id": "tpl",
        "name": name, "severity": severity, "cvss": 7.5, "cve": "", "cwe": "",
        "owasp": "", "description": name, "evidence": "proof", "remediation": "fix",
        "refs": db.dumps([]), "status": status, "fingerprint": finding_id,
        "confidence": "confirmed", "asset_id": asset_id, "kev": kev, "eol": eol,
        "created_at": db.now(),
    })


def _seed() -> None:
    db.init_db()
    _insert_project(P1, "Infra Demo")
    _insert_project(P2, "Other Client")
    _insert_project(P3, "Empty Project")
    _insert_project(P4, "Odd Hosts")

    _insert_scan(S1, P1, "Alpha sweep")
    _insert_scan(S2, P1, "Alpha follow-up")
    _insert_scan(S3, P2, "Beta sweep")

    _insert_target(T1, P1, "cidr", "10.1.0.0/24")
    _link_target(S1, T1)

    _insert_asset(A1, P1, "127.0.0.1", os_family="linux",
                  os_name="Alpine Linux", os_version="3.16.9",
                  criticality="high", exposure="internal")
    _insert_asset(A2, P1, "10.1.0.6", ip="10.1.0.6", os_family="linux",
                  os_name="Ubuntu", os_version="20.04")
    _insert_asset(A3, P1, "web.example.com")
    _insert_asset(A4, P2, "10.9.9.9", ip="10.9.9.9", os_name="Debian",
                  os_version="11")
    _insert_asset(A5, P4, 'odd"host[1]')

    _insert_service(SVC1, A1, 22, "ssh", "OpenSSH", "9.0")
    _insert_service(SVC2, A1, 80, "http", "nginx", "1.24.0")
    _insert_service(SVC3, A2, 443, "https", "nginx", "1.24.0")
    _insert_service(SVC4, A4, 22, "ssh", "Dropbear", "2022.83")

    _insert_finding("fnd_topo_1", S1, P1, "127.0.0.1", asset_id=A1,
                    severity="critical", kev=1, name="critical rce")
    _insert_finding("fnd_topo_2", S1, P1, "127.0.0.1", asset_id=A1,
                    severity="high", eol=1, name="end-of-life openssh")
    _insert_finding("fnd_topo_3", S1, P1, "127.0.0.1", asset_id=A1,
                    severity="critical", status="false_positive",
                    name="false positive")
    _insert_finding("fnd_topo_4", S1, P1, "10.1.0.6", asset_id=A2,
                    severity="medium", name="medium finding")
    _insert_finding("fnd_topo_5", S2, P1, "127.0.0.1", asset_id=A1,
                    severity="info", name="informational")
    _insert_finding("fnd_topo_6", S1, P1, "web.example.com",
                    severity="high", name="host fallback finding")
    _insert_finding("fnd_topo_7", S3, P2, "10.9.9.9", asset_id=A4,
                    severity="critical", name="beta critical")


@pytest.fixture(scope="module")
def client():
    _seed()
    with TestClient(app, headers={"X-API-Key": "test-only-key"}) as test_client:
        yield test_client


def _get(client, scope_type: str, scope_id: str) -> dict:
    path = (f"/api/projects/{scope_id}/topology" if scope_type == "project"
            else f"/api/scans/{scope_id}/topology")
    response = client.get(path)
    assert response.status_code == 200, response.text
    return response.json()


def _nodes(payload: dict) -> dict:
    return {node["id"]: node for node in payload["nodes"]}


def _pairs(payload: dict) -> set[tuple[str, str]]:
    return {(edge["source"], edge["target"]) for edge in payload["edges"]}


# ----------------------------------------------------------------- project scope


def test_project_topology_scope_stats_and_assets(client):
    payload = _get(client, "project", P1)
    assert payload["scope"] == {"type": "project", "id": P1,
                                "name": "Infra Demo", "project_id": P1}
    assert payload["stats"] == {"assets": 3, "services": 3, "findings": 5,
                                "critical": 1, "high": 2}
    nodes = _nodes(payload)
    assert f"project:{P1}" in nodes
    assert nodes[f"project:{P1}"]["sublabel"] == "Aegis"

    a1 = nodes[f"asset:{A1}"]
    assert a1["label"] == "127.0.0.1" and a1["type"] == "asset"
    assert a1["sublabel"] == a1["os"] == "Alpine Linux 3.16.9"
    assert a1["criticality"] == "high" and a1["exposure"] == "internal"
    assert a1["severity"] == {"critical": 1, "high": 1, "medium": 0,
                              "low": 0, "info": 1}
    assert a1["kev"] == 1 and a1["eol"] == 1
    # The false_positive finding must not inflate the low bucket.
    assert a1["severity"]["low"] == 0

    a3 = nodes[f"asset:{A3}"]
    assert a3["severity"]["high"] == 1  # linked by host fallback

    svc1 = nodes[f"service:{SVC1}"]
    assert svc1["label"] == "22/tcp SSH" and svc1["sublabel"] == "OpenSSH 9.0"
    assert svc1["port"] == 22 and svc1["service"] == "ssh"
    assert svc1["product"] == "OpenSSH" and svc1["version"] == "9.0"
    assert svc1["host"] == "127.0.0.1"

    assert f"asset:{A4}" not in nodes  # other project
    assert "secret" not in json.dumps(payload).lower()


def test_project_topology_edges_networks_and_services(client):
    payload = _get(client, "project", P1)
    nodes = _nodes(payload)
    pairs = _pairs(payload)
    node_ids = {node["id"] for node in payload["nodes"]}
    for edge in payload["edges"]:
        assert edge["source"] in node_ids and edge["target"] in node_ids
        assert edge["kind"] in {"scope", "network", "service"}
        assert edge["label"]

    assert ("network:10.1.0.0/24", f"asset:{A2}") in pairs
    assert ("network:127.0.0.0/24", f"asset:{A1}") in pairs
    assert (f"project:{P1}", f"asset:{A1}") in pairs
    assert (f"project:{P1}", f"asset:{A3}") in pairs
    assert (f"asset:{A1}", f"service:{SVC1}") in pairs
    assert (f"asset:{A2}", f"service:{SVC3}") in pairs

    network_ten = nodes["network:10.1.0.0/24"]
    assert network_ten["label"] == "10.1.0.0/24"
    assert network_ten["sublabel"] == "scope"
    assert network_ten["type"] == "network"

    service_edge = next(edge for edge in payload["edges"]
                        if edge["target"] == f"service:{SVC1}")
    assert service_edge["label"] == "22/tcp"
    assert service_edge["kind"] == "service"
    project_edge = next(edge for edge in payload["edges"]
                        if edge["source"] == f"project:{P1}"
                        and edge["target"] == f"asset:{A1}")
    assert project_edge["label"] == "assessed" and project_edge["kind"] == "scope"


def test_project_topology_is_stable(client):
    first = _get(client, "project", P1)
    second = _get(client, "project", P1)
    assert first["nodes"] == second["nodes"]
    assert first["edges"] == second["edges"]
    assert first["mermaid"] == second["mermaid"]
    assert first["stats"] == second["stats"]


# -------------------------------------------------------------------- scan scope


def test_scan_topology_scopes_assets_to_the_scan(client):
    payload = _get(client, "scan", S1)
    assert payload["scope"] == {"type": "scan", "id": S1,
                                "name": "Alpha sweep", "project_id": P1}
    assert payload["stats"] == {"assets": 3, "services": 3, "findings": 4,
                                "critical": 1, "high": 2}
    nodes = _nodes(payload)
    asset_ids = {node["id"] for node in payload["nodes"] if node["type"] == "asset"}
    assert asset_ids == {f"asset:{A1}", f"asset:{A2}", f"asset:{A3}"}
    assert f"asset:{A4}" not in nodes

    # Finding from another scan must not leak in.
    a1 = nodes[f"asset:{A1}"]
    assert a1["severity"] == {"critical": 1, "high": 1, "medium": 0,
                              "low": 0, "info": 0}
    assert (f"project:{P1}", f"asset:{A2}") in _pairs(payload)


def test_scan_topology_only_reports_that_scan(client):
    payload = _get(client, "scan", S2)
    assert payload["stats"] == {"assets": 1, "services": 2, "findings": 1,
                                "critical": 0, "high": 0}
    nodes = _nodes(payload)
    assert nodes[f"asset:{A1}"]["severity"]["info"] == 1
    assert f"asset:{A3}" not in nodes


def test_scan_topology_404_for_unknown_scan(client):
    assert client.get("/api/scans/scn_topo_missing/topology").status_code == 404


def test_project_topology_404_for_unknown_project(client):
    assert client.get("/api/projects/prj_topo_missing/topology").status_code == 404


# ---------------------------------------------------------------------- mermaid


def test_mermaid_is_valid_and_sanitized(client):
    payload = _get(client, "project", P1)
    lines = payload["mermaid"].split("\n")
    assert lines[0] == "graph LR"
    aliases = []
    for line in lines[1:]:
        assert (NODE_LINE.match(line) or EDGE_LINE.match(line)
                or CLASS_DEF_LINE.match(line) or CLASS_LINE.match(line)), line
        if NODE_LINE.match(line):
            aliases.append(line.split("[", 1)[0].strip())
    assert len(aliases) == len(payload["nodes"])
    assert len(set(aliases)) == len(aliases)
    assert "classDef asset fill:" in payload["mermaid"]
    assert "classDef sev_critical" in payload["mermaid"]
    assert "classDef kev" in payload["mermaid"]
    assert "classDef eol" in payload["mermaid"]
    assert "<br/>" in payload["mermaid"]

    odd = _get(client, "project", P4)["mermaid"]
    assert "odd'host 1" in odd
    assert '["odd\'host 1"]' in odd
    for line in odd.split("\n")[1:]:
        assert (NODE_LINE.match(line) or EDGE_LINE.match(line)
                or CLASS_DEF_LINE.match(line) or CLASS_LINE.match(line)), line


def test_mermaid_empty_scope_is_minimal(client):
    payload = _get(client, "project", P3)
    assert payload["nodes"] == [] and payload["edges"] == []
    assert payload["stats"] == {"assets": 0, "services": 0, "findings": 0,
                                "critical": 0, "high": 0}
    assert payload["mermaid"].startswith("graph LR")
    assert "-->" not in payload["mermaid"]


# ------------------------------------------------------------------------- caps


def test_service_cap_per_asset(client, monkeypatch):
    monkeypatch.setattr(topology, "MAX_SERVICES_PER_ASSET", 1)
    payload = _get(client, "project", P1)
    a1_services = [node for node in payload["nodes"]
                   if node["type"] == "service" and node["host"] == "127.0.0.1"]
    assert len(a1_services) == 1


def test_total_node_cap(client, monkeypatch):
    monkeypatch.setattr(topology, "MAX_NODES", 4)
    payload = _get(client, "project", P1)
    assert len(payload["nodes"]) <= 4
    node_ids = {node["id"] for node in payload["nodes"]}
    assert f"project:{P1}" in node_ids
    for edge in payload["edges"]:
        assert edge["source"] in node_ids and edge["target"] in node_ids
