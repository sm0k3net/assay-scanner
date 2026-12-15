"""Asset OS-family filtering (item 4 of the 2026-12-14 request).

A distro name stored as ``os_family`` ("debian") used to make the "Linux" filter
return nothing, because the filter compared the raw value for equality.
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from app import db
from app.main import app

API_KEY = "test-only-key"


def _client() -> TestClient:
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _project(client) -> str:
    return client.post("/api/projects", json={"name": "Families"}).json()["id"]


def _asset(project_id: str, host: str, *, os_family: str = "", os_name: str = "",
           os_version: str = "") -> str:
    asset_id = db.uid("ast_")
    now = db.now()
    db.insert("assets", {"id": asset_id, "project_id": project_id, "host": host,
                         "ip": host, "hostname": host, "os_family": os_family,
                         "os_name": os_name, "os_version": os_version,
                         "os_accuracy": 90, "owner": "", "criticality": "medium",
                         "exposure": "internal", "source": "nmap", "tags": "[]",
                         "first_seen": now, "last_seen": now, "created_at": now,
                         "updated_at": now})
    return asset_id


def test_linux_filter_matches_distro_families():
    with _client() as client:
        project_id = _project(client)
        _asset(project_id, "debian.example", os_family="debian",
               os_name="Debian GNU/Linux 13", os_version="13")
        _asset(project_id, "ubuntu.example", os_family="ubuntu",
               os_name="Ubuntu 24.04")
        _asset(project_id, "linux.example", os_family="linux",
               os_name="Linux 6.6")
        _asset(project_id, "win.example", os_family="windows",
               os_name="Windows Server 2022")

        linux = client.get("/api/assets", params={
            "project_id": project_id, "os_family": "linux"}).json()
        hosts = {item["host"] for item in linux["items"]}
        assert hosts == {"debian.example", "ubuntu.example", "linux.example"}
        assert linux["total"] == 3

        windows = client.get("/api/assets", params={
            "project_id": project_id, "os_family": "windows"}).json()
        assert {item["host"] for item in windows["items"]} == {"win.example"}


def test_family_is_normalized_but_the_distro_stays_visible():
    with _client() as client:
        project_id = _project(client)
        _asset(project_id, "debian.example", os_family="debian",
               os_name="Debian GNU/Linux 13")
        item = client.get("/api/assets", params={"project_id": project_id}).json()["items"][0]
        assert item["os_family"] == "linux"      # bucket used by filters and icons
        assert item["os_distro"] == "debian"     # specific identity kept
        assert item["os_name"] == "Debian GNU/Linux 13"


def test_family_is_inferred_from_os_name_when_absent():
    with _client() as client:
        project_id = _project(client)
        _asset(project_id, "inferred.example", os_family="",
               os_name="Debian GNU/Linux 13")
        _asset(project_id, "win.example", os_family="",
               os_name="Windows Server 2022")

        linux = client.get("/api/assets", params={
            "project_id": project_id, "os_family": "linux"}).json()
        assert {item["host"] for item in linux["items"]} == {"inferred.example"}
        windows = client.get("/api/assets", params={
            "project_id": project_id, "os_family": "windows"}).json()
        assert {item["host"] for item in windows["items"]} == {"win.example"}


def test_family_facets_use_the_normalized_bucket():
    with _client() as client:
        project_id = _project(client)
        _asset(project_id, "debian.example", os_family="debian",
               os_name="Debian GNU/Linux 13")
        _asset(project_id, "win.example", os_family="windows",
               os_name="Windows Server 2022")
        payload = client.get("/api/assets", params={"project_id": project_id}).json()
        facets = payload["facets"]["os_family"]
        assert facets.get("linux") == 1
        assert facets.get("windows") == 1
        assert "debian" not in facets
