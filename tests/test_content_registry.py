"""CIS/benchmark content registry (prompt 01 §5).

A registration records exactly which licensed revision is allowed, under which
license, reviewed by whom. It is the missing link between "a profile was generated"
and "the organisation approved this content".
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.core import evidence
from app.main import app

API_KEY = "test-only-key"
CHECKSUM = "e" * 64


def _client() -> TestClient:
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _registration(**overrides) -> dict:
    payload = {"platform": "linux", "product": "Ubuntu", "benchmark": "CIS Ubuntu Linux",
               "revision": "24.04-v1.0.0", "edition": "Server", "release": "24.04",
               "profile": "Level 1 Server", "title": "CIS Ubuntu 24.04 L1",
               "checksum": CHECKSUM, "license_status": "permitted",
               "source_url": "https://example.test/cis-ubuntu-24.04", "notes": "internal"}
    payload.update(overrides)
    return payload


def test_registration_starts_as_draft_and_is_idempotent():
    with _client() as client:
        first = client.post("/api/content/benchmarks", json=_registration())
        assert first.status_code == 201, first.text
        body = first.json()
        assert body["status"] == "draft" and body["reviewed_at"] == ""

        again = client.post("/api/content/benchmarks", json=_registration())
        assert again.status_code == 201
        assert again.json()["id"] == body["id"]

        listed = client.get("/api/content/benchmarks", params={"product": "Ubuntu"}).json()
        assert listed["total"] == 1


def test_review_approves_only_permitted_content():
    with _client() as client:
        draft = client.post("/api/content/benchmarks", json=_registration()).json()
        approved = client.post(f"/api/content/benchmarks/{draft['id']}/review",
                                json={"reviewer": "anna", "approve": True,
                                      "notes": "matches licensed PDF"})
        assert approved.status_code == 200, approved.text
        assert approved.json()["status"] == "reviewed"
        assert approved.json()["reviewer"] == "anna"
        assert approved.json()["reviewed_at"]

        restricted = client.post("/api/content/benchmarks", json=_registration(
            revision="24.04-v2.0.0", license_status="restricted")).json()
        refused = client.post(f"/api/content/benchmarks/{restricted['id']}/review",
                              json={"reviewer": "anna", "approve": True})
        assert refused.status_code == 409
        assert "license" in refused.text


def test_registration_validation_and_review_requirements():
    with _client() as client:
        bad_checksum = client.post("/api/content/benchmarks",
                                   json=_registration(checksum="nope"))
        assert bad_checksum.status_code == 422

        bad_platform = client.post("/api/content/benchmarks",
                                   json=_registration(platform="solaris"))
        assert bad_platform.status_code == 422

        draft = client.post("/api/content/benchmarks", json=_registration()).json()
        anonymous = client.post(f"/api/content/benchmarks/{draft['id']}/review",
                                json={"reviewer": "", "approve": True})
        assert anonymous.status_code == 422

        missing = client.post("/api/content/benchmarks/cnt_missing/review",
                              json={"reviewer": "anna", "approve": True})
        assert missing.status_code == 404


def test_registry_is_global_not_project_scoped():
    with _client() as client:
        client.post("/api/content/benchmarks", json=_registration())
        assert evidence.list_content(status="draft")["total"] >= 1
        # The registry is intentionally global: it describes content, not tenancy.
        assert "project_id" not in evidence.list_content()["items"][0]
