"""Provider attestations: a trust anchor, bound to run + endpoint + evidence digest.

The self-declared path can never reach ``attested``; only a signature over the exact
claim does (prompt 01 section 2).
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import db
from app import config
from app.core import evidence
from app.main import app

API_KEY = "test-only-key"
PROVIDER = "openscap-prod"
KEY_HEX = "11" * 32


@pytest.fixture()
def trust_anchor(monkeypatch):
    monkeypatch.setenv("ASSAY_ATTESTATION_KEYS",
                       json.dumps({PROVIDER: KEY_HEX}))
    yield bytes.fromhex(KEY_HEX)


def _client() -> TestClient:
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _project(client) -> str:
    return client.post("/api/projects", json={"name": "Attested provider"}).json()["id"]


def _authorization(client, project_id: str) -> dict:
    return client.post(f"/api/projects/{project_id}/authorizations", json={
        "purpose": "external openscap run", "approver": "ciso",
        "hosts": ["10.9.9.9"],
        # Explicit window: the receipt's observed_at is fixed, so a window that
        # starts "now" would make this test fail after midnight (it did).
        "effective_from": "2026-01-01T00:00:00Z",
        "effective_to": "2030-01-01T00:00:00Z",
    }).json()


def _receipt(auth_id: str, digest: str, observed_at="2026-12-14T00:00:00Z") -> dict:
    return {
        "provider": PROVIDER, "external_ref": "run-attested-1",
        "authorization_id": auth_id, "declared_scope": ["10.9.9.9"],
        "observed_at": observed_at, "authentication": "unverified",
        "privilege": "limited", "coverage": {"packages": "complete"},
        "artifact": {"sha256": digest, "content_type": "application/xml",
                     "size": 100, "schema_version": "1.0"},
        "observations": [{"asset_id": "", "component": "openssh-server",
                          "domain": "packages", "fact": {"name": "openssh"}}],
        "evaluations": [{"observation_index": 0, "result": "fail",
                         "policy_revision": "cis-1.0", "rationale": "old build"}],
    }


def _sign(project_id: str, payload: dict, key: bytes) -> dict:
    """Sign exactly the claim the API will rebuild from this payload."""
    claim = evidence.attestation_claim(
        project_id=project_id, provider=payload["provider"],
        external_ref=payload["external_ref"], observed_at=payload["observed_at"],
        endpoint=(payload["declared_scope"] or [""])[0],
        artifact_sha256=payload["artifact"]["sha256"])
    signed = dict(payload)
    signed["attestation"] = {"signature": evidence.sign_claim(claim, key)}
    return signed


# ------------------------------------------------------------------- unit level

def test_claim_is_bound_to_every_field(trust_anchor):
    claim = evidence.attestation_claim(
        project_id="prj_1", provider=PROVIDER, external_ref="run-1",
        observed_at="2026-12-14T00:00:00Z", endpoint="10.9.9.9",
        artifact_sha256="a" * 64)
    signature = evidence.sign_claim(claim, trust_anchor)
    assert evidence.verify_attestation(claim, signature) is True

    for mutation in ({"project_id": "prj_2"}, {"external_ref": "run-2"},
                     {"endpoint": "10.9.9.10"}, {"artifact_sha256": "b" * 64},
                     {"provider": "other"}):
        assert evidence.verify_attestation({**claim, **mutation}, signature) is False


def test_missing_anchor_is_not_verified(monkeypatch):
    monkeypatch.delenv("ASSAY_ATTESTATION_KEYS", raising=False)
    claim = evidence.attestation_claim(
        project_id="prj_1", provider=PROVIDER, external_ref="run-1",
        observed_at=None, endpoint="x", artifact_sha256="a" * 64)
    assert evidence.verify_attestation(claim, "0" * 64) is False
    assert config.attestation_keys() == {}


# ------------------------------------------------------------------------ API

def test_verified_attestation_promotes_authentication(trust_anchor):
    with _client() as client:
        project_id = _project(client)
        auth = _authorization(client, project_id)
        payload = _sign(project_id, _receipt(auth["id"], "c" * 64), trust_anchor)

        preview = client.post(f"/api/projects/{project_id}/evidence/preview",
                              json=payload).json()
        assert preview["attestation"] == "verified", preview
        assert preview["valid"] is True, preview

        commit = client.post(f"/api/projects/{project_id}/evidence/commit", json=payload)
        assert commit.status_code == 201, commit.text
        body = commit.json()
        assert body["attestation"] == "verified"
        assert body["authentication"] == "attested"

        row = db.query_one("SELECT authentication FROM assessments WHERE id = ?",
                           (body["assessment_id"],))
        assert row["authentication"] == "attested"


def test_tampered_evidence_invalidates_the_attestation(trust_anchor):
    with _client() as client:
        project_id = _project(client)
        auth = _authorization(client, project_id)
        payload = _sign(project_id, _receipt(auth["id"], "d" * 64), trust_anchor)
        payload["artifact"]["sha256"] = "e" * 64  # evidence swapped after signing

        preview = client.post(f"/api/projects/{project_id}/evidence/preview",
                              json=payload).json()
        assert preview["attestation"] == "invalid"
        assert preview["valid"] is False

        commit = client.post(f"/api/projects/{project_id}/evidence/commit", json=payload)
        assert commit.status_code == 422
        assert "attestation signature is invalid" in commit.text


def test_signature_without_anchor_is_refused(monkeypatch):
    monkeypatch.delenv("ASSAY_ATTESTATION_KEYS", raising=False)
    with _client() as client:
        project_id = _project(client)
        auth = _authorization(client, project_id)
        payload = _receipt(auth["id"], "f" * 64)
        payload["attestation"] = {"signature": "a" * 64}
        response = client.post(f"/api/projects/{project_id}/evidence/commit", json=payload)
        assert response.status_code == 422
        assert "no trust anchor" in response.text


def test_replaying_an_attested_receipt_keeps_one_assessment(trust_anchor):
    with _client() as client:
        project_id = _project(client)
        auth = _authorization(client, project_id)
        payload = _sign(project_id, _receipt(auth["id"], "9" * 64), trust_anchor)
        first = client.post(f"/api/projects/{project_id}/evidence/commit", json=payload)
        second = client.post(f"/api/projects/{project_id}/evidence/commit", json=payload)
        assert first.status_code == second.status_code == 201
        assert second.json()["assessment_id"] == first.json()["assessment_id"]
        assert second.json()["idempotent_replay"] is True
        assert db.query_one("SELECT COUNT(*) AS c FROM assessments WHERE project_id = ?",
                            (project_id,))["c"] == 1
