"""Assessment-assurance records: provenance, idempotency and coverage arithmetic.

Covers prompt 01 sections 4, 7 and 8 and quality gates Q01, Q11, Q12, Q13.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from app import db
from app.core import evidence

db.init_db()

DIGEST = "a" * 64


def _project(name="Assurance") -> str:
    project_id = db.uid("prj_")
    now = db.now()
    db.insert("projects", {"id": project_id, "name": name, "client": "",
                           "description": "", "status": "active", "tags": "[]",
                           "created_at": now, "updated_at": now})
    return project_id


def _asset(project_id: str, host="10.0.0.1") -> str:
    asset_id = db.uid("ast_")
    db.insert("assets", {"id": asset_id, "project_id": project_id, "host": host,
                         "ip": host, "hostname": "", "os_family": "", "os_name": "",
                         "os_version": "", "os_accuracy": 0, "owner": "",
                         "criticality": "medium", "exposure": "external",
                         "source": "test", "tags": "[]", "first_seen": db.now(),
                         "last_seen": db.now(), "created_at": db.now(),
                         "updated_at": db.now()})
    return asset_id


def _auth(project_id: str, days=30, **kwargs) -> dict:
    start = datetime.now(timezone.utc)
    return evidence.create_authorization(
        project_id, purpose="quarterly assessment", approver="security@example.test",
        hosts=["10.0.0.1"], effective_from=start.isoformat(),
        effective_to=(start + timedelta(days=days)).isoformat(), **kwargs)


def _assessment(project_id: str, auth_id: str, ref="run-001"):
    return evidence.open_assessment(
        project_id, authorization_id=auth_id, provider="openscap", external_ref=ref,
        observed_at=datetime.now(timezone.utc).isoformat(), declared_scope=["10.0.0.1"])


# ------------------------------------------------------------------ authorization

def test_asset_digest_is_order_and_duplicate_insensitive():
    assert evidence.asset_set_digest(["b.example", "a.example"]) == \
        evidence.asset_set_digest(["A.EXAMPLE", "b.example", "a.example"])


def test_authorization_window_and_revocation():
    project_id = _project()
    auth = _auth(project_id, days=1)
    assert evidence.authorization_live(auth) is True

    past = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    expired = evidence.create_authorization(
        project_id, purpose="old", approver="x", hosts=["10.0.0.1"], effective_from=past,
        effective_to=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
    assert evidence.authorization_live(expired) is False

    evidence.revoke_authorization(project_id, auth["id"], reason="engagement closed")
    assert evidence.authorization_live(evidence.get_authorization(project_id, auth["id"])) is False


def test_authorization_is_project_scoped():
    project_a = _project("A")
    project_b = _project("B")
    auth = _auth(project_a)
    with pytest.raises(evidence.EvidenceNotFound):
        evidence.get_authorization(project_b, auth["id"])


# --------------------------------------------------------------------- assessment

def test_receipt_is_idempotent_on_provider_and_reference():
    project_id = _project()
    auth = _auth(project_id)
    first, created = _assessment(project_id, auth["id"])
    assert created is True
    second, created_again = _assessment(project_id, auth["id"])
    assert created_again is False
    assert second["id"] == first["id"]
    assert db.query_one("SELECT COUNT(*) AS c FROM assessments WHERE project_id = ?",
                        (project_id,))["c"] == 1


def test_authentication_cannot_be_self_attested():
    """Q01: an untrusted submission may never elevate its own assurance."""
    project_id = _project()
    auth = _auth(project_id)
    with pytest.raises(evidence.EvidenceError, match="self-attested"):
        evidence.open_assessment(project_id, authorization_id=auth["id"],
                                 provider="openscap", external_ref="run-x",
                                 authentication="attested")


def test_assessment_requires_an_authorization():
    project_id = _project()
    with pytest.raises(evidence.EvidenceError, match="must reference an authorization"):
        evidence.open_assessment(project_id, authorization_id=None, provider="p",
                                 external_ref="r")


def test_expired_authorization_blocks_new_acceptance():
    project_id = _project()
    past = datetime.now(timezone.utc) - timedelta(days=10)
    expired = evidence.create_authorization(
        project_id, purpose="expired", approver="x", hosts=["10.0.0.1"],
        effective_from=(past - timedelta(days=1)).isoformat(),
        effective_to=(past + timedelta(days=1)).isoformat())
    with pytest.raises(evidence.EvidenceConflict, match="expired or revoked"):
        evidence.open_assessment(project_id, authorization_id=expired["id"],
                                 provider="openscap", external_ref="late")


# ----------------------------------------------------------------------- artifact

def test_artifact_deposit_is_idempotent_and_validated():
    project_id = _project()
    auth = _auth(project_id)
    assessment, _ = _assessment(project_id, auth["id"])
    first, created = evidence.deposit_artifact(assessment["id"], sha256=DIGEST,
                                               content_type="application/xml", size=10)
    assert created is True
    again, created_again = evidence.deposit_artifact(assessment["id"], sha256=DIGEST)
    assert created_again is False and again["id"] == first["id"]
    with pytest.raises(evidence.EvidenceError, match="sha256"):
        evidence.deposit_artifact(assessment["id"], sha256="not-a-digest")


def test_same_reference_with_different_bytes_is_a_distinct_artifact():
    """Q11: replay returns one receipt; genuinely different bytes are visible."""
    project_id = _project()
    auth = _auth(project_id)
    assessment, _ = _assessment(project_id, auth["id"])
    evidence.deposit_artifact(assessment["id"], sha256="b" * 64)
    second_digest = "c" * 64
    evidence.deposit_artifact(assessment["id"], sha256=second_digest)
    digests = {row["sha256"] for row in evidence.list_artifacts(assessment["id"])}
    assert digests == {"b" * 64, second_digest}


# ------------------------------------------------------------------ observation

def test_observation_rejects_unknown_artifact_and_oversized_fact():
    with pytest.raises(evidence.EvidenceNotFound):
        evidence.record_observation("art_missing", asset_id="", component="c",
                                    domain="packages", fact={})
    project_id = _project()
    auth = _auth(project_id)
    assessment, _ = _assessment(project_id, auth["id"])
    artifact, _ = evidence.deposit_artifact(assessment["id"], sha256="d" * 64)
    with pytest.raises(evidence.EvidenceError, match="exceeds"):
        evidence.record_observation(artifact["id"], asset_id="", component="pkg",
                                    domain="packages", fact={"blob": "x" * 9000})


# ------------------------------------------------------------------- evaluation

def test_evaluations_are_append_only():
    project_id = _project()
    auth = _auth(project_id)
    assessment, _ = _assessment(project_id, auth["id"])
    artifact, _ = evidence.deposit_artifact(assessment["id"], sha256="e" * 64)
    observation = evidence.record_observation(
        artifact["id"], asset_id="", component="sshd", domain="configuration",
        fact={"setting": "PermitRootLogin", "actual": "yes"})

    first = evidence.record_evaluation(observation["id"], result="fail",
                                       policy_revision="cis-1.0", rationale="root login enabled")
    second = evidence.record_evaluation(observation["id"], result="pass",
                                        policy_revision="cis-1.1", rationale="remediated")

    rows = db.query("SELECT * FROM evaluations WHERE observation_id = ? ORDER BY rowid",
                    (observation["id"],))
    assert [row["result"] for row in rows] == ["fail", "pass"]
    assert first["id"] != second["id"]
    # Q12: a policy change must never rewrite the earlier decision.
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("UPDATE evaluations SET result = 'unknown' WHERE id = ?", (first["id"],))
    latest = evidence.latest_evaluations([observation["id"]])[observation["id"]]
    assert latest["result"] == "pass"


# ------------------------------------------------------------------------ issue

def test_issue_identity_ignores_title_and_records_aliases():
    project_id = _project()
    first = evidence.ensure_issue(project_id, asset_identity="10.0.0.1",
                                  control="CIS-5.2.1", title="Old title",
                                  aliases=[("xccdf:rule-1", "xccdf")])
    second = evidence.ensure_issue(project_id, asset_identity="10.0.0.1",
                                   control="cis-5.2.1", title="Reworded title",
                                   aliases=[("oval:def-9", "oval"), ("xccdf:rule-1", "xccdf")])
    assert first["id"] == second["id"]
    aliases = {row["alias"]: row["source"] for row in evidence.issue_aliases(first["id"])}
    assert aliases == {"xccdf:rule-1": "xccdf", "oval:def-9": "oval"}


# --------------------------------------------------------------------- coverage

def test_metrics_match_the_prompt_example():
    """Section 8 sample: 100 expected, 10 excluded, 60 pass, 12 fail, 8 unknown,
    4 disputed, 6 manual -> 80.0 / 83.3 / 66.7."""
    metrics = evidence.assurance_metrics(expected=100, excluded=10, passed=60, failed=12,
                                         unknown=8, disputed=4, manual=6)
    assert metrics["coverage"] == 80.0
    assert metrics["pass_rate"] == 83.3
    assert metrics["demonstrated_pass"] == 66.7
    assert metrics["available"] is True


def test_empty_assessment_is_unavailable_not_perfect():
    """Q13: never show 100% (or 0%) for an assessment with no applicable checks."""
    metrics = evidence.assurance_metrics(expected=5, excluded=5)
    assert metrics["available"] is False
    assert metrics["coverage"] is None and metrics["pass_rate"] is None

    empty = evidence.assurance_metrics(expected=0)
    assert empty["available"] is False and empty["coverage"] is None


def test_metrics_refuse_a_non_reconciling_set():
    with pytest.raises(evidence.EvidenceError, match="does not reconcile"):
        evidence.assurance_metrics(expected=10, passed=3, failed=3)


def test_project_coverage_counts_assets_and_staleness():
    project_id = _project()
    asset_id = _asset(project_id, "10.0.0.7")
    auth = _auth(project_id)
    assessment, _ = _assessment(project_id, auth["id"])
    artifact, _ = evidence.deposit_artifact(assessment["id"], sha256="f" * 64)
    evidence.record_observation(artifact["id"], asset_id=asset_id, component="openssh",
                                domain="packages", fact={"name": "openssh", "version": "9.6"})
    coverage = evidence.project_coverage(project_id)
    assert coverage["assets"] == {"total": 1, "with_evidence": 1}
    assert coverage["observations_by_domain"] == {"packages": 1}
    assert coverage["stale_assessments"] == 0


def test_observation_before_the_authorization_window_is_refused():
    """An assessment cannot be accepted for a date the authorization does not cover."""
    project_id = _project()
    future = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    auth = evidence.create_authorization(
        project_id, purpose="starts later", approver="ciso", hosts=["10.0.0.1"],
        effective_from=future)
    with pytest.raises(evidence.EvidenceConflict, match="expired or revoked"):
        evidence.open_assessment(
            project_id, authorization_id=auth["id"], provider="openscap",
            external_ref="early-run",
            observed_at=datetime.now(timezone.utc).isoformat())
