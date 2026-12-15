"""Assessment assurance records (engineering prompt 01).

The legacy tables answer "what did the scanner see". These records answer the five
review questions: which asset, observed when and under which policy, supported by
which evidence, what remains unexamined, and who owns closure.

Design rules enforced here, not in callers:

* provenance is append-only — evaluations can never be rewritten (SQLite trigger);
* authentication can never be self-attested by the client; only an untrusted
  status may be declared through the API;
* a receipt is idempotent on ``(project, provider, external_ref)``; the same
  reference with different bytes is a conflict, never a silent second record;
* every reference is project-scoped, so a valid object id from another project
  resolves to not-found rather than leaking.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any, Iterable

from .. import db

KEY_VERSION = 1
MAX_FACT_CHARS = 8000
MAX_OBSERVATIONS_PER_RECEIPT = 5000

# Declared by a client, never by an attestation path.
DECLARABLE_AUTH = {"unverified", "failed", "not_applicable"}
ATTESTED_AUTH = {"attested"}
EVALUATION_RESULTS = {"pass", "fail", "unknown", "excluded", "disputed", "manual"}


class EvidenceError(ValueError):
    """Invalid evidence (HTTP 422)."""

    status = 422


class EvidenceConflict(EvidenceError):
    """Stale review state or conflicting receipt (HTTP 409)."""

    status = 409


class EvidenceNotFound(EvidenceError):
    """Missing or out-of-project reference (HTTP 404)."""

    status = 404


# --------------------------------------------------------------------- helpers

def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse_moment(value: Any, field: str) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            raise EvidenceError(f"{field} must be an ISO 8601 timestamp") from None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def asset_set_digest(hosts: Iterable[str]) -> str:
    """Stable digest of an authorized asset set (order- and duplicate-insensitive)."""
    values = sorted({str(host or "").strip().lower() for host in hosts if str(host or "").strip()})
    return hashlib.sha256("\n".join(values).encode("utf-8")).hexdigest()


def canonical_issue_key(asset_identity: str, control: str, scope: str = "") -> str:
    """Stable identity: project is added by the unique index, never the hash input.

    Timestamps, localized titles and evidence text are deliberately excluded so a
    re-worded finding does not become a new issue (prompt 01 section 7).
    """
    raw = "|".join([
        f"v{KEY_VERSION}",
        str(asset_identity or "").strip().lower(),
        str(control or "").strip().lower(),
        str(scope or "").strip().lower(),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _project(project_id: str) -> dict:
    row = db.query_one("SELECT * FROM projects WHERE id = ?", (project_id,))
    if not row:
        raise EvidenceNotFound("project not found")
    return row


def _asset_in_project(project_id: str, asset_id: str) -> dict:
    row = db.query_one("SELECT * FROM assets WHERE id = ? AND project_id = ?",
                       (asset_id, project_id))
    if not row:
        raise EvidenceError("asset does not belong to this project")
    return row


def validate_asset(project_id: str, asset_id: str) -> dict:
    """Public wrapper: refuse an asset that belongs to another project."""
    return _asset_in_project(project_id, asset_id)


# ----------------------------------------------------------------- attestation

ATTESTATION_SCHEMA = "assay-attestation/1"


def attestation_claim(*, project_id: str, provider: str, external_ref: str,
                      observed_at: Any, endpoint: str, artifact_sha256: str) -> dict:
    """The exact claim a provider signs: run, endpoint and evidence digest bound.

    The digest ties the attestation to the bytes received, so a valid signature
    cannot be replayed onto different evidence or a different project.
    """
    moment = _parse_moment(observed_at, "observed_at")
    return {
        "schema": ATTESTATION_SCHEMA,
        "project_id": str(project_id or ""),
        "provider": str(provider or ""),
        "external_ref": str(external_ref or ""),
        "observed_at": moment.isoformat(timespec="seconds") if moment else "",
        "endpoint": str(endpoint or ""),
        "artifact_sha256": str(artifact_sha256 or "").lower(),
    }


def claim_bytes(claim: dict) -> bytes:
    return json.dumps(claim, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sign_claim(claim: dict, key: bytes) -> str:
    return hmac.new(key, claim_bytes(claim), hashlib.sha256).hexdigest()


def verify_attestation(claim: dict, signature: str) -> bool:
    """True when a configured trust anchor for the claim's provider signed it."""
    from .. import config

    key = config.attestation_keys().get(str(claim.get("provider") or "").strip().lower())
    if not key:
        return False
    expected = sign_claim(claim, key)
    return hmac.compare_digest(expected, str(signature or "").strip().lower())


# --------------------------------------------------------------- authorization

def create_authorization(project_id: str, *, purpose: str, approver: str,
                         hosts: list[str], effective_from: Any = None,
                         effective_to: Any = None, limitations: str = "") -> dict:
    """Record a dated authorization over an explicit asset set."""
    _project(project_id)
    clean_hosts = sorted({str(host or "").strip().lower() for host in hosts or []
                          if str(host or "").strip()})
    if not clean_hosts:
        raise EvidenceError("an authorization needs at least one asset")
    start = _parse_moment(effective_from, "effective_from") or datetime.now(timezone.utc)
    end = _parse_moment(effective_to, "effective_to")
    if end is not None and end <= start:
        raise EvidenceError("effective_to must be after effective_from")
    record = {
        "id": db.uid("aut_"), "project_id": project_id,
        "purpose": str(purpose or "")[:500], "approver": str(approver or "")[:200],
        "asset_digest": asset_set_digest(clean_hosts), "asset_count": len(clean_hosts),
        "effective_from": start.isoformat(timespec="seconds"),
        "effective_to": end.isoformat(timespec="seconds") if end else "",
        "revoked_at": "", "limitations": str(limitations or "")[:2000],
        "created_at": utcnow(),
    }
    db.insert("authorizations", record)
    db.audit("evidence.authorization_created",
             f"assets={len(clean_hosts)} approver={record['approver']}", project_id=project_id)
    return record


def get_authorization(project_id: str, authorization_id: str) -> dict:
    row = db.query_one("SELECT * FROM authorizations WHERE id = ? AND project_id = ?",
                       (authorization_id, project_id))
    if not row:
        raise EvidenceNotFound("authorization not found in this project")
    return row


def revoke_authorization(project_id: str, authorization_id: str, *,
                         reason: str = "") -> dict:
    row = get_authorization(project_id, authorization_id)
    if row.get("revoked_at"):
        return row
    db.update("authorizations", authorization_id, {"revoked_at": utcnow()})
    db.audit("evidence.authorization_revoked", str(reason)[:500] or "operator revoked",
             project_id=project_id)
    return get_authorization(project_id, authorization_id)


def authorization_live(row: dict, at: Any = None) -> bool:
    """True when the authorization covers ``at`` and has not been revoked."""
    if not row or row.get("revoked_at"):
        return False
    moment = _parse_moment(at, "at") or datetime.now(timezone.utc)
    start = _parse_moment(row.get("effective_from"), "effective_from")
    end = _parse_moment(row.get("effective_to"), "effective_to")
    if start and moment < start:
        return False
    if end and moment > end:
        return False
    return True


def require_authorization(project_id: str, authorization_id: str | None,
                          at: Any = None) -> dict:
    """Return a live authorization or refuse the deposit."""
    if not authorization_id:
        raise EvidenceError("an assessment must reference an authorization")
    row = get_authorization(project_id, authorization_id)
    if not authorization_live(row, at):
        raise EvidenceConflict("authorization is expired or revoked")
    return row


# ------------------------------------------------------------------ assessment

def open_assessment(project_id: str, *, authorization_id: str | None, provider: str,
                    external_ref: str, observed_at: Any = None,
                    declared_scope: list[str] | None = None,
                    authentication: str = "unverified", privilege: str = "unknown",
                    coverage: dict | None = None,
                    attestation_source: str = "client",
                    attestation_verified: bool = False,
                    cancellation: dict | None = None) -> tuple[dict, bool]:
    """Idempotent provider-run record: one row per (project, provider, ref).

    ``attestation_source`` is the trust boundary: only an in-process collector
    that performed the login itself may record ``attested``. The HTTP path never
    passes it, and its request model has no ``attested`` value.
    """
    _project(project_id)
    if (authentication in ATTESTED_AUTH and attestation_source != "internal"
            and not attestation_verified):
        raise EvidenceError("authentication cannot be self-attested through this API")
    trusted = attestation_source == "internal" or attestation_verified
    allowed_auth = DECLARABLE_AUTH | (ATTESTED_AUTH if trusted else set())
    if authentication not in allowed_auth:
        raise EvidenceError(f"unsupported authentication status: {authentication}")
    if privilege not in {"sufficient", "limited", "unknown"}:
        raise EvidenceError(f"unsupported privilege coverage: {privilege}")
    provider = str(provider or "").strip()
    external_ref = str(external_ref or "").strip()
    if not provider or not external_ref:
        raise EvidenceError("provider and external_ref are required")

    existing = db.query_one(
        "SELECT * FROM assessments WHERE project_id = ? AND provider = ? AND external_ref = ?",
        (project_id, provider, external_ref))
    if existing:
        return existing, False

    require_authorization(project_id, authorization_id, observed_at)
    moment = _parse_moment(observed_at, "observed_at") or datetime.now(timezone.utc)
    scope = [str(item)[:300] for item in (declared_scope or [])][:1000]
    # A cancellation only counts as effective when the provider acknowledged it;
    # otherwise it stays visibly unconfirmed (Q19).
    outcome = "received"
    acknowledged = 0
    if cancellation and cancellation.get("requested"):
        acknowledged = 1 if cancellation.get("acknowledged") else 0
        outcome = "cancelled_confirmed" if acknowledged else "cancelled_unconfirmed"

    record = {
        "id": db.uid("asm_"), "project_id": project_id,
        "authorization_id": authorization_id or "", "provider": provider,
        "external_ref": external_ref[:200],
        "declared_scope": db.dumps(scope), "outcome": outcome,
        "cancellation_ack": acknowledged,
        "authentication": authentication, "privilege": privilege,
        "coverage": db.dumps(coverage or {}),
        "observed_at": moment.isoformat(timespec="seconds"), "received_at": utcnow(),
    }
    db.insert("assessments", record)
    db.audit("evidence.assessment_received",
             f"provider={provider} ref={external_ref} auth={authentication}",
             project_id=project_id)
    return record, True


def get_assessment(project_id: str, assessment_id: str) -> dict:
    row = db.query_one("SELECT * FROM assessments WHERE id = ? AND project_id = ?",
                       (assessment_id, project_id))
    if not row:
        raise EvidenceNotFound("assessment not found in this project")
    return row


# -------------------------------------------------------------------- artifact

def deposit_artifact(assessment_id: str, *, sha256: str, content_type: str = "",
                     size: int = 0, source: str = "", schema_version: str = "",
                     verification: str = "digest-only", retention_class: str = "standard",
                     redacted: bool = False) -> tuple[dict, bool]:
    """One artifact per (assessment, digest); a repeat returns the original row."""
    digest = str(sha256 or "").strip().lower()
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise EvidenceError("sha256 must be 64 lowercase hex characters")
    existing = db.query_one(
        "SELECT * FROM artifacts WHERE assessment_id = ? AND sha256 = ?",
        (assessment_id, digest))
    if existing:
        return existing, False
    record = {
        "id": db.uid("art_"), "assessment_id": assessment_id,
        "content_type": str(content_type or "")[:120], "sha256": digest,
        "size": max(0, int(size or 0)), "source": str(source or "")[:120],
        "schema_version": str(schema_version or "")[:60],
        "verification": str(verification or "digest-only")[:60],
        "retention_class": str(retention_class or "standard")[:60],
        "redacted": 1 if redacted else 0, "received_at": utcnow(),
    }
    db.insert("artifacts", record)
    return record, True


def list_artifacts(assessment_id: str) -> list[dict]:
    return db.query("SELECT * FROM artifacts WHERE assessment_id = ? ORDER BY received_at",
                    (assessment_id,))


# ----------------------------------------------------------------- observation

def record_observation(artifact_id: str, *, asset_id: str, component: str, domain: str,
                       fact: Any, units: str = "", evidence_ref: str = "",
                       limitations: list[str] | None = None,
                       observed_at: Any = None) -> dict:
    if db.query_one("SELECT id FROM artifacts WHERE id = ?", (artifact_id,)) is None:
        raise EvidenceNotFound("artifact not found")
    payload = json.dumps(fact, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(payload) > MAX_FACT_CHARS:
        raise EvidenceError(f"observation fact exceeds {MAX_FACT_CHARS} characters")
    moment = _parse_moment(observed_at, "observed_at") or datetime.now(timezone.utc)
    record = {
        "id": db.uid("obs_"), "artifact_id": artifact_id,
        "asset_id": str(asset_id or "")[:80], "component": str(component or "")[:300],
        "domain": str(domain or "")[:80], "fact": payload,
        "units": str(units or "")[:40], "evidence_ref": str(evidence_ref or "")[:500],
        "limitations": db.dumps([str(item)[:300] for item in (limitations or [])][:50]),
        "observed_at": moment.isoformat(timespec="seconds"), "created_at": utcnow(),
    }
    db.insert("observations", record)
    return record


def list_observations(artifact_id: str) -> list[dict]:
    return db.query("SELECT * FROM observations WHERE artifact_id = ? ORDER BY created_at",
                    (artifact_id,))


# ------------------------------------------------------------------ evaluation

def record_evaluation(observation_id: str, *, result: str, policy_revision: str = "",
                      policy_digest: str = "", engine_version: str = "",
                      rationale: str = "", reviewer: str = "system") -> dict:
    """Append a decision. Earlier decisions for the same observation are kept."""
    if result not in EVALUATION_RESULTS:
        raise EvidenceError(f"unsupported evaluation result: {result}")
    if db.query_one("SELECT id FROM observations WHERE id = ?", (observation_id,)) is None:
        raise EvidenceNotFound("observation not found")
    record = {
        "id": db.uid("evl_"), "observation_id": observation_id,
        "policy_digest": str(policy_digest or "")[:64],
        "policy_revision": str(policy_revision or "")[:120],
        "engine_version": str(engine_version or "")[:40], "result": result,
        "rationale": str(rationale or "")[:4000], "reviewer": str(reviewer or "system")[:120],
        "decided_at": utcnow(),
    }
    db.insert("evaluations", record)
    return record


def latest_evaluations(observation_ids: list[str]) -> dict[str, dict]:
    if not observation_ids:
        return {}
    marks = ",".join("?" for _ in observation_ids)
    rows = db.query(
        f"SELECT * FROM evaluations WHERE observation_id IN ({marks}) "
        # rowid breaks same-second ties deterministically (ids are random).
        f"ORDER BY decided_at DESC, rowid DESC", observation_ids)
    out: dict[str, dict] = {}
    for row in rows:
        out.setdefault(row["observation_id"], row)
    return out


# ----------------------------------------------------------------------- issue

def ensure_issue(project_id: str, *, asset_identity: str, control: str, scope: str = "",
                 title: str = "", severity: str = "info",
                 aliases: Iterable[tuple[str, str]] = ()) -> dict:
    """Upsert the canonical issue and record producer-specific aliases."""
    _project(project_id)
    key = canonical_issue_key(asset_identity, control, scope)
    row = db.query_one("SELECT * FROM issues WHERE project_id = ? AND canonical_key = ?",
                       (project_id, key))
    if row is None:
        record = {
            "id": db.uid("iss_"), "project_id": project_id, "key_version": KEY_VERSION,
            "canonical_key": key, "title": str(title or "")[:300],
            "severity": str(severity or "info")[:20], "status": "open", "owner": "",
            "due_date": "", "created_at": utcnow(), "updated_at": utcnow(),
        }
        db.insert("issues", record)
        row = record
    for alias, source in aliases:
        alias = str(alias or "").strip()[:200]
        if not alias:
            continue
        db.execute(
            "INSERT OR IGNORE INTO issue_aliases (issue_id, alias, source, first_seen) "
            "VALUES (?, ?, ?, ?)",
            (row["id"], alias, str(source or "")[:60], utcnow()))
    return row


def issue_aliases(issue_id: str) -> list[dict]:
    return db.query("SELECT * FROM issue_aliases WHERE issue_id = ? ORDER BY alias",
                    (issue_id,))


# -------------------------------------------------------------------- coverage

def _ratio(numerator: int, denominator: int) -> float | None:
    return None if denominator <= 0 else round(numerator / denominator * 100, 1)


def assurance_metrics(expected: int, excluded: int = 0, passed: int = 0, failed: int = 0,
                      unknown: int = 0, disputed: int = 0, manual: int = 0) -> dict:
    """Prompt 01 section 8: mutually exclusive buckets that must reconcile.

    Returns ``None`` ratios (rendered as "unavailable") instead of 0% or 100% when
    the denominator is empty, so an empty assessment never looks perfect.
    """
    counts = {"expected": expected, "excluded": excluded, "passed": passed,
              "failed": failed, "unknown": unknown, "disputed": disputed, "manual": manual}
    for name, value in counts.items():
        if not isinstance(value, int) or value < 0:
            raise EvidenceError(f"{name} must be a non-negative integer")
    if expected != excluded + passed + failed + unknown + disputed + manual:
        raise EvidenceError("coverage does not reconcile: "
                            "expected must equal excluded+passed+failed+unknown+disputed+manual")
    applicable = expected - excluded
    return {
        "counts": counts,
        "applicable": applicable,
        "coverage": _ratio(passed + failed, applicable),
        "pass_rate": _ratio(passed, passed + failed),
        "demonstrated_pass": _ratio(passed, applicable),
        "available": applicable > 0,
    }


def project_coverage(project_id: str, stale_days: int = 30) -> dict:
    """Evidence coverage an operator can act on: totals, staleness, gaps."""
    _project(project_id)
    assessments = db.query(
        "SELECT outcome, authentication, COUNT(*) AS c FROM assessments "
        "WHERE project_id = ? GROUP BY outcome, authentication", (project_id,))
    domains = db.query(
        """SELECT o.domain AS domain, COUNT(*) AS c FROM observations o
           JOIN artifacts a ON a.id = o.artifact_id
           JOIN assessments s ON s.id = a.assessment_id
           WHERE s.project_id = ? GROUP BY o.domain""", (project_id,))
    stale_before = datetime.now(timezone.utc).timestamp() - stale_days * 86400
    rows = db.query("SELECT observed_at FROM assessments WHERE project_id = ?", (project_id,))
    stale = 0
    for row in rows:
        moment = _parse_moment(row.get("observed_at"), "observed_at")
        if moment is None or moment.timestamp() < stale_before:
            stale += 1
    assets = db.query_one("SELECT COUNT(*) AS c FROM assets WHERE project_id = ?",
                          (project_id,)) or {"c": 0}
    covered = db.query_one(
        """SELECT COUNT(DISTINCT o.asset_id) AS c FROM observations o
           JOIN artifacts a ON a.id = o.artifact_id
           JOIN assessments s ON s.id = a.assessment_id
           WHERE s.project_id = ? AND o.asset_id != ''""", (project_id,)) or {"c": 0}
    return {
        "project_id": project_id,
        "assessments": [dict(row) for row in assessments],
        "observations_by_domain": {row["domain"] or "unspecified": row["c"] for row in domains},
        "stale_assessments": stale,
        "stale_after_days": stale_days,
        "assets": {"total": int(assets["c"]), "with_evidence": int(covered["c"])},
        "incomplete_domains": sorted({
            row["domain"] for row in domains if row["domain"] not in {"packages", "services"}
        }) if domains else [],
    }


# --------------------------------------------------------------- report snapshot

TEMPLATE_REVISION = "evidence-report/2"
MAX_SNAPSHOT_OBSERVATIONS = 2000
SNAPSHOT_FORMATS = {"executive": ["html"], "technical": ["html"],
                    "compliance": ["html", "json"], "remediation": ["csv", "json"]}


def evidence_digest(project_id: str) -> str:
    """Stable digest of the evidence a snapshot would freeze."""
    rows = db.query(
        """SELECT o.id, o.component, o.domain, o.fact, o.observed_at,
                  e.result, e.policy_revision
           FROM observations o
           LEFT JOIN evaluations e ON e.observation_id = o.id
           JOIN artifacts a ON a.id = o.artifact_id
           JOIN assessments s ON s.id = a.assessment_id
           WHERE s.project_id = ?
           ORDER BY o.id, e.rowid""", (project_id,))
    return hashlib.sha256(db.dumps(rows).encode("utf-8")).hexdigest()


def _snapshot_payload(project_id: str, audience: str) -> dict:
    assessments = db.query(
        "SELECT id, provider, external_ref, authentication, privilege, observed_at, "
        "coverage FROM assessments WHERE project_id = ? ORDER BY observed_at, id",
        (project_id,))
    rows = db.query(
        """SELECT o.id AS observation_id, o.asset_id, o.component, o.domain, o.fact,
                  o.observed_at, e.result, e.policy_revision, e.rationale
           FROM observations o
           LEFT JOIN evaluations e ON e.observation_id = o.id
           JOIN artifacts a ON a.id = o.artifact_id
           JOIN assessments s ON s.id = a.assessment_id
           WHERE s.project_id = ?
           ORDER BY o.id, e.rowid
           LIMIT ?""", (project_id, MAX_SNAPSHOT_OBSERVATIONS))
    issues = db.query(
        "SELECT id, canonical_key, title, severity, status, owner, due_date "
        "FROM issues WHERE project_id = ? ORDER BY severity, id", (project_id,))
    counts: dict[str, int] = {}
    for row in rows:
        key = row.get("result") or "unevaluated"
        counts[key] = counts.get(key, 0) + 1
    return {
        "project_id": project_id, "audience": audience,
        "created_at": utcnow(),
        "template_revision": TEMPLATE_REVISION,
        "evidence_digest": evidence_digest(project_id),
        "scope": {"assets": sorted({row.get("asset_id") for row in rows
                                    if row.get("asset_id")}),
                  "assessments": len(assessments)},
        "assessments": assessments, "observations": rows, "issues": issues,
        "result_counts": counts,
        "truncated": len(rows) >= MAX_SNAPSHOT_OBSERVATIONS,
    }


def _esc(value: Any) -> str:
    import html

    return html.escape(str(value if value is not None else ""), quote=True)


_HEAD = ('<!doctype html><html><head><meta charset="utf-8">'
         "<title>__TITLE__</title><style>"
         "body{font-family:system-ui,sans-serif;margin:32px;color:#111;line-height:1.45}"
         "h1{margin:0 0 4px}h2{margin-top:28px;border-bottom:1px solid #ddd;padding-bottom:4px}"
         "table{border-collapse:collapse;width:100%;margin-top:8px}"
         "td,th{border:1px solid #ccc;padding:4px 8px;font-size:12px;text-align:left}"
         ".muted{color:#555;font-size:12px}.kpi{display:inline-block;margin-right:24px}"
         ".kpi b{display:block;font-size:22px}</style></head><body>")


def _head(title: str) -> str:
    # The stylesheet contains braces, so .format() would read CSS rules as fields.
    return _HEAD.replace("__TITLE__", _esc(title))


def _domain_metrics(observations: list[dict]) -> list[dict]:
    """Per-domain §8 buckets that reconcile by construction."""
    domains: dict[str, dict[str, int]] = {}
    for row in observations:
        domain = row.get("domain") or "unspecified"
        bucket = domains.setdefault(domain, {"expected": 0, "excluded": 0, "passed": 0,
                                             "failed": 0, "unknown": 0, "disputed": 0,
                                             "manual": 0})
        bucket["expected"] += 1
        result = row.get("result") or "unknown"
        key = {"pass": "passed", "fail": "failed", "excluded": "excluded",
               "disputed": "disputed", "manual": "manual"}.get(result, "unknown")
        bucket[key] += 1
    out = []
    for domain in sorted(domains):
        metrics = assurance_metrics(**domains[domain])
        out.append({"domain": domain, **metrics})
    return out


def _render_executive(payload: dict) -> str:
    issues = payload.get("issues") or []
    failed = [issue for issue in issues if issue.get("status") != "verified_fixed"]
    counts = payload.get("result_counts") or {}
    rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            _esc(issue.get("id")), _esc(issue.get("title")), _esc(issue.get("severity")),
            _esc(issue.get("owner") or "unassigned"), _esc(issue.get("due_date") or "—"))
        for issue in failed[:50])
    assessments = payload.get("assessments") or []
    auth = ", ".join(sorted({str(a.get("authentication")) for a in assessments})) or "none"
    return (_head("Executive review")
            + f"<h1>Executive review</h1><p class='muted'>Template {_esc(payload.get('template_revision'))} · "
              f"evidence {_esc(str(payload.get('evidence_digest'))[:16])} · "
              f"{_esc(payload.get('created_at'))}</p>"
            + "<h2>What we assessed</h2>"
            + f"<p class='kpi'><b>{len(assessments)}</b>assessments</p>"
              f"<p class='kpi'><b>{len(payload.get('scope', {}).get('assets') or [])}</b>assets with evidence</p>"
              f"<p class='kpi'><b>{counts.get('pass', 0)}</b>passed checks</p>"
              f"<p class='kpi'><b>{counts.get('fail', 0)}</b>failed checks</p>"
              f"<p class='kpi'><b>{counts.get('unknown', 0)}</b>unknown</p>"
            + f"<p>Authentication assurance recorded: {_esc(auth)}.</p>"
            + "<h2>What needs a decision</h2>"
            + ("<table><thead><tr><th>Issue</th><th>Title</th><th>Severity</th>"
               "<th>Owner</th><th>Due</th></tr></thead><tbody>" + rows + "</tbody></table>"
               if rows else "<p>No open issues recorded in this snapshot.</p>")
            + "<h2>What we could not assess</h2>"
            + f"<p>{counts.get('unknown', 0)} checks are unknown and are not counted as passes. "
              "Absence of a finding is not evidence of absence.</p>"
            + "<p class='muted'>This snapshot freezes the evidence as of its creation; later "
              "evidence does not change it.</p></body></html>")


def _render_technical(payload: dict) -> str:
    rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            _esc(item.get("component")), _esc(item.get("domain")),
            _esc(item.get("result") or "unevaluated"), _esc(item.get("policy_revision")),
            _esc(item.get("rationale")), _esc(item.get("observed_at")))
        for item in (payload.get("observations") or []))
    return (_head("Technical assessment")
            + f"<h1>Technical assessment</h1><p class='muted'>{_esc(payload.get('created_at'))} · "
              f"template {_esc(payload.get('template_revision'))}</p>"
            + "<h2>Observations and decisions</h2>"
            + ("<table><thead><tr><th>Rule</th><th>Domain</th><th>Result</th>"
               "<th>Policy revision</th><th>Rationale</th><th>Observed</th></tr></thead><tbody>"
               + rows + "</tbody></table>" if rows else "<p>No observations.</p>")
            + "<h2>Assessment runs</h2><table><thead><tr><th>Provider</th><th>Reference</th>"
              "<th>Authentication</th><th>Privilege</th><th>Observed</th></tr></thead><tbody>"
            + "".join("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                _esc(a.get("provider")), _esc(a.get("external_ref")),
                _esc(a.get("authentication")), _esc(a.get("privilege")),
                _esc(a.get("observed_at"))) for a in (payload.get("assessments") or []))
            + "</tbody></table></body></html>")


def _render_compliance(payload: dict) -> str:
    metrics = _domain_metrics(payload.get("observations") or [])
    rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            _esc(item["domain"]), item["counts"]["expected"], item["counts"]["passed"],
            item["counts"]["failed"], item["counts"]["unknown"],
            "unavailable" if item["coverage"] is None else f"{item['coverage']}%")
        for item in metrics)
    revisions = sorted({str(item.get("policy_revision") or "unspecified")
                        for item in payload.get("observations") or []})
    return (_head("Compliance evidence")
            + "<h1>Compliance evidence</h1><p class='muted'>Policy coverage only. This is not a "
              "certification claim and does not cover organisational obligations.</p>"
            + "<h2>Coverage by domain</h2>"
            + ("<table><thead><tr><th>Domain</th><th>Expected</th><th>Passed</th>"
               "<th>Failed</th><th>Unknown</th><th>Assessment coverage</th></tr></thead><tbody>"
               + rows + "</tbody></table>" if rows else "<p>No evaluated checks.</p>")
            + f"<h2>Policy revisions</h2><p>{_esc(', '.join(revisions) or 'none recorded')}</p>"
            + "<p class='muted'>A zero denominator is shown as 'unavailable', never as 100%.</p>"
              "</body></html>")


def _render_compliance_json(payload: dict) -> str:
    metrics = _domain_metrics(payload.get("observations") or [])
    document = {
        "schema": "assay-compliance-evidence/1",
        "evidence_digest": payload.get("evidence_digest"),
        "template_revision": payload.get("template_revision"),
        "created_at": payload.get("created_at"),
        "domains": metrics,
        "policy_revisions": sorted({str(item.get("policy_revision") or "unspecified")
                                    for item in payload.get("observations") or []}),
        "limitations": ["technical evidence only", "no certification claim"],
    }
    return json.dumps(document, indent=2, sort_keys=True)


def _render_remediation_json(payload: dict) -> str:
    affected: dict[str, int] = {}
    for row in payload.get("observations") or []:
        if row.get("result") == "fail":
            affected[row.get("component") or ""] = affected.get(
                row.get("component") or "", 0) + 1
    document = {
        "schema": "assay-remediation-register/1",
        "evidence_digest": payload.get("evidence_digest"),
        "created_at": payload.get("created_at"),
        "issues": [
            {"id": issue.get("id"), "rule": issue.get("title"),
             "severity": issue.get("severity"), "status": issue.get("status"),
             "owner": issue.get("owner"), "due_date": issue.get("due_date"),
             "affected_instances": affected.get(
                 (issue.get("title") or "").split("] ")[-1], 0)}
            for issue in (payload.get("issues") or [])
        ],
    }
    return json.dumps(document, indent=2, sort_keys=True)


def _render_remediation_csv(payload: dict) -> str:
    import csv
    import io

    from .csvsafe import safe_row

    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow(["issue_id", "rule", "severity", "status", "owner", "due_date"])
    for issue in payload.get("issues") or []:
        writer.writerow(list(safe_row([issue.get("id"), issue.get("title"),
                                       issue.get("severity"), issue.get("status"),
                                       issue.get("owner"), issue.get("due_date")])))
    return buffer.getvalue()


_RENDERERS = {
    ("executive", "html"): _render_executive,
    ("technical", "html"): _render_technical,
    ("compliance", "html"): _render_compliance,
    ("compliance", "json"): _render_compliance_json,
    ("remediation", "csv"): _render_remediation_csv,
    ("remediation", "json"): _render_remediation_json,
}


def render_snapshot_html(payload: dict) -> str:
    """Backwards-compatible helper: the HTML rendering for a payload's audience."""
    audience = payload.get("audience") if payload.get("audience") in SNAPSHOT_FORMATS \
        else "technical"
    format_name = "html" if "html" in SNAPSHOT_FORMATS[audience] else SNAPSHOT_FORMATS[audience][0]
    return _RENDERERS[(audience, format_name)](payload)


def create_report_snapshot(project_id: str, *, audience: str = "technical",
                           filters: dict | None = None) -> dict:
    """Freeze evidence into the audience-specific artifact set for that audience."""
    from .. import config

    _project(project_id)
    if audience not in SNAPSHOT_FORMATS:
        raise EvidenceError(f"unsupported audience: {audience}")
    payload = _snapshot_payload(project_id, audience)
    snapshot_id = db.uid("snp_")
    directory = config.REPORTS_DIR / "snapshots"
    directory.mkdir(parents=True, exist_ok=True)

    artifacts = []
    for format_name in SNAPSHOT_FORMATS[audience]:
        body = _RENDERERS[(audience, format_name)](payload).encode("utf-8")
        path = directory / f"{snapshot_id}.{format_name}"
        path.write_bytes(body)
        artifacts.append({"format": format_name, "path": str(path),
                          "sha256": hashlib.sha256(body).hexdigest(),
                          "size": len(body)})
    primary = artifacts[0]
    # Freeze the artifact list with the payload so a download or re-render can be
    # checked against exactly what was produced at snapshot time.
    payload["artifacts"] = artifacts
    record = {
        "id": snapshot_id, "project_id": project_id,
        "scope": db.dumps(payload["scope"]),
        "filters": db.dumps(filters or {}),
        "template_revision": TEMPLATE_REVISION,
        "evidence_digest": payload["evidence_digest"], "audience": audience,
        "created_at": payload["created_at"], "path": primary["path"],
        "sha256": primary["sha256"], "payload": db.dumps(payload),
    }
    db.insert("report_snapshots", record)
    db.audit("evidence.snapshot_created",
             f"audience={audience} formats={[a['format'] for a in artifacts]} "
             f"digest={payload['evidence_digest'][:12]}", project_id=project_id)
    return {**{key: value for key, value in record.items() if key != "payload"},
            "artifacts": artifacts, "primary_format": primary["format"],
            "formats": [artifact["format"] for artifact in artifacts]}


def get_report_snapshot(project_id: str, snapshot_id: str) -> dict:
    row = db.query_one("SELECT * FROM report_snapshots WHERE id = ? AND project_id = ?",
                       (snapshot_id, project_id))
    if not row:
        raise EvidenceNotFound("report snapshot not found in this project")
    return row


def list_report_snapshots(project_id: str) -> list[dict]:
    _project(project_id)
    rows = db.query(
        "SELECT id, project_id, audience, template_revision, evidence_digest, "
        "created_at, sha256 FROM report_snapshots WHERE project_id = ? "
        "ORDER BY created_at DESC, id DESC", (project_id,))
    for row in rows:
        snapshot = db.query_one("SELECT payload FROM report_snapshots WHERE id = ?",
                                (row["id"],)) or {}
        payload = db.loads(snapshot.get("payload"), {})
        row["formats"] = [artifact["format"] for artifact in payload.get("artifacts", [])
                          or []] or ["html"]
    return rows


# ----------------------------------------------------------------------- issues

ISSUE_STATUSES = {"open", "triaged", "assigned", "accepted_risk", "mitigated",
                  "verified_fixed", "false_positive"}


def list_issues(project_id: str, *, status: str | None = None,
                severity: str | None = None, limit: int = 100,
                offset: int = 0) -> dict:
    _project(project_id)
    where = ["project_id = ?"]
    params: list[Any] = [project_id]
    if status:
        where.append("status = ?")
        params.append(status)
    if severity:
        where.append("severity = ?")
        params.append(severity)
    clause = " AND ".join(where)
    total = db.query_one(f"SELECT COUNT(*) AS c FROM issues WHERE {clause}", params)
    rows = db.query(f"SELECT * FROM issues WHERE {clause} ORDER BY created_at DESC, id DESC "
                    f"LIMIT ? OFFSET ?", (*params, max(1, min(500, limit)), max(0, offset)))
    return {"items": rows, "total": int(total["c"]) if total else 0,
            "limit": limit, "offset": offset}


def update_issue(project_id: str, issue_id: str, *, status: str | None = None,
                 owner: str | None = None, due_date: str | None = None) -> dict:
    row = db.query_one("SELECT * FROM issues WHERE id = ? AND project_id = ?",
                       (issue_id, project_id))
    if not row:
        raise EvidenceNotFound("issue not found in this project")
    changes: dict[str, Any] = {}
    if status is not None:
        if status not in ISSUE_STATUSES:
            raise EvidenceError(f"unsupported issue status: {status}")
        changes["status"] = status
    if owner is not None:
        changes["owner"] = str(owner)[:120]
    if due_date is not None:
        text = str(due_date).strip()
        if text:
            _parse_moment(text, "due_date")
        changes["due_date"] = text
    if not changes:
        return row
    changes["updated_at"] = utcnow()
    db.update("issues", issue_id, changes)
    db.audit("evidence.issue_updated", f"{issue_id} {sorted(changes)}", project_id=project_id)
    return db.query_one("SELECT * FROM issues WHERE id = ?", (issue_id,))


# ---------------------------------------------------------------- review expiry

def expire_reviews(at: Any = None) -> int:
    """Reopen findings whose latest manual review has expired (Q10).

    The expired review stays in history; a new system entry records the reopening,
    and the decision is reversed only for dispositions that can expire
    (accepted risk / mitigated). Returns the number of findings reopened.
    """
    moment = _parse_moment(at, "at") or datetime.now(timezone.utc)
    rows = db.query(
        """SELECT r.* FROM finding_reviews r
           JOIN (SELECT finding_id, MAX(rowid) AS newest FROM finding_reviews
                 GROUP BY finding_id) latest ON latest.newest = r.rowid""")
    reopened = 0
    for row in rows:
        expires = _parse_moment(row.get("expires_at"), "expires_at")
        if expires is None or expires > moment:
            continue
        finding = db.query_one("SELECT * FROM findings WHERE id = ?", (row["finding_id"],))
        if not finding:
            continue
        current = db.normalize_status(finding.get("status"))
        db.insert("finding_reviews", {
            "id": db.uid("frv_"), "finding_id": finding["id"], "actor": "system",
            "decision": "manual", "rationale": "review expired; reopened for evidence review",
            "status_before": current, "status_after": "open" if current in
            {"accepted_risk", "mitigated"} else current,
            "created_at": utcnow(), "expires_at": "",
        })
        if current in {"accepted_risk", "mitigated"}:
            db.update("findings", finding["id"], {"status": "open"})
        db.audit("finding.review_expired",
                 f"{finding['id']} was {current}; reopened", project_id=finding.get("project_id"))
        reopened += 1
    return reopened


# ------------------------------------------------------------- content registry

CONTENT_LICENSES = {"permitted", "restricted", "unknown"}


def register_content(*, platform: str, product: str, benchmark: str, revision: str,
                     edition: str = "", release: str = "", profile: str = "",
                     title: str = "", checksum: str = "",
                     license_status: str = "unknown", source_url: str = "",
                     reviewer: str = "", notes: str = "") -> dict:
    """Register an authorised CIS/benchmark content revision (prompt 01 §5).

    A registration starts as a draft; only a named reviewer can mark it reviewed,
    because publishing a profile is a licensing and accuracy decision.
    """
    if platform not in {"linux", "windows", "cloud"}:
        raise EvidenceError("platform must be linux, windows or cloud")
    if license_status not in CONTENT_LICENSES:
        raise EvidenceError(f"unsupported license status: {license_status}")
    checksum = str(checksum or "").strip().lower()
    if checksum and (len(checksum) != 64 or any(c not in "0123456789abcdef" for c in checksum)):
        raise EvidenceError("checksum must be 64 lowercase hex characters")
    existing = db.query_one(
        "SELECT * FROM content_registry WHERE platform = ? AND product = ? AND release = ? "
        "AND benchmark = ? AND revision = ? AND profile = ?",
        (platform, product, release, benchmark, revision, profile))
    if existing:
        return existing
    record = {
        "id": db.uid("cnt_"), "platform": platform, "product": str(product)[:120],
        "edition": str(edition)[:120], "release": str(release)[:60],
        "profile": str(profile)[:120], "benchmark": str(benchmark)[:160],
        "revision": str(revision)[:40], "title": str(title)[:200],
        "checksum": checksum, "license_status": license_status,
        "source_url": str(source_url)[:500], "reviewer": str(reviewer)[:120],
        "reviewed_at": "", "status": "draft", "notes": str(notes)[:2000],
        "created_at": utcnow(),
    }
    db.insert("content_registry", record)
    db.audit("content.registered", f"{product} {benchmark} {revision} "
                                   f"license={license_status}")
    return record


def list_content(product: str = "", status: str = "") -> dict:
    where, params = [], []
    if product:
        where.append("product = ?")
        params.append(product)
    if status:
        where.append("status = ?")
        params.append(status)
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    rows = db.query(f"SELECT * FROM content_registry {clause} "
                    f"ORDER BY created_at DESC, id DESC", params)
    return {"items": rows, "total": len(rows)}


def review_content(content_id: str, *, reviewer: str, approve: bool,
                   notes: str = "") -> dict:
    row = db.query_one("SELECT * FROM content_registry WHERE id = ?", (content_id,))
    if not row:
        raise EvidenceNotFound("content registration not found")
    reviewer = str(reviewer or "").strip()
    if not reviewer:
        raise EvidenceError("a named reviewer is required")
    if approve and row.get("license_status") != "permitted":
        raise EvidenceConflict("content may not be approved while its license is "
                               f"{row.get('license_status')}")
    changes = {"reviewer": reviewer[:120], "reviewed_at": utcnow(),
               "status": "reviewed" if approve else "rejected",
               "notes": str(notes or row.get("notes") or "")[:2000]}
    db.update("content_registry", content_id, changes)
    db.audit("content.reviewed", f"{content_id} {'approved' if approve else 'rejected'} "
                                 f"by {reviewer}")
    return db.query_one("SELECT * FROM content_registry WHERE id = ?", (content_id,))
