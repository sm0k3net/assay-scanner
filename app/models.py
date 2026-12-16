"""Pydantic request/response models."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, Field, field_validator, StrictInt

# v3 lifecycle plus the two v2 legacy values (normalized on write/read):
#   accepted -> accepted_risk, confirmed -> triaged
FINDING_STATUSES = [
    "open", "triaged", "assigned", "accepted_risk", "mitigated",
    "verified_fixed", "false_positive", "accepted", "confirmed",
]

ASSET_CRITICALITIES = ["critical", "high", "medium", "low"]
ASSET_EXPOSURES = ["external", "internal", "dmz", "partner", "unknown"]


def _iso_date_or_none(value: str | None) -> str | None:
    """Accept an ISO date/datetime, an empty string (clear) or None."""
    if value is None:
        return value
    text = str(value).strip()
    if not text:
        return ""
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("due_date must be an ISO date (YYYY-MM-DD) or datetime") from exc
    return value


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    client: str = ""
    description: str = ""
    tags: list[str] = Field(default_factory=list)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    client: str | None = None
    description: str | None = None
    status: Literal["active", "archived"] | None = None
    tags: list[str] | None = None


class TargetCreate(BaseModel):
    kind: str | None = None
    value: str | None = None
    values: list[str] | None = None
    label: str = ""
    tags: list[str] = Field(default_factory=list)

    @field_validator("kind")
    @classmethod
    def _kind(cls, v: str | None) -> str | None:
        if v is None:
            return v
        allowed = {"domain", "ip", "cidr", "range", "url"}
        if v not in allowed:
            raise ValueError(f"kind must be one of {sorted(allowed)}")
        return v


class TargetValidate(BaseModel):
    values: list[str] = Field(default_factory=list)


class Authorization(BaseModel):
    confirmed: bool = False
    note: str = ""


class ScanCreate(BaseModel):
    project_id: str
    name: str | None = None
    profile: Literal["quick", "standard", "deep", "custom"] = "standard"
    target_ids: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    credential_ids: list[str] = Field(default_factory=list, max_length=20)
    scan_type: Literal["vulnerability", "infrastructure", "cloud"] = "vulnerability"
    options: dict[str, Any] = Field(default_factory=dict)
    authorization: Authorization = Field(default_factory=Authorization)


class FindingUpdate(BaseModel):
    status: Literal[
        "open", "triaged", "assigned", "accepted_risk", "mitigated",
        "verified_fixed", "false_positive", "accepted", "confirmed",
    ] | None = None
    confidence: Literal["confirmed", "likely", "informational"] | None = None
    owner: str | None = Field(default=None, max_length=120)
    due_date: str | None = None
    note: str | None = None
    ticket_ref: str | None = Field(default=None, max_length=240)
    triage_reason: str | None = Field(default=None, max_length=2000)
    acceptance_ref: str | None = Field(default=None, max_length=500)
    acceptance_expires: str | None = None
    acceptance_approved_by: str | None = Field(default=None, max_length=160)

    @field_validator("due_date")
    @classmethod
    def _due_date(cls, v: str | None) -> str | None:
        return _iso_date_or_none(v)

    @field_validator("acceptance_expires")
    @classmethod
    def _acceptance_expiry(cls, v: str | None) -> str | None:
        return _iso_date_or_none(v)


class ReportRequest(BaseModel):
    format: Literal["html", "csv", "pdf"] = "html"


class SettingsUpdate(BaseModel):
    executor_mode: Literal["auto", "docker", "host"] | None = None
    docker_container: str | None = None


# ------------------------------------------------------------------ assets


class AssetUpdate(BaseModel):
    owner: str | None = Field(default=None, max_length=120)
    criticality: Literal["critical", "high", "medium", "low"] | None = None
    exposure: Literal["external", "internal", "dmz", "partner", "unknown"] | None = None
    tags: list[str] | None = None


# ------------------------------------------------------------- credentials


class CredentialCreate(BaseModel):
    # Secret material is intentionally unconstrained by validation: FastAPI
    # echoes invalid inputs in 422 bodies, and a secret must never be echoed.
    # `app.core.credentials` validates presence/length with a 400 instead.
    name: str = Field(min_length=1, max_length=120)
    username: str = Field(min_length=1, max_length=120)
    auth_type: Literal["password", "key", "windows", "aws", "azure", "http"] = "password"
    secret: str = ""
    passphrase: str | None = None
    target: str = Field(default="", max_length=300)
    port: int = Field(default=22, ge=1, le=65535)


class CredentialUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    username: str | None = Field(default=None, min_length=1, max_length=120)
    auth_type: Literal["password", "key", "windows", "aws", "azure", "http"] | None = None
    secret: str | None = None
    passphrase: str | None = None
    target: str | None = Field(default=None, max_length=300)
    port: int | None = Field(default=None, ge=1, le=65535)


# --------------------------------------------------------------- schedules


class ScheduleLimits(BaseModel):
    expires_at: AwareDatetime | None = None
    weekdays: list[StrictInt] = Field(default_factory=lambda: list(range(7)), min_length=1, max_length=7)

    @field_validator("weekdays")
    @classmethod
    def allowed_days(cls, value):
        if len(set(value)) != len(value) or not set(value) <= set(range(7)):
            raise ValueError("Choose distinct UTC weekdays from Monday (0) to Sunday (6)")
        return sorted(value)


class ScheduleCreate(ScheduleLimits):
    authorization: Authorization = Field(default_factory=Authorization)
    project_id: str
    name: str = Field(min_length=1, max_length=120)
    profile: Literal["quick", "standard", "deep", "custom"] = "standard"
    target_ids: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)
    interval_hours: int = Field(default=24, ge=1, le=24 * 365)
    enabled: bool = True


class ScheduleUpdate(ScheduleLimits):
    authorization: Authorization | None = None
    name: str | None = Field(default=None, min_length=1, max_length=120)
    profile: Literal["quick", "standard", "deep", "custom"] | None = None
    target_ids: list[str] | None = None
    tools: list[str] | None = None
    options: dict[str, Any] | None = None
    interval_hours: int | None = Field(default=None, ge=1, le=24 * 365)
    enabled: bool | None = None


# --------------------------------------------------------------------------
# Assessment assurance (engineering prompt 01)
# --------------------------------------------------------------------------

class AuthorizationCreate(BaseModel):
    """Dated authorization over an explicit asset set."""

    purpose: str = Field(default="", max_length=500)
    approver: str = Field(default="", max_length=200)
    hosts: list[str] = Field(min_length=1, max_length=1024)
    effective_from: AwareDatetime | None = None
    effective_to: AwareDatetime | None = None
    limitations: str = Field(default="", max_length=2000)

    @field_validator("hosts")
    @classmethod
    def _clean_hosts(cls, value: list[str]) -> list[str]:
        cleaned = [str(item).strip()[:300] for item in value if str(item).strip()]
        if not cleaned:
            raise ValueError("at least one asset is required")
        return cleaned


class EvidenceArtifactIn(BaseModel):
    model_config = {"extra": "forbid"}

    sha256: str = Field(pattern="^[a-f0-9]{64}$")
    content_type: str = Field(default="", max_length=120)
    size: int = Field(default=0, ge=0, le=64 * 1024 * 1024)
    schema_version: str = Field(default="", max_length=60)
    verification: Literal["digest-only", "signature-verified", "unverified"] = "digest-only"
    retention_class: str = Field(default="standard", max_length=60)
    redacted: bool = False


class EvidenceObservationIn(BaseModel):
    model_config = {"extra": "forbid"}

    asset_id: str = Field(default="", max_length=80)
    component: str = Field(default="", max_length=300)
    domain: str = Field(default="", max_length=80)
    fact: dict[str, Any] = Field(default_factory=dict)
    units: str = Field(default="", max_length=40)
    evidence_ref: str = Field(default="", max_length=500)
    limitations: list[str] = Field(default_factory=list, max_length=50)
    observed_at: AwareDatetime | None = None


class EvidenceEvaluationIn(BaseModel):
    model_config = {"extra": "forbid"}

    observation_index: int = Field(ge=0)
    result: Literal["pass", "fail", "unknown", "excluded", "disputed", "manual"]
    policy_revision: str = Field(default="", max_length=120)
    policy_digest: str = Field(default="", max_length=64)
    engine_version: str = Field(default="", max_length=40)
    rationale: str = Field(default="", max_length=4000)


class EvidenceAttestation(BaseModel):
    """Provider signature over the run/endpoint/digest claim (HMAC-SHA256)."""

    model_config = {"extra": "forbid"}

    signature: str = Field(pattern="^[a-f0-9]{64}$")


class EvidenceCancellation(BaseModel):
    """Provider-reported cancellation; only an acknowledged one is effective."""

    model_config = {"extra": "forbid"}

    requested: bool = False
    acknowledged: bool = False


class EvidenceCommit(BaseModel):
    """A normalized receipt. ``authentication`` deliberately cannot be
    ``attested``: assurance is calculated server-side from verified provenance."""

    model_config = {"extra": "forbid"}

    provider: str = Field(min_length=1, max_length=120)
    external_ref: str = Field(min_length=1, max_length=200)
    authorization_id: str | None = Field(default=None, max_length=80)
    observed_at: AwareDatetime | None = None
    declared_scope: list[str] = Field(default_factory=list, max_length=1000)
    authentication: Literal["unverified", "failed", "not_applicable"] = "unverified"
    privilege: Literal["sufficient", "limited", "unknown"] = "unknown"
    coverage: dict[str, str] = Field(default_factory=dict)
    artifact: EvidenceArtifactIn
    observations: list[EvidenceObservationIn] = Field(default_factory=list, max_length=5000)
    evaluations: list[EvidenceEvaluationIn] = Field(default_factory=list, max_length=5000)
    attestation: EvidenceAttestation | None = None
    cancellation: EvidenceCancellation | None = None


class IssueUpdate(BaseModel):
    model_config = {"extra": "forbid"}

    status: Literal["open", "triaged", "assigned", "accepted_risk", "mitigated",
                    "verified_fixed", "false_positive"] | None = None
    owner: str | None = Field(default=None, max_length=120)
    due_date: str | None = Field(default=None, max_length=40)


class ReportSnapshotCreate(BaseModel):
    model_config = {"extra": "forbid"}

    audience: Literal["executive", "technical", "compliance", "remediation"] = "technical"
    filters: dict[str, Any] = Field(default_factory=dict)


class FindingReview(BaseModel):
    """Append-only review decision on a finding (prompt 01 section 4)."""

    model_config = {"extra": "forbid"}

    decision: Literal["pass", "fail", "unknown", "excluded", "disputed", "manual",
                      "open", "triaged", "assigned", "accepted_risk", "mitigated",
                      "verified_fixed", "false_positive"] = "manual"
    rationale: str = Field(default="", max_length=4000)
    actor: str = Field(default="operator", max_length=120)
    expected_status: str | None = Field(default=None, max_length=40)
    expires_at: AwareDatetime | None = None


class ContentRegistration(BaseModel):
    """Authorised benchmark content revision (prompt 01 §5)."""

    model_config = {"extra": "forbid"}

    platform: Literal["linux", "windows", "cloud"]
    product: str = Field(min_length=1, max_length=120)
    benchmark: str = Field(min_length=1, max_length=160)
    revision: str = Field(min_length=1, max_length=40)
    edition: str = Field(default="", max_length=120)
    release: str = Field(default="", max_length=60)
    profile: str = Field(default="", max_length=120)
    title: str = Field(default="", max_length=200)
    checksum: str = Field(default="", max_length=64)
    license_status: Literal["permitted", "restricted", "unknown"] = "unknown"
    source_url: str = Field(default="", max_length=500)
    reviewer: str = Field(default="", max_length=120)
    notes: str = Field(default="", max_length=2000)


class ContentReview(BaseModel):
    model_config = {"extra": "forbid"}

    reviewer: str = Field(min_length=1, max_length=120)
    approve: bool = True
    notes: str = Field(default="", max_length=2000)
