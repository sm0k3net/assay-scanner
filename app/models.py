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
    auth_type: Literal["password", "key"] = "password"
    secret: str = ""
    passphrase: str | None = None
    target: str = Field(default="", max_length=300)
    port: int = Field(default=22, ge=1, le=65535)


class CredentialUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    username: str | None = Field(default=None, min_length=1, max_length=120)
    auth_type: Literal["password", "key"] | None = None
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
