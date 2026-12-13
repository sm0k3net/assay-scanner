"""Bounded software snapshots from existing inventory and management exports."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import date, datetime, timezone
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    StrictBool,
    StrictInt,
    StringConstraints,
    model_validator,
)

from .. import db
from . import eol

Label = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)
]
Evidence = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)
]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Software(Record):
    name: Label
    version: Label
    architecture: Label = "unspecified"
    update_version: Label | None = None
    advisories: list[Label] = Field(default_factory=list, max_length=50)
    support_end: date | None = None
    reference: HttpUrl | None = None

    @model_validator(mode="after")
    def provenance(self):
        if self.update_version == self.version:
            raise ValueError("An offered update must differ from the installed version")
        if self.reference or self.update_version or self.advisories or self.support_end:
            if (
                not self.reference
                or self.reference.scheme != "https"
                or self.reference.username
                or self.reference.password
            ):
                raise ValueError(
                    "Lifecycle and advisory claims require an HTTPS reference without credentials"
                )
        return self


class Check(Record):
    rule: Label
    title: Label
    expected: StrictBool | StrictInt | Label | None = None
    actual: StrictBool | StrictInt | Label | None = None
    evidence: Evidence | None = None
    applicable: StrictBool = True

    def outcome(self):
        if not self.applicable:
            return "excluded" if self.evidence else "unknown"
        if not self.evidence or self.actual is None or self.expected is None:
            return "unknown"
        if type(self.expected) is not type(self.actual):
            return "unknown"
        return "pass" if self.expected == self.actual else "fail"


class Baseline(Record):
    profile_digest: str | None = Field(None, pattern="^[a-f0-9]{64}$")
    benchmark: Label
    revision: Label
    profile: Label
    expected_rules: int = Field(ge=1, le=100000, strict=True)
    checks: list[Check] = Field(max_length=2000)

    @model_validator(mode="after")
    def unique_rules(self):
        if len(self.checks) > self.expected_rules or len(
            {c.rule for c in self.checks}
        ) != len(self.checks):
            raise ValueError(
                "Rule identifiers must be unique and within the declared profile size"
            )
        return self

    def results(self):
        counts = Counter(c.outcome() for c in self.checks)
        assessed = counts["pass"] + counts["fail"]
        missing = self.expected_rules - len(self.checks)
        return {
            "benchmark": self.benchmark,
            "revision": self.revision,
            "profile": self.profile,
            "expected": self.expected_rules,
            "assessed": assessed,
            "passed": counts["pass"],
            "failed": counts["fail"],
            "excluded": counts["excluded"],
            "unknown": counts["unknown"] + missing,
            "checks": [dict(c.model_dump(), result=c.outcome()) for c in self.checks],
        }


def identity(item):
    return item.name.casefold(), item.architecture.casefold()


class Setting(Record):
    service: Label | None = None
    name: Label
    value: StrictBool | StrictInt | Label
    evidence: Evidence


class Snapshot(Record):
    settings: list[Setting] = Field(default_factory=list, max_length=5000)
    host: Label
    platform: Literal["linux", "windows"]
    product: Label
    release: Label
    observed_at: datetime
    complete: bool = Field(strict=True)
    packages: list[Software] = Field(max_length=10000)
    baseline: Baseline | None = None

    @model_validator(mode="after")
    def validate_snapshot(self):
        if self.observed_at.tzinfo is None or self.observed_at > datetime.now(
            timezone.utc
        ):
            raise ValueError("Use a timestamp with timezone no later than now")
        self.observed_at = self.observed_at.astimezone(timezone.utc)
        if len({identity(p) for p in self.packages}) != len(self.packages):
            raise ValueError("Duplicate software name and architecture")
        if len({(s.service, s.name) for s in self.settings}) != len(self.settings):
            raise ValueError("Duplicate configuration observation")
        if not self.packages and (
            self.complete or not (self.baseline or self.settings)
        ):
            raise ValueError("Empty collections cannot establish package coverage")
        return self


def save(asset, snapshot: Snapshot, *, scan_id=None):
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        return store_snapshot(conn, asset, snapshot, scan_id=scan_id)


def store_snapshot(conn, asset, snapshot, *, scan_id=None, source="management"):
    if snapshot.host.casefold().rstrip(".") != asset["host"].casefold().rstrip("."):
        raise ValueError("The observation does not match the asset")
    source = "ssh" if scan_id else source
    encoded = json.dumps(
        snapshot.model_dump(
            mode="json", exclude={} if snapshot.settings else {"settings"}
        ),
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    stamp = snapshot.observed_at.isoformat(timespec="microseconds")
    if not conn.execute(
        "SELECT 1 FROM assets WHERE id=? AND project_id=? AND host=?",
        (asset["id"], asset["project_id"], asset["host"]),
    ).fetchone():
        raise ValueError("Asset changed during import")
    latest = conn.execute(
        "SELECT id, observed, digest FROM inventory_history WHERE asset_id=? AND source=? "
        "ORDER BY observed DESC LIMIT 1",
        (asset["id"], source),
    ).fetchone()
    if latest and not scan_id and stamp <= latest["observed"]:
        if latest["digest"] == digest:
            return latest["id"]
        raise ValueError("An equal or newer observation already exists")
    row_id = db.uid("inv_")
    conn.execute(
        "INSERT INTO inventory_history(id,asset_id,source,observed,scan_id,digest,payload) "
        "VALUES(?,?,?,?,?,?,?)",
        (row_id, asset["id"], source, stamp, scan_id, digest, encoded),
    )
    conn.execute(
        "INSERT INTO audit(id,ts,actor,action,detail,scan_id,project_id) VALUES(?,?,?,?,?,?,?)",
        (
            db.uid("aud_"),
            db.now(),
            "pipeline" if scan_id else "operator",
            "inventory.saved",
            f"{asset['id']} {source} sha256={digest}",
            scan_id,
            asset["project_id"],
        ),
    )
    return row_id


def lifecycle(product, release, today):
    record = eol.lookup(product, release)
    if not record:
        return {"state": "unknown"}
    end = date.fromisoformat(record["eol_date"])
    return {
        "state": "review" if end <= today else "listed",
        "end": end.isoformat(),
        "source": record["source"],
        "branch": record["version"],
    }


def summarize(row, previous=None, today=None):
    today = today or datetime.now(timezone.utc).date()
    snap = Snapshot.model_validate_json(row["payload"])
    result = {
        "id": row["id"],
        "source": row["source"],
        "scan_id": row["scan_id"],
        "observed_at": row["observed"],
        "digest": row["digest"],
        "complete": snap.complete,
        "platform": snap.platform,
        "product": snap.product,
        "release": snap.release,
        "age_days": (today - snap.observed_at.date()).days,
        "os_support": lifecycle(snap.product, snap.release, today),
        "baseline": snap.baseline.results() if snap.baseline else None,
        "count": len(snap.packages),
        "previous": None,
        "removed": [],
    }
    old = {}
    if previous:
        prior = Snapshot.model_validate_json(previous["payload"])
        if prior.platform == snap.platform and prior.complete and snap.complete:
            old = {identity(p): p for p in prior.packages}
            result["previous"] = previous["observed"]
            current = {identity(p) for p in snap.packages}
            result["removed"] = [
                p.model_dump(mode="json") for k, p in old.items() if k not in current
            ]
    items = []
    for p in snap.packages:
        before = old.get(identity(p))
        change = "uncompared"
        if result["previous"]:
            change = (
                "added"
                if not before
                else "changed"
                if before.version != p.version
                else "unchanged"
            )
        items.append(
            dict(
                p.model_dump(mode="json"),
                change=change,
                previous_version=before.version if before else None,
                past_support=bool(p.support_end and p.support_end <= today),
            )
        )
    result["packages"] = items
    result["totals"] = {
        "updates": sum(bool(p.update_version) for p in snap.packages),
        "advisory_matches": sum(bool(p.advisories) for p in snap.packages),
        "past_support": sum(p["past_support"] for p in items),
        "unknown_support": sum(not p.support_end for p in snap.packages),
        "added": sum(p["change"] == "added" for p in items),
        "changed": sum(p["change"] == "changed" for p in items),
    }
    return result


def current(asset_id, source):
    rows = db.query(
        "SELECT * FROM inventory_history WHERE asset_id=? AND source=? "
        "ORDER BY observed DESC,id DESC LIMIT 2",
        (asset_id, source),
    )
    if not rows:
        return None
    from .policies import Review

    asset = db.query_one("SELECT project_id FROM assets WHERE id=?", (asset_id,))
    if not asset:
        return None
    review = Review(asset["project_id"])
    snap = Snapshot.model_validate_json(rows[0]["payload"])
    result = review.enrich(summarize(*rows), snap)
    if len(rows) == 2 and (result.get("configuration") or source in ("oval", "xccdf")):
        prior = Snapshot.model_validate_json(rows[1]["payload"])
        if (prior.platform, prior.product, prior.release) == (
            snap.platform,
            snap.product,
            snap.release,
        ):
            old = review.enrich(summarize(rows[1]), prior)
            for key in ("configuration", "baseline"):
                current = result.get(key)
                previous = old.get(key)
                if (
                    not current
                    or not previous
                    or any(
                        current[k] != previous[k]
                        for k in ("benchmark", "profile", "revision", "basis")
                    )
                    or current["basis"] != "project profile"
                ):
                    continue
                statuses = {c["rule"]: c["result"] for c in previous["checks"]}
                current["compared_at"] = rows[1]["observed"]
                for check in current["checks"]:
                    check["prior"] = statuses.get(check["rule"])
    return result
