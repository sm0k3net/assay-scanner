"""Independent profile definitions and exact lifecycle overrides for each project."""

from datetime import date, datetime, timezone
from typing import Literal

from pydantic import Field, HttpUrl, StrictBool, StrictInt, model_validator

from .. import db
from .inventory import Baseline, Check, Label, Record, lifecycle
from .monitoring import encode, fingerprint, project


class Rule(Record):
    rule: Label
    title: Label
    expected: StrictBool | StrictInt | Label
    controls: dict[
        Literal["PCI DSS", "HIPAA", "GDPR", "ISO 27001", "SOC 2", "SOX"], list[Label]
    ] = Field(default_factory=dict)
    remediation: Label | None = None
    oval_version: int | None = Field(None, strict=True, gt=0)
    comparison: Literal["eq", "ge", "le"] = "eq"

    @model_validator(mode="after")
    def typed(self):
        if sum(map(len, self.controls.values())) > 32:
            raise ValueError("Too many control references")
        if self.oval_version and self.expected is not True:
            raise ValueError("OVAL compliance checks require true")
        if self.comparison != "eq" and type(self.expected) is not int:
            raise ValueError("Thresholds require integers")
        return self


class Profile(Record):
    platform: Literal["windows", "linux"]
    product: Label
    release: Label
    benchmark: Label
    revision: Label
    profile: Label
    rules: list[Rule] = Field(min_length=1, max_length=2000)

    def key(self):
        return (
            self.platform,
            self.product.casefold(),
            self.release,
            self.benchmark,
            self.revision,
            self.profile,
        )

    @model_validator(mode="after")
    def unique(self):
        if len({bool(r.oval_version) for r in self.rules}) > 1:
            raise ValueError("Use a separate profile for OVAL definitions")
        if len({r.rule for r in self.rules}) != len(self.rules):
            raise ValueError("Duplicate profile rule")
        return self

    def assess(self, submitted):
        values = {c.rule: c for c in submitted.checks}
        checks = []
        for rule in self.rules:
            item = values.pop(rule.rule, None)
            checks.append(
                Check(
                    rule=rule.rule,
                    title=rule.title,
                    expected=rule.expected,
                    actual=item.actual if item else None,
                    evidence=item.evidence if item else None,
                    applicable=item.applicable if item else True,
                )
            )
        result = Baseline(
            benchmark=self.benchmark,
            profile=self.profile,
            revision=self.revision,
            expected_rules=len(checks),
            checks=checks,
        ).results()
        for rule, check in zip(self.rules, result["checks"]):
            check["comparison"] = rule.comparison
            if rule.comparison != "eq" and check["result"] in ("pass", "fail"):
                passed = (
                    check["actual"] >= rule.expected
                    if rule.comparison == "ge"
                    else check["actual"] <= rule.expected
                )
                check["result"] = "pass" if passed else "fail"
        groups = {}
        for rule, check in zip(self.rules, result["checks"]):
            check["remediation"] = rule.remediation
            check["controls"] = rule.controls
            for framework, refs in rule.controls.items():
                for ref in set(refs):
                    groups.setdefault((framework, ref), {})[rule.rule] = check["result"]
        priority = ["fail", "unknown", "pass", "excluded"]
        result["controls"] = [
            dict(
                framework=f,
                control=c,
                rules=list(rows),
                result=min(rows.values(), key=priority.index),
            )
            for (f, c), rows in sorted(groups.items())
        ]
        result["passed"] = sum(c["result"] == "pass" for c in result["checks"])
        result["failed"] = result["assessed"] - result["passed"]
        result["unmapped"] = sorted(values)
        result["basis"] = "project profile"
        return result


class Support(Record):
    kind: Literal["os", "service", "package"]
    product: Label
    release: Label
    support_end: date
    reference: HttpUrl
    reviewed: date
    review_due: date

    def key(self):
        return self.kind, self.product.casefold(), self.release

    @model_validator(mode="after")
    def valid(self):
        ref = self.reference
        if ref.scheme != "https" or ref.username or ref.password:
            raise ValueError("Use an HTTPS reference without credentials")
        if (
            self.reviewed > datetime.now(timezone.utc).date()
            or self.review_due <= self.reviewed
        ):
            raise ValueError("Invalid catalog review dates")
        return self


class HostRule(Rule):
    kind: Literal["package_present", "package_version", "service", "system"]
    name: Label
    setting: Label | None = None
    architecture: Label | None = None

    @model_validator(mode="after")
    def validate_selector(self):
        if self.oval_version or (self.kind == "service") != bool(self.setting):
            raise ValueError("Only service checks require a setting")
        if self.architecture and not self.kind.startswith("package"):
            raise ValueError("Architecture is for package checks")
        if self.kind == "package_present" and type(self.expected) is not bool:
            raise ValueError("Presence requires a boolean")
        if self.kind == "package_version" and type(self.expected) is not str:
            raise ValueError("Use an exact package version string")
        return self


class HostProfile(Profile):
    rules: list[HostRule] = Field(min_length=1, max_length=2000)

    def key(self):
        return self.platform, self.product.casefold(), self.release

    def evaluate(self, snapshot):
        packages = {}
        for package in snapshot.packages:
            packages.setdefault((package.name.casefold(), None), []).append(package)
            packages.setdefault(
                (package.name.casefold(), package.architecture.casefold()), []
            ).append(package)
        facts = {(f.service, f.name): f for f in snapshot.settings}
        used = set()
        examined = set()
        versioned = set()
        checks = []
        for r in self.rules:
            actual = None
            evidence = None
            if r.kind.startswith("package"):
                found = packages.get(
                    (
                        r.name.casefold(),
                        r.architecture.casefold() if r.architecture else None,
                    ),
                    [],
                )
                if r.kind == "package_present" or len(found) == 1:
                    examined.update((item.name, item.architecture) for item in found)
                if r.kind == "package_version" and len(found) == 1:
                    versioned.add((found[0].name, found[0].architecture))
                if r.kind == "package_present" and (found or snapshot.complete):
                    actual = bool(found)
                    evidence = (
                        "Inventory entry"
                        if found
                        else "Absent from complete package export"
                    )
                elif r.kind == "package_version" and len(found) == 1:
                    actual = found[0].version
                    evidence = f"Package inventory · {found[0].architecture}"
                elif len(found) > 1:
                    evidence = "Multiple architectures · specify architecture"
                elif not found:
                    evidence = (
                        "Missing version"
                        if snapshot.complete
                        else "Partial package export"
                    )
            else:
                fact = facts.get(
                    (r.name, r.setting) if r.kind == "service" else (None, r.name)
                )
                if fact:
                    actual, evidence = fact.value, fact.evidence
                    used.add((fact.service, fact.name))
            checks.append(
                Check(rule=r.rule, title=r.title, actual=actual, evidence=evidence)
            )
        result = self.assess(
            Baseline(
                benchmark=self.benchmark,
                revision=self.revision,
                profile=self.profile,
                expected_rules=len(checks),
                checks=checks,
            )
        )
        result["coverage"] = {
            "packages": len(snapshot.packages),
            "matched_packages": len(examined),
            "version_checks": len(versioned),
            "settings": len(facts),
            "matched_settings": len(used),
            "unmapped_settings": [
                dict(service=svc, name=name)
                for svc, name in facts
                if (svc, name) not in used
            ],
        }
        for rule, check in zip(self.rules, result["checks"]):
            check["kind"] = rule.kind
            check["subject"] = " · ".join(
                x
                for x in [
                    rule.kind.replace("_", " "),
                    rule.name,
                    rule.setting,
                    rule.architecture,
                ]
                if x
            )
        return result


class Policies(Record):
    host_profiles: list[HostProfile] = Field(default_factory=list, max_length=50)
    revision: Label
    support: list[Support] = Field(default_factory=list, max_length=20000)
    profiles: list[Profile] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def unique(self):
        for records in [self.support, self.profiles, self.host_profiles]:
            if len({r.key() for r in records}) != len(records):
                raise ValueError("Ambiguous policy entries")
        return self


def publish(pid, policies):
    payload = policies.model_dump(mode="json")
    digest = fingerprint(payload)
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        project(conn, pid)
        conn.execute(
            "INSERT OR REPLACE INTO inventory_policies VALUES(?,'review',?,?)",
            (pid, encode(payload), digest),
        )
        conn.execute(
            "INSERT INTO audit(id,ts,actor,action,detail,project_id) VALUES(?,?,?,?,?,?)",
            (
                db.uid("aud_"),
                db.now(),
                "operator",
                "policy.published",
                f"{policies.revision} sha256={digest}",
                pid,
            ),
        )
    return {"revision": policies.revision, "digest": digest}


class Review:
    def __init__(self, pid):
        row = db.query_one(
            "SELECT * FROM inventory_policies WHERE project_id=? AND kind='review'",
            (pid,),
        )
        self.policy = Policies.model_validate_json(row["payload"]) if row else None
        self.digest = row["digest"] if row else None
        self.support = {r.key(): r for r in self.policy.support} if row else {}
        self.profiles = {p.key(): p for p in self.policy.profiles} if row else {}
        self.today = datetime.now(timezone.utc).date()

    def lookup(self, kind, product, release):
        if not product or not release:
            return {"state": "unknown"}
        item = self.support.get((kind, product.casefold(), release))
        if not item:
            if kind == "package":
                return {"state": "unknown"}
            hint = lifecycle(product, release, self.today)
            if hint.get("end"):
                hint["days"] = (date.fromisoformat(hint["end"]) - self.today).days
                hint["basis"] = "built-in catalog hint"
                if 0 < hint["days"] <= 90:
                    hint["state"] = "ending"
            return hint
        days = (item.support_end - self.today).days
        state = (
            "stale"
            if item.review_due <= self.today
            else "review"
            if days <= 0
            else "ending"
            if days <= 90
            else "listed"
        )
        return dict(
            state=state,
            end=item.support_end.isoformat(),
            days=days,
            source=str(item.reference),
            review_due=item.review_due.isoformat(),
            basis="project catalog",
        )

    def package_support(self, pkg):
        match = self.lookup("package", pkg["name"], pkg["version"])
        end = pkg["support_end"]
        if match["state"] == "stale" or (
            end and match.get("end") and end != match["end"]
        ):
            if match["state"] != "stale":
                match["state"] = "conflict"
            pkg["support_end"] = None
        elif match.get("end"):
            pkg["support_end"] = match["end"]
        elif end:
            days = (date.fromisoformat(end) - self.today).days
            match = dict(
                state="review" if days <= 0 else "ending" if days <= 90 else "listed",
                end=end,
                source=pkg["reference"],
                basis="submitted",
            )
        return match

    def enrich(self, data, snap):
        data["policy_revision"] = self.policy.revision if self.policy else None
        data["policy_digest"] = self.digest
        data["os_support"] = self.lookup("os", snap.product, snap.release)
        if self.policy and data["source"] in ("management", "ssh"):
            key = snap.platform, snap.product.casefold(), snap.release
            profile = next(
                (p for p in self.policy.host_profiles if p.key() == key), None
            )
            if profile:
                data["configuration"] = profile.evaluate(snap)
                outcomes_by_rule = {
                    check["rule"]: check["result"]
                    for check in data["configuration"]["checks"]
                }
                by_name = {}
                for rule in profile.rules:
                    if rule.kind.startswith("package"):
                        by_name.setdefault(rule.name.casefold(), []).append(rule)
                for pkg in data["packages"]:
                    matched = [
                        r
                        for r in by_name.get(pkg["name"].casefold(), [])
                        if not r.architecture
                        or r.architecture.casefold() == pkg["architecture"].casefold()
                    ]
                    versions = [r for r in matched if r.kind == "package_version"]
                    pkg["policy"] = "unmapped"
                    if matched:
                        pkg["policy"] = "presence only"
                    if versions:
                        outcomes = {outcomes_by_rule[v.rule] for v in versions}
                        pkg["policy"] = (
                            "version mismatch"
                            if "fail" in outcomes
                            else "ambiguous"
                            if "unknown" in outcomes
                            else "version matched"
                        )
        b = snap.baseline
        if b:
            p = self.profiles.get(
                (
                    snap.platform,
                    snap.product.casefold(),
                    snap.release,
                    b.benchmark,
                    b.revision,
                    b.profile,
                )
            )
            if data["source"] in ("oval", "xccdf") and (
                not p or b.profile_digest != fingerprint(p.model_dump(mode="json"))
            ):
                data["baseline"]["basis"] = (
                    "Original export only · profile changed or unavailable"
                )
            elif p:
                data["baseline"] = p.assess(b)
            else:
                data["baseline"]["basis"] = "submitted values"
        for pkg in data["packages"]:
            match = self.package_support(pkg)
            pkg["support"] = match
            pkg["past_support"] = match["state"] == "review"
        data["totals"].update(
            past_support=sum(p["past_support"] for p in data["packages"]),
            unknown_support=sum(not p["support_end"] for p in data["packages"]),
        )
        return data


def observations(pid):
    """Stream last known records, preserving source disagreements and observation dates."""
    import json
    from .monitoring import dashboard

    review = Review(pid)
    feeds = dashboard(pid, review)["feeds"]
    for feed in feeds:
        for device in feed["devices"]:
            if not device["in_scope"]:
                continue
            common = dict(
                host=device["host"],
                asset_id=device["asset_id"],
                observed=device["last_seen"],
                source=feed["zone"] + "/" + feed["name"],
                presence=device["status"],
            )
            yield dict(
                common,
                kind="os",
                product=device.get("product"),
                release=device.get("release"),
                support=device["support"],
            )
            for service in device.get("services", []):
                yield dict(
                    common,
                    kind="service",
                    product=service["product"],
                    release=service.get("release"),
                    port=service["port"],
                    protocol=service["protocol"],
                    support=service["support"],
                )
    with db.get_conn() as conn:
        for a in conn.execute(
            "SELECT * FROM assets WHERE project_id=? ORDER BY host", (pid,)
        ):
            common = dict(
                host=a["host"],
                asset_id=a["id"],
                observed=a["last_seen"],
                source="asset record",
            )
            if not (a["source"] or "").startswith("feed:"):
                yield dict(
                    common,
                    kind="os",
                    product=a["os_name"],
                    release=a["os_version"],
                    support=review.lookup("os", a["os_name"], a["os_version"]),
                )
            for s in conn.execute(
                "SELECT * FROM asset_services WHERE asset_id=? ORDER BY port,protocol",
                (a["id"],),
            ):
                yield dict(
                    common,
                    observed=s["last_seen"],
                    kind="service",
                    product=s["product"],
                    release=s["version"],
                    port=s["port"],
                    protocol=s["protocol"],
                    support=review.lookup("service", s["product"], s["version"]),
                )
            for source in ("management", "ssh"):
                row = conn.execute(
                    """SELECT observed,payload FROM inventory_history WHERE asset_id=? AND source=?
                        AND json_array_length(payload,'$.packages')>0 ORDER BY observed DESC,id DESC LIMIT 1""",
                    (a["id"], source),
                ).fetchone()
                if not row:
                    continue
                payload = json.loads(row["payload"])
                common.update(source=source, observed=row["observed"])
                yield dict(
                    common,
                    kind="os",
                    product=payload["product"],
                    release=payload["release"],
                    support=review.lookup("os", payload["product"], payload["release"]),
                )
                for pkg in payload["packages"]:
                    yield dict(
                        common,
                        kind="package",
                        product=pkg["name"],
                        release=pkg["version"],
                        architecture=pkg["architecture"],
                        support=review.package_support(pkg),
                    )
