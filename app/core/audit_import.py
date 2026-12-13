"""Consume one exported XCCDF 1.2 Benchmark with one TestResult, entirely offline."""

import hashlib
from xml.etree.ElementTree import ParseError

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException
from pydantic import ValidationError

from .. import db
from .inventory import Baseline, Check, Snapshot, store_snapshot
from .monitoring import canonical
from .policies import Review

NS = "{http://checklists.nist.gov/xccdf/1.2}"


def one(parent, name):
    nodes = parent.findall(NS + name)
    if len(nodes) != 1:
        raise ValueError(f"Expected one {name}")
    return nodes[0]


def ingest(asset, xml):
    try:
        root = fromstring(xml.encode("utf-8"), forbid_dtd=True)
    except (DefusedXmlException, ParseError, LookupError, UnicodeError) as exc:
        raise ValueError("Invalid or unsafe XML") from exc
    if root.tag != NS + "Benchmark":
        raise ValueError("Expected XCCDF 1.2 Benchmark")
    test = one(root, "TestResult")
    target = (one(test, "target").text or "").strip()
    if canonical(target) != canonical(asset["host"]):
        raise ValueError("Target does not match asset")
    benchmark = root.get("id")
    revision = (one(root, "version").text or "").strip()
    profile = one(test, "profile").get("idref")
    review = Review(asset["project_id"])
    matches = [
        p
        for p in review.profiles.values()
        if (p.benchmark, p.revision, p.profile) == (benchmark, revision, profile)
    ]
    if len(matches) != 1 or not all(r.expected is True for r in matches[0].rules):
        raise ValueError(
            "Define one matching project profile with true expected for each rule"
        )
    p = matches[0]
    rows = test.findall(NS + "rule-result")
    if not rows or len(rows) > 2000:
        raise ValueError("Expected 1 to 2000 rule results")
    digest = hashlib.sha256(xml.encode()).hexdigest()
    checks = []
    known = {r.rule for r in p.rules}
    seen = set()
    for row in rows:
        rule = row.get("idref")
        if not rule or rule in seen:
            raise ValueError("Missing or duplicate rule ID")
        seen.add(rule)
        if rule not in known:
            continue
        result = (one(row, "result").text or "").strip()
        if result not in {
            "pass",
            "fail",
            "error",
            "unknown",
            "notapplicable",
            "notchecked",
            "notselected",
            "informational",
            "fixed",
        }:
            raise ValueError("Unknown XCCDF result")
        checks.append(
            Check(
                rule=rule,
                title=rule,
                expected=True,
                actual={"pass": True, "fail": False}.get(result),
                applicable=result != "notapplicable",
                evidence=f"XCCDF {result} · SHA-256 {digest}",
            )
        )
    if not checks:
        raise ValueError("No rules match the selected profile")
    try:
        snap = Snapshot(
            host=asset["host"],
            platform=p.platform,
            product=p.product,
            release=p.release,
            observed_at=test.get("end-time"),
            complete=False,
            packages=[],
            baseline=Baseline(
                benchmark=benchmark,
                revision=revision,
                profile=profile,
                expected_rules=len(p.rules),
                checks=checks,
            ),
        )
    except ValidationError as exc:
        raise ValueError("Invalid audit metadata or end time") from exc
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row_id = store_snapshot(conn, asset, snap, source="xccdf")
    return {
        "id": row_id,
        "matched": len(checks),
        "unmapped": len(seen - known),
        "digest": digest,
    }
