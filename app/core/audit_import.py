"""Read single-host XCCDF and OVAL compliance results offline."""

import hashlib
from xml.etree.ElementTree import ParseError

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException
from pydantic import ValidationError

from .. import db
from .inventory import Baseline, Check, Snapshot, store_snapshot
from .monitoring import canonical, fingerprint
from .policies import Review

NS = "{http://checklists.nist.gov/xccdf/1.2}"


def one(parent, name):
    nodes = parent.findall(NS + name)
    if len(nodes) != 1:
        raise ValueError(f"Expected one {name}")
    return nodes[0]


def parse(xml):
    try:
        root = fromstring(xml.encode("utf-8"), forbid_dtd=True)
    except (DefusedXmlException, ParseError, LookupError, UnicodeError) as exc:
        raise ValueError("Invalid or unsafe XML") from exc
    return root


ARF = "{http://scap.nist.gov/schema/asset-reporting-format/1.1}"
OVAL = "{http://oval.mitre.org/XMLSchema/oval-results-5}"


def report_content(root, tags):
    if root.tag != ARF + "asset-report-collection":
        return root
    matches = [
        node
        for node in root.findall(ARF + "reports/" + ARF + "report/" + ARF + "content/*")
        if node.tag in tags
    ]
    if len(matches) != 1:
        raise ValueError(
            "Expected exactly one matching ARF report. Export one system and assessment at a time."
        )
    return matches[0]


def _xccdf(asset, xml, root, review):
    root = report_content(root, {NS + "Benchmark", NS + "TestResult"})
    if root.tag == NS + "Benchmark":
        test = one(root, "TestResult")
        benchmark = root.get("id")
        revision = (one(root, "version").text or "").strip()
        if test.get("version") and test.get("version") != revision:
            raise ValueError("Conflicting benchmark version")
        refs = test.findall(NS + "benchmark")
        if len(refs) > 1 or (refs and refs[0].get("id", benchmark) != benchmark):
            raise ValueError("Conflicting benchmark ID")
    elif root.tag == NS + "TestResult":
        test = root
        benchmark = one(test, "benchmark").get("id")
        revision = test.get("version")
        if not benchmark or not revision:
            raise ValueError("Standalone TestResult requires benchmark ID and version")
    else:
        raise ValueError("Expected XCCDF 1.2 Benchmark or TestResult")
    target = (one(test, "target").text or "").strip()
    if canonical(target) != canonical(asset["host"]):
        raise ValueError("Target does not match asset")
    profile = one(test, "profile").get("idref")
    matches = [
        p
        for p in review.profiles.values()
        if (p.benchmark, p.revision, p.profile) == (benchmark, revision, profile)
    ]
    if len(matches) != 1 or not all(
        r.expected is True and not r.oval_version for r in matches[0].rules
    ):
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
    return prepare(
        asset, p, checks, test.get("end-time"), digest, len(seen - known), "xccdf"
    )


def prepare(asset, p, checks, stamp, digest, unmapped, source):
    try:
        snap = Snapshot(
            host=asset["host"],
            platform=p.platform,
            product=p.product,
            release=p.release,
            observed_at=stamp,
            complete=False,
            packages=[],
            baseline=Baseline(
                profile_digest=fingerprint(p.model_dump(mode="json")),
                benchmark=p.benchmark,
                revision=p.revision,
                profile=p.profile,
                expected_rules=len(p.rules),
                checks=checks,
            ),
        )
    except ValidationError as exc:
        raise ValueError("Invalid audit metadata or end time") from exc
    return (
        source,
        snap,
        {"matched": len(checks), "unmapped": unmapped, "digest": digest},
    )


def _oval(asset, xml, root, review):
    root = report_content(root, {OVAL + "oval_results"})
    r = OVAL
    d = "{http://oval.mitre.org/XMLSchema/oval-definitions-5}"
    s = "{http://oval.mitre.org/XMLSchema/oval-system-characteristics-5}"
    common = "{http://oval.mitre.org/XMLSchema/oval-common-5}"

    def single(parent, path):
        items = parent.findall(path)
        if len(items) != 1:
            raise ValueError("Expected one generator timestamp, system and target")
        return (items[0].text or "").strip()

    if root.tag != r + "oval_results":
        raise ValueError("Expected OVAL 5 results")
    stamp = single(root, r + "generator/" + common + "timestamp")
    systems = root.findall(r + "results/" + r + "system")
    if len(systems) != 1:
        raise ValueError("Expected one system")
    system = systems[0]
    host = single(
        system,
        s
        + "oval_system_characteristics/"
        + s
        + "system_info/"
        + s
        + "primary_host_name",
    )
    if canonical(host) != canonical(asset["host"]):
        raise ValueError("Target does not match asset")
    versions = {}
    for definition in root.findall(
        d + "oval_definitions/" + d + "definitions/" + d + "definition"
    ):
        key = definition.get("id")
        if not key or key in versions or definition.get("class") != "compliance":
            raise ValueError("Expected unique compliance definitions only")
        versions[key] = definition.get("version")
    rows = system.findall(r + "definitions/" + r + "definition")
    if not 1 <= len(rows) <= 2000:
        raise ValueError("Expected 1 to 2000 results")
    digest = hashlib.sha256(xml.encode()).hexdigest()
    values = {}
    for row in rows:
        key = row.get("definition_id")
        outcome = row.get("result")
        if (
            key in values
            or key not in versions
            or not row.get("version")
            or versions[key] != row.get("version")
        ):
            raise ValueError("Ambiguous or unmatched definition")
        if outcome not in {
            "true",
            "false",
            "error",
            "unknown",
            "not evaluated",
            "not applicable",
        }:
            raise ValueError("Invalid OVAL result")
        values[key] = outcome
    matches = [
        p
        for p in review.profiles.values()
        if all(rule.oval_version for rule in p.rules)
        and any(rule.rule in values for rule in p.rules)
    ]
    if len(matches) != 1:
        raise ValueError("Expected one matching versioned OVAL profile")
    p = matches[0]
    checks = []
    for rule in p.rules:
        key = rule.rule
        if key not in values:
            continue
        if str(rule.oval_version) != versions[key]:
            raise ValueError("Definition version differs from project policy")
        outcome = values[key]
        checks.append(
            Check(
                rule=key,
                title=rule.title,
                expected=True,
                actual={"true": True, "false": False}.get(outcome),
                applicable=outcome != "not applicable",
                evidence=f"OVAL v{versions[key]} {outcome} · SHA-256 {digest}",
            )
        )
    return prepare(asset, p, checks, stamp, digest, len(values) - len(checks), "oval")


def ingest_scap(asset, xml, only=None):
    """Prepare every requested result before writing any of the collection."""
    root = parse(xml)
    review = Review(asset["project_id"])
    tags = {root.tag}
    if root.tag == ARF + "asset-report-collection":
        tags = {
            n.tag
            for n in root.findall(
                ARF + "reports/" + ARF + "report/" + ARF + "content/*"
            )
        }
    parts = []
    if only == "xccdf" or (
        only is None and tags & {NS + "TestResult", NS + "Benchmark"}
    ):
        parts.append(_xccdf(asset, xml, root, review))
    if only == "oval" or (only is None and OVAL + "oval_results" in tags):
        parts.append(_oval(asset, xml, root, review))
    if not parts:
        raise ValueError("No supported XCCDF or OVAL result")
    if len({(s.platform, s.product.casefold(), s.release) for _, s, _ in parts}) != 1:
        raise ValueError("The result profiles disagree on the host platform or release")
    sources = {}
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        current = conn.execute(
            "SELECT digest FROM inventory_policies WHERE project_id=? AND kind='review'",
            (asset["project_id"],),
        ).fetchone()
        if not current or current["digest"] != review.digest:
            raise ValueError("Project policy changed during import")
        for kind, snapshot, receipt in parts:
            row_id = store_snapshot(conn, asset, snapshot, source=kind)
            sources[kind] = dict(receipt, id=row_id)
    return {"sources": sources}


def ingest(asset, xml):
    return ingest_scap(asset, xml, "xccdf")["sources"]["xccdf"]


def ingest_oval(asset, xml):
    return ingest_scap(asset, xml, "oval")["sources"]["oval"]
