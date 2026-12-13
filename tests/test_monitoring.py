import json
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import config, db
from app.core import monitoring
from app.main import app

samples = Path(__file__).parents[1] / "docs/samples"


def sample(name):
    return json.loads((samples / f"{name}.json").read_text())


@pytest.fixture
def site():
    with TestClient(app, headers={"X-API-Key": "test-only-key"}) as c:
        pid = c.post("/api/projects", json={"name": "monitor demo"}).json()["id"]
        url = f"/api/projects/{pid}"
        assert c.post(
            url + "/targets",
            json={
                "values": [
                    "finance.example.test",
                    "server.example.test",
                    "192.0.2.0/30",
                ]
            },
        ).is_success
        yield c, pid, url + "/monitoring"
        c.delete(url)
        for table in ("inventory_events", "inventory_feeds", "inventory_policies"):
            assert not db.query(f"SELECT * FROM {table} WHERE project_id=?", (pid,))


def test_zone_isolation_and_absence(site):
    c, pid, url = site
    feed = sample("feed")

    def submit(day, devices, complete=True, zone="internal"):
        result = c.post(
            url + "/feeds",
            json=dict(
                feed,
                devices=devices,
                observed_at=f"2025-01-{day:02d}T00:00:00Z",
                complete=complete,
                zone=zone,
            ),
        )
        assert result.is_success, result.text
        return [x["kind"] for x in result.json()["events"]]

    hosts = feed["devices"]
    assert submit(1, hosts) == ["new", "outside_scope"]
    assert submit(1, hosts) == []
    assert submit(2, [], zone="external") == []
    assert submit(2, [], False) == []
    assert submit(3, []) == []
    assert submit(4, [], False) == []
    assert submit(5, []) == ["missing"]
    assert submit(6, []) == []
    hosts[0]["services"][0]["release"] = "4"
    assert submit(7, hosts) == ["returned", "services_changed", "outside_scope"]
    assert c.post(url + "/feeds", json=feed).status_code == 409
    assert len(db.query("SELECT * FROM targets WHERE project_id=?", (pid,))) == 3
    assert [
        r["host"]
        for r in db.query("SELECT host FROM assets WHERE project_id=?", (pid,))
    ] == ["finance.example.test"]
    summary = c.get(url).json()
    assert len(summary["feeds"]) == 2 and summary["unacknowledged"] == 6
    assert all(f["overdue"] for f in summary["feeds"])
    events = c.get(url + "/events?limit=2").json()
    assert events["next"] and len(events["items"]) == 2
    eid = events["items"][0]["id"]
    assert (
        c.post(url.replace(pid, "other") + f"/events/{eid}/acknowledge").status_code
        == 404
    )
    assert c.post(url + f"/events/{eid}/acknowledge").is_success
    assert c.get(url).json()["unacknowledged"] == 5
    assert len(c.get(url + "/events?open_only=false").json()["items"]) == 6


def test_management_and_policy(site):
    c, pid, url = site
    feed = sample("feed")
    inventory = sample("management")
    inventory["baseline"]["checks"].append(
        dict(rule="LOG-02", title="retention", expected=5, actual=25, evidence="record")
    )
    feed["devices"][0].update(
        inventory=inventory, product=inventory["product"], release=inventory["release"]
    )
    feed["devices"].append({"host": "192.0.2.1"})
    assert c.post(url + "/feeds", json=feed).is_success
    aid = db.query_one(
        "SELECT id FROM assets WHERE project_id=? AND host=?", (pid, inventory["host"])
    )["id"]
    path = f"/api/assets/{aid}/inventory"
    policy = sample("policy")
    entry = policy["support"][0]
    today = datetime.now(timezone.utc).date()
    entry["review_due"] = (today + timedelta(days=365)).isoformat()
    policy["support"].append(
        dict(entry, kind="package", product="Example Desktop", release="3.2")
    )
    assert c.put(url + "/policy", json=policy).is_success
    assert (
        c.put(url + "/policy", json=dict(policy, support=[entry, entry])).status_code
        == 422
    )
    data = c.get(path).json()
    assert data["snapshot"]["baseline"]["failed"] == 2
    assert data["items"][0]["support"]["state"] == "conflict"
    assert data["snapshot"]["totals"]["past_support"] == 0
    life = c.get(url + "/lifecycle?state=conflict").json()
    assert life["total"] == 1 and life["items"][0]["product"] == "Example Desktop"
    assert life["counts"]["review"] == 1
    assert "Demo policy 1" in c.get(path + "/report").text
    devices = c.get(url).json()["feeds"][0]["devices"]
    assert len([d for d in devices if d["in_scope"]]) == 2
    web = next(d for d in devices if d["host"] == inventory["host"])
    assert web["services"][0]["support"]["state"] == "review"
    entry["review_due"] = today.isoformat()
    assert c.put(url + "/policy", json=policy).is_success
    web = next(
        d
        for d in c.get(url).json()["feeds"][0]["devices"]
        if d["host"] == inventory["host"]
    )
    assert web["services"][0]["support"]["state"] == "stale"


@pytest.mark.parametrize("platform", ["windows", "linux"])
def test_benchmark_result(site, platform):
    c, pid, url = site
    aid = db.uid("ast_")
    db.insert("assets", dict(id=aid, project_id=pid, host="server.example.test"))
    path = f"/api/assets/{aid}/inventory"
    xml = (samples / "audit.xml").read_text()

    def submit(text):
        return c.post(path + "/xccdf", json={"xml": text})

    assert submit(xml).status_code == 422
    policy = sample("policy")
    profile = policy["profiles"][1]
    profile.update(platform=platform, product="Example " + platform)
    profile["rules"].append(dict(rule="absent", title="Missing test", expected=True))
    assert c.put(url + "/policy", json=policy).is_success
    for text in [
        xml.replace("server.example", "other.example"),
        "<!DOCTYPE foo>" + xml,
        xml.replace("1.0", "2.0"),
        xml.replace('idref="audit"', 'idref="retention"'),
    ]:
        assert submit(text).status_code == 422
    assert submit(xml).is_success
    snap = c.get(path + "?source=xccdf").json()["snapshot"]
    assert snap["platform"] == platform and snap["baseline"]["unknown"] == 2
    assert snap["baseline"]["passed"] == 1
    assert "XCCDF pass" in c.get(path + "/report?source=xccdf").text
    assert c.get(path).json()["snapshot"] is None


def test_spool(site, tmp_path, monkeypatch):
    c, pid, url = site
    monkeypatch.setattr(config, "INVENTORY_INBOX", str(tmp_path))
    (tmp_path / "bad.json").write_text("broken")
    (tmp_path / "good.json").write_text(
        json.dumps(dict(project_id=pid, feed=sample("feed")))
    )
    monitoring.process_inbox()
    assert len(list(tmp_path.glob("*.rejected"))) == 1
    assert not (tmp_path / "good.json").exists()
    assert c.get(url).json()["unacknowledged"] == 2


def test_invalid_rollback(site):
    c, pid, url = site
    feed = sample("feed")
    feed["devices"].append(dict(host="FINANCE.EXAMPLE.TEST."))
    assert c.post(url + "/feeds", json=feed).status_code == 422
    feed["devices"] = [
        dict(host="finance.example.test"),
        dict(host="server.example.test", inventory=sample("management")),
    ]
    assert c.post(url + "/feeds", json=feed).status_code == 422
    assert c.get(url).json()["feeds"] == []


def test_oversize_and_partial_service(site):
    c, _, url = site
    assert (
        c.post(url + "/feeds", content=b"x" * (8 * 1024 * 1024 + 1)).status_code == 413
    )
    feed = sample("feed")
    assert c.post(url + "/feeds", json=feed).is_success
    feed.update(observed_at="2025-01-04T00:00:00Z", complete=False)
    feed["devices"][0]["services"] = []
    assert c.post(url + "/feeds", json=feed).json()["events"] == []
    feed.update(observed_at="2025-01-05T00:00:00Z", complete=True)
    assert (
        c.post(url + "/feeds", json=feed).json()["events"][0]["kind"]
        == "services_changed"
    )


def test_csv_preview_and_graph(site):
    c, pid, url = site
    csv = dict(
        name="managed",
        zone="internal",
        observed_at="2025-01-01T12:00:00Z",
        text="host,port,service,version\nServer.example.test,443,Web,2\nserver.example.test.,443,Web,2\nother.example.test,,,",
    )
    preview = c.post(url + "/csv", json=csv)
    assert preview.json() == dict(
        hosts=2, services=1, matched=1, outside=["other.example.test"]
    )
    assert not c.get(url).json()["feeds"]
    csv["commit"] = True
    assert (
        c.post(
            url + "/csv",
            json=dict(csv, text=csv["text"] + "\nserver.example.test,443,Mail,3"),
        ).status_code
        == 409
    )
    assert c.post(url + "/csv", json=csv).is_success
    assets = c.get("/api/assets", params=dict(project_id=pid)).json()["items"]
    assert len(assets) == 1 and assets[0]["service_count"] == 1
    detail = c.get("/api/assets/" + assets[0]["id"]).json()
    assert detail["services"][0]["source"] == "internal/managed"
    graph = c.get(f"/api/projects/{pid}/topology").json()
    assert graph["stats"]["services"] == 1
    assert any(n.get("port") == 443 for n in graph["nodes"])


def test_oval_control_evidence(site):
    c, pid, url = site
    aid = db.uid("ast_")
    db.insert("assets", dict(id=aid, project_id=pid, host="server.example.test"))
    path = f"/api/assets/{aid}/inventory"
    policy = sample("policy")
    assert c.put(url + "/policy", json=policy).is_success
    xml = (samples / "oval.xml").read_text()
    for old, new in [
        ("server.example", "other.example"),
        ("compliance", "vulnerability"),
        ('version="2"', 'version="3"'),
        ("false", "bad"),
        ("<oval_results", "<!DOCTYPE foo><oval_results"),
    ]:
        assert (
            c.post(path + "/oval", json={"xml": xml.replace(old, new)}).status_code
            == 422
        )
    result = c.post(path + "/oval", json={"xml": xml})
    assert result.is_success, result.text
    data = c.get(path + "?source=oval").json()["snapshot"]["baseline"]
    assert data["failed"] == data["unknown"] == 1
    assert len(data["controls"]) == 7
    assert (
        next(r["result"] for r in data["controls"] if r["framework"] == "PCI DSS")
        == "fail"
    )
    html = c.get(path + "/report?source=oval").text
    assert "Control evidence" in html and "Suggested action" in html
    assert "Software register" not in html
    index = c.get(
        "/api/reports/inventory", params={"project_id": pid, "q": "Audit records"}
    ).json()
    assert index["total"] == 1 and index["items"][0]["asset_id"] == aid
    policy["profiles"][-1]["rules"][0]["oval_version"] = 4
    assert c.put(url + "/policy", json=policy).is_success
    assert "Control evidence" not in c.get(path + "/report?source=oval").text


def test_restricted_schedule(site, monkeypatch):
    from app.core import scheduler

    c, pid, url = site
    friday = datetime(2025, 1, 3, 10, tzinfo=timezone.utc)
    monkeypatch.setattr(scheduler, "utcnow", lambda: friday)
    payload = dict(
        name="Review",
        project_id=pid,
        authorization={"confirmed": True},
        weekdays=[0, 1, 2, 3, 4],
        expires_at="2025-01-07T10:00:00Z",
    )
    assert c.post("/api/schedules", json=dict(payload, weekdays=[])).status_code == 422
    assert (
        c.post(
            "/api/schedules", json=dict(payload, expires_at="2025-01-04T12:00:00Z")
        ).status_code
        == 400
    )
    row = c.post("/api/schedules", json=payload).json()
    assert row["next_run_at"] == "2025-01-06T10:00:00+00:00"
    path = "/api/schedules/" + row["id"]
    monkeypatch.setattr(scheduler, "utcnow", lambda: friday + timedelta(days=1))
    assert (
        c.patch(path, json={"name": "Review 2"}).json()["next_run_at"]
        == row["next_run_at"]
    )
    assert c.patch(path, json={"expires_at": None}).status_code == 400
    assert c.post(path + "/run-now").status_code == 400
    monkeypatch.setattr(scheduler, "utcnow", lambda: friday + timedelta(days=4))
    monkeypatch.setattr(
        scheduler, "due_schedules", lambda _: [scheduler._row(row["id"])]
    )
    assert scheduler.process_due() == []
    assert not c.get(path).json()["enabled"]
    assert c.post(path + "/run-now").status_code == 400


def test_benchmark_draft():
    from scripts.benchmark_profile import draft

    xml = """<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="internal">
    <version>2</version><Profile id="managed"/>
    <Group><Rule id="r1"><title>Test <b>logging</b></title></Rule></Group>
    </Benchmark>"""
    manifest = dict(
        platform="windows",
        product="Desktop",
        release="1",
        benchmark="internal",
        revision="2",
        profile="managed",
        rules=[{"rule": "r1", "controls": {"SOC 2": ["Demo"]}}],
    )
    rule = draft(xml, manifest).profiles[0].rules[0]
    assert rule.title == "Test logging" and rule.expected is True
    for change in (
        dict(revision="3"),
        dict(rules=[{"rule": "missing"}]),
        dict(rules=manifest["rules"] * 2),
    ):
        with pytest.raises(ValueError):
            draft(xml, dict(manifest, **change))


@pytest.mark.parametrize("platform", ["linux", "windows"])
def test_host_review(site, platform):
    c, pid, url = site
    aid = db.uid("ast_")
    db.insert("assets", dict(id=aid, project_id=pid, host="finance.example.test"))
    path = f"/api/assets/{aid}/inventory"
    policy = sample("host-policy")
    assert c.put(url + "/policy", json=policy).is_success
    profile = next(p for p in policy["host_profiles"] if p["platform"] == platform)
    snap = sample("management")
    snap.update(
        platform=platform,
        product=profile["product"],
        release=profile["release"],
        complete=False,
    )
    svc = profile["rules"][0]["name"]
    fact = dict(service=svc, name="running", value=False, evidence="Export record 5")
    snap["settings"] = [
        fact,
        dict(name="audit_retention_days", value=90, evidence="Export record 6"),
    ]
    assert c.post(path, json=dict(snap, settings=[fact, fact])).status_code == 422
    assert c.post(path, json=snap).is_success

    def checks():
        data = c.get(path).json()["snapshot"]["configuration"]
        return {v["rule"]: v for v in data["checks"]}

    result = checks()
    assert result["AUD-01"]["result"] == "fail"
    assert result["AUD-02"]["result"] == "pass"
    assert result["PKG-01"]["result"] == "pass"
    assert result["PKG-02"]["result"] == "unknown"
    snap.update(observed_at="2025-02-01T12:00:00Z", complete=True)
    fact["value"] = True
    assert c.post(path, json=snap).is_success
    result = checks()
    assert result["PKG-02"]["result"] == "pass"
    current = c.get(path).json()
    coverage = current["snapshot"]["configuration"]["coverage"]
    assert coverage["version_checks"] == 1 and coverage["matched_settings"] == 2
    assert c.get(path + "?view=unmapped").json()["total"] == 0
    assert c.get(path + "?view=mismatch").json()["total"] == 0
    assert result["AUD-01"]["prior"] == "fail" and result["AUD-01"]["result"] == "pass"
    assert "fail → pass" in c.get(path + "/report").text
    row = c.get(
        "/api/assets", params={"project_id": pid, "os_family": platform}
    ).json()["items"][0]
    assert row["os_source"] == "management" and row["os_name"] == profile["product"]


def test_arf_and_standalone(site):
    c, pid, url = site
    aid = db.uid("ast_")
    db.insert("assets", dict(id=aid, project_id=pid, host="server.example.test"))
    path = f"/api/assets/{aid}/inventory/"
    assert c.put(url + "/policy", json=sample("policy")).is_success
    xml = (samples / "audit.xml").read_text()
    test = (
        xml[xml.index("<TestResult") : xml.index("</Benchmark>")]
        .replace(
            "<TestResult id=",
            '<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2" version="1.0" id=',
        )
        .replace("<profile", '<benchmark id="example_baseline"/><profile')
    )

    def arf(*nodes):
        content = "".join(
            "<report><content>" + n + "</content></report>" for n in nodes
        )
        return (
            '<asset-report-collection xmlns="http://scap.nist.gov/schema/asset-reporting-format/1.1"><reports>'
            + content
            + "</reports></asset-report-collection>"
        )

    assert c.post(path + "xccdf", json={"xml": arf(test, test)}).status_code == 422
    assert (
        c.post(
            path + "xccdf", json={"xml": test.replace('version="1.0"', "")}
        ).status_code
        == 422
    )
    assert c.post(path + "xccdf", json={"xml": test}).is_success
    newer = test.replace("2025-02", "2025-03")
    both = arf(newer, (samples / "oval.xml").read_text())
    receipt = c.post(path + "scap", json={"xml": both})
    assert receipt.is_success, receipt.text
    assert set(receipt.json()["sources"]) == {"xccdf", "oval"}
    for kind in ("oval", "xccdf"):
        assert c.post(path + kind, json={"xml": both}).is_success
    # A newer XCCDF and an older OVAL must roll back together.
    mixed = both.replace("2025-03", "2025-04").replace("2025-02", "2024-02")
    assert c.post(path + "scap", json={"xml": mixed}).status_code == 422
    assert (
        c.get(path.rstrip("/") + "?source=xccdf")
        .json()["snapshot"]["observed_at"]
        .startswith("2025-03")
    )


def test_source_stream_profile_selection():
    from scripts.benchmark_profile import draft

    xml = """<data-stream-collection xmlns="http://scap.nist.gov/schema/scap/source/1.2">
    <component><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="checklist">
    <version>1</version><Profile id="base"><select idref="disabled" selected="false"/></Profile>
    <Profile id="level" extends="base"><select idref="added" selected="true"/></Profile>
    <Group id="disabled"><Rule id="nested"/></Group>
    <Rule id="default"/><Rule id="added" selected="false"/>
    </Benchmark></component></data-stream-collection>"""
    args = dict(
        benchmark="checklist",
        revision="1",
        profile="level",
        platform="linux",
        product="Example",
        release="1",
        rules="profile",
    )
    assert {r.rule for r in draft(xml, args).profiles[0].rules} == {"default", "added"}
    for invalid in [
        xml.replace('extends="base"', 'extends="level"'),
        xml.replace('idref="added"', 'idref="missing"'),
    ]:
        with pytest.raises(ValueError):
            draft(invalid, args)
