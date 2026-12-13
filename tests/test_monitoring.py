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
