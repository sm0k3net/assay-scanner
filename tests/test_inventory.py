import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import db
from app.core.assets import ingest_scan_assets
from app.core.evaluation import evaluate_finding, evaluate_summary
from app.core.reports import _authenticated_hosts
from app.main import app


@pytest.fixture
def asset():
    sample = json.loads(
        (Path(__file__).parents[1] / "docs/samples/management.json").read_text()
    )
    with TestClient(app, headers={"X-API-Key": "test-only-key"}) as client:
        pid = client.post("/api/projects", json={"name": "Review test"}).json()["id"]
        aid = db.uid("ast_")
        db.insert("assets", dict(id=aid, project_id=pid, host=sample["host"]))
        yield client, pid, aid, sample
        client.delete(f"/api/projects/{pid}")
        assert not db.query("SELECT id FROM inventory_history WHERE asset_id=?", (aid,))


def test_management_review(asset):
    client, pid, aid, data = asset
    url = f"/api/assets/{aid}/inventory"
    monitor = f"/api/projects/{pid}/inventory"
    assert client.get(monitor).json()["counts"]["missing"] == 1
    data["baseline"]["checks"][0]["evidence"] = "<script>alert(1)</script>"
    row = client.post(url, json=data)
    assert row.status_code == 200, row.text
    assert client.post(url, json=data).json() == row.json()
    assert client.get(monitor).json()["counts"]["stale"] == 1
    assert client.get(url + "?source=ssh").json()["snapshot"] is None
    result = client.get(url + "?view=advisories&q=demo-001").json()
    assert result["total"] == 1
    s = result["snapshot"]
    assert s["totals"]["past_support"] == s["totals"]["unknown_support"] == 1
    assert [s["baseline"][k] for k in ("passed", "failed", "excluded", "unknown")] == [
        1,
        1,
        1,
        1,
    ]
    report = client.get(url + "/report")
    assert (
        s["digest"] in report.text
        and "attachment" in report.headers["content-disposition"]
    )
    assert "&lt;script&gt;" in report.text and "<script>" not in report.text
    assert client.get(url + "/report?source=ssh").status_code == 404
    detail = client.get(f"/api/assets/{aid}").json()
    assert detail["os_source"] == "management"
    assert detail["os_family"] == "windows"
    assert detail["os_support"]["end"] == "2029-01-09"


def test_boundaries(asset):
    client, _, aid, data = asset
    url = f"/api/assets/{aid}/inventory"
    for patch, code in [
        ({"host": "wrong"}, 409),
        ({"observed_at": "2100-01-01T00:00:00Z"}, 422),
        ({"observed_at": "2020-01-01T00:00:00"}, 422),
        ({"secret": "private"}, 422),
        ({"packages": data["packages"] * 2}, 422),
        ({"packages": [dict(data["packages"][0], reference=None)]}, 422),
        ({"packages": []}, 422),
        ({"platform": "other"}, 422),
    ]:
        assert client.post(url, json={**data, **patch}).status_code == code
    assert client.get(url).json()["snapshot"] is None


def test_changes_and_partial(asset):
    client, _, aid, data = asset
    url = f"/api/assets/{aid}/inventory"
    data.update(platform="linux", product="Ubuntu", release="18.04")
    assert client.post(url, json=data).is_success
    data["packages"] = [
        dict(name="Example Agent", version="9"),
        dict(name="New", version="1"),
    ]
    assert client.post(url, json=data).status_code == 409
    data["observed_at"] = "2025-02-01T00:00:00Z"
    assert client.post(url, json=data).is_success
    assert {i["change"] for i in client.get(url + "?view=changes").json()["items"]} == {
        "removed",
        "changed",
        "added",
    }
    assert client.get(url + "?offset=1&limit=1").json()["items"][0]["name"] == "New"
    data.update(complete=False, packages=[], observed_at="2025-03-01T00:00:00Z")
    data["baseline"]["checks"][0]["actual"] = 1
    del data["baseline"]["checks"][1]["evidence"]
    assert client.post(url, json=data).is_success
    latest = client.get(url + "?view=changes").json()
    assert latest["total"] == 0 and latest["snapshot"]["baseline"]["unknown"] == 3


def test_ssh_import_is_partial(asset):
    client, pid, aid, data = asset
    host = data["host"]
    shared = {
        "assets": [dict(host=host, os_accuracy=99, os_name="Linux")],
        "software_snapshots": {
            host: dict(
                product="Ubuntu",
                release="18.04",
                packages=[dict(name="example", version="1")],
            )
        },
    }
    for _ in range(2):
        ingest_scan_assets(pid, "fake", shared)
    url = f"/api/assets/{aid}/inventory"
    snap = client.get(url + "?source=ssh").json()["snapshot"]
    assert snap["complete"] is False and snap["count"] == 1
    assert snap["os_support"]["state"] == "review"
    assert client.get(url).json()["snapshot"] is None


def test_no_implicit_validation_or_credential_use():
    assert evaluate_summary([{}])["validation_counts"]["observed"] == 1
    f = dict(
        tool="ssh_inventory", confidence="confirmed", validation_status="validated"
    )
    assert evaluate_finding(f)["confidence"] == "likely"
    assert (
        evaluate_finding(dict(f, evidence="log", validation_method="review"))[
            "confidence"
        ]
        == "confirmed"
    )
    step = dict(
        tool="ssh_inventory", status="completed", summary_data=dict(authenticated=True)
    )
    assert not _authenticated_hosts([step], [dict(used=True, target="host")])
    step["summary_data"]["host"] = "host"
    assert not _authenticated_hosts(
        [dict(step, status="failed"), dict(step, tool="other")], []
    )
    assert len(_authenticated_hosts([step], [])) == 1


def test_storage_failure_does_not_suppress_retry(monkeypatch):
    from app.core.pipeline import _persist_findings
    from io import StringIO

    seen, errors, saved = set(), [], []

    def reject(*args):
        raise ValueError("sensitive detail")

    row = dict(host="test.invalid", name="Observation", tool="example", severity="low")
    log = StringIO()
    monkeypatch.setattr(db, "insert", reject)
    assert _persist_findings("s", "p", [row], seen, log, errors=errors) == 0
    assert (
        errors == ["ValueError"]
        and not seen
        and "sensitive detail" not in log.getvalue()
    )
    monkeypatch.setattr(db, "insert", lambda _, data: saved.append(data))
    assert _persist_findings("s", "p", [row, row], seen, log) == 1
    assert len(saved) == 1
