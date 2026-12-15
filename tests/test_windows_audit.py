"""Windows checks: parsers, decisions and the WinRM adapter (no live host)."""
from __future__ import annotations

import types

from app import db
from app.core import checks_windows, evidence
from app.core.tools import windows_audit
from app.core.tools.base import ToolContext, ToolTarget

db.init_db()

HOSTILE_FACTS = ('{"smb1":"Enabled","defender":false,"firewall":false,"rdp":0}')
COMPLIANT_FACTS = '{"smb1":"Disabled","defender":true,"firewall":true,"rdp":1}'
HOSTILE_ACCOUNTS = "Minimum password length:                  8\n"
COMPLIANT_ACCOUNTS = "Minimum password length:                  16\n"
HOSTILE_GUEST = "Account active               Yes\n"
COMPLIANT_GUEST = "Account active               No\n"

HOSTILE = {
    checks_windows.COMMANDS["facts"]: HOSTILE_FACTS.encode(),
    checks_windows.COMMANDS["accounts"]: HOSTILE_ACCOUNTS.encode(),
    checks_windows.COMMANDS["guest"]: HOSTILE_GUEST.encode(),
}
COMPLIANT = {
    checks_windows.COMMANDS["facts"]: COMPLIANT_FACTS.encode(),
    checks_windows.COMMANDS["accounts"]: COMPLIANT_ACCOUNTS.encode(),
    checks_windows.COMMANDS["guest"]: COMPLIANT_GUEST.encode(),
}


# --------------------------------------------------------------------- parsers

def test_facts_parser_handles_bom_and_json():
    facts = checks_windows.parse_facts("\ufeff" + HOSTILE_FACTS)
    assert facts["windows.smb1"] == "enabled"
    assert facts["windows.defender_realtime"] is False
    assert facts["windows.firewall_all"] is False
    assert facts["windows.rdp_deny"] == 0


def test_account_parsers():
    assert checks_windows.parse_accounts(HOSTILE_ACCOUNTS)["windows.password_min_length"] == 8
    assert checks_windows.parse_guest(HOSTILE_GUEST)["windows.guest_enabled"] is True
    assert checks_windows.parse_guest(COMPLIANT_GUEST)["windows.guest_enabled"] is False
    assert checks_windows.parse_accounts("garbage") == {}


def test_empty_output_is_unknown():
    results = checks_windows.evaluate({})
    assert {item["result"] for item in results} == {"unknown"}


def test_hostile_and_compliant_fixtures():
    hostile = checks_windows.evaluate(checks_windows.facts_from_outputs(
        {"facts": HOSTILE_FACTS, "accounts": HOSTILE_ACCOUNTS, "guest": HOSTILE_GUEST}))
    assert checks_windows.summary(hostile)["fail"] == len(checks_windows.RULES)

    compliant = checks_windows.evaluate(checks_windows.facts_from_outputs(
        {"facts": COMPLIANT_FACTS, "accounts": COMPLIANT_ACCOUNTS,
         "guest": COMPLIANT_GUEST}))
    assert checks_windows.summary(compliant)["pass"] == len(checks_windows.RULES)


# --------------------------------------------------------------------- adapter

class FakeResult:
    def __init__(self, stdout: bytes, status_code: int = 0):
        self.std_out = stdout
        self.std_err = b""
        self.status_code = status_code


class FakeSession:
    def __init__(self, outputs):
        self.outputs = outputs
        self.commands: list[str] = []

    def run_ps(self, command):
        self.commands.append(command)
        return FakeResult(self.outputs.get(command, b""))


def _seed(tmp_path):
    project_id = db.uid("prj_")
    now = db.now()
    db.insert("projects", {"id": project_id, "name": "windows audit", "client": "",
                           "description": "", "status": "active", "tags": "[]",
                           "created_at": now, "updated_at": now})
    asset_id = db.uid("ast_")
    db.insert("assets", {"id": asset_id, "project_id": project_id, "host": "10.0.0.9",
                         "ip": "10.0.0.9", "hostname": "win1", "os_family": "windows",
                         "os_name": "Windows Server", "os_version": "2022",
                         "os_accuracy": 90, "owner": "", "criticality": "high",
                         "exposure": "internal", "source": "nmap", "tags": "[]",
                         "first_seen": now, "last_seen": now, "created_at": now,
                         "updated_at": now})
    authorization = evidence.create_authorization(
        project_id, purpose="windows audit test", approver="ciso", hosts=["10.0.0.9"])
    scan_id = db.uid("scn_")
    db.insert("scans", {"id": scan_id, "project_id": project_id, "name": "win",
                        "profile": "custom", "status": "running", "progress": 10,
                        "enabled_tools": db.dumps(["windows_audit"]), "options": "{}",
                        "stats": "{}", "error": None, "authorization_note": "test",
                        "authorization_id": authorization["id"], "created_at": now,
                        "started_at": now, "finished_at": None})
    return project_id, scan_id, asset_id


def _ctx(tmp_path, project_id, scan_id):
    return ToolContext(
        scan_id=scan_id, project_id=project_id, tool="windows_audit", binary="pywinrm",
        executor=None, targets=[ToolTarget(host="10.0.0.9", kind="ip")],
        workdir=tmp_path, remote_dir="/tmp/x",
        options={"_credentials": [{"username": "auditor",
                                   "secret": "not-a-real-secret", "auth_type": "windows",
                                   "target": "10.0.0.9", "port": 5985}]},
        profile="custom", shared={})


def test_adapter_records_findings_and_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(windows_audit, "_session_factory", lambda: FakeSession(HOSTILE))
    project_id, scan_id, asset_id = _seed(tmp_path)

    outcome = windows_audit.WindowsAuditTool().run(_ctx(tmp_path, project_id, scan_id))

    assert outcome.ok is True
    assert outcome.summary["authenticated"] is True
    assert outcome.summary["fail"] == len(checks_windows.RULES)
    assert len(outcome.findings) == len(checks_windows.RULES)
    assert {f["template_id"] for f in outcome.findings} >= {"WIN-1", "WIN-3", "WIN-6"}
    assert not any("not-a-real-secret" in str(f) for f in outcome.findings)

    assessment = db.query_one("SELECT * FROM assessments WHERE project_id = ?", (project_id,))
    assert assessment["provider"] == "assay-agent"
    assert assessment["authentication"] == "attested"
    assert db.query_one("SELECT COUNT(*) AS c FROM observations WHERE asset_id = ?",
                        (asset_id,))["c"] == len(checks_windows.RULES)
    assert db.query_one("SELECT COUNT(*) AS c FROM issues WHERE project_id = ?",
                        (project_id,))["c"] == len(checks_windows.RULES)


def test_compliant_host_produces_no_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(windows_audit, "_session_factory", lambda: FakeSession(COMPLIANT))
    project_id, scan_id, _ = _seed(tmp_path)
    outcome = windows_audit.WindowsAuditTool().run(_ctx(tmp_path, project_id, scan_id))
    assert outcome.findings == []
    assert outcome.summary["pass"] == len(checks_windows.RULES)


def test_adapter_skips_without_credential(tmp_path):
    project_id, scan_id, _ = _seed(tmp_path)
    ctx = _ctx(tmp_path, project_id, scan_id)
    ctx.options.pop("_credentials", None)
    ctx.options.pop("_credential", None)
    outcome = windows_audit.WindowsAuditTool().run(ctx)
    assert outcome.ok is True
    assert outcome.summary["skipped"] == "no credential configured"


def test_preflight_gate(monkeypatch):
    monkeypatch.setattr(windows_audit, "_session_factory", lambda: FakeSession({}))
    tool = windows_audit.WindowsAuditTool()
    ok, detail = tool.preflight(None, {})
    assert ok is False and "no credential configured" in detail
    ok, _ = tool.preflight(None, {"_credential": {"username": "u", "secret": "s",
                                                  "target": "10.0.0.9"}})
    assert ok is True
