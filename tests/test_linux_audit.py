"""Authenticated Linux checks: parsers, decisions, and the credentialed adapter.

No live host is contacted: the SSH client is faked and every fixture is synthetic.
"""
from __future__ import annotations

import io
import types

import pytest

from app import db
from app.core import checks, evidence
from app.core.tools import linux_audit
from app.core.tools.base import ToolContext, ToolTarget

db.init_db()

SSHD = """permitrootlogin yes
passwordauthentication yes
permitemptypasswords no
x11forwarding yes
maxauthtries 6
"""
SYSCTL = """kernel.randomize_va_space = 2
net.ipv4.ip_forward = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
"""
LOGIN_DEFS = "PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\n"
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "bob:x:0:0:evil:/home/bob:/bin/sh\n"
          "svc:x:1000:1000:svc:/home/svc:/bin/sh\n")
AUDITD = "ActiveState=inactive\nUnitFileState=disabled\n"
TELNET = "install ok installed\n"
MODES = "644 /etc/shadow\n644 /etc/passwd\n440 /etc/sudoers\n"
UID = "1000\n"

# Logical key -> output (what the parsers consume).
OUTPUTS = {
    "sshd": SSHD, "sysctl": SYSCTL, "login_defs": LOGIN_DEFS, "passwd": PASSWD,
    "auditd": AUDITD, "telnet": TELNET, "modes": MODES, "uid": UID,
}
# Command -> output (what the fake SSH client returns).
COMMAND_OUTPUTS = {checks.COMMANDS[key]: value for key, value in OUTPUTS.items()}


# --------------------------------------------------------------------- parsers

def test_sshd_parsing_handles_effective_and_config_formats():
    config = "PermitRootLogin no\n#PasswordAuthentication yes\nMaxAuthTries 3\n"
    facts = checks.parse_sshd(config)
    assert facts["sshd.permitrootlogin"] == "no"
    assert facts["sshd.maxauthtries"] == 3
    assert "sshd.passwordauthentication" not in facts  # commented out

    effective = checks.parse_sshd("permitrootlogin yes\nmaxauthtries 6\n")
    assert effective["sshd.permitrootlogin"] == "yes"
    assert effective["sshd.maxauthtries"] == 6


def test_sysctl_login_defs_passwd_and_mode_parsing():
    assert checks.parse_sysctl(SYSCTL)["sysctl.net.ipv4.ip_forward"] == 1
    assert checks.parse_login_defs(LOGIN_DEFS)["login_defs.PASS_MAX_DAYS"] == 99999
    assert checks.parse_passwd(PASSWD)["passwd.uid0_users"] == ["bob", "root"]
    assert checks.parse_modes(MODES)["modes./etc/shadow"] == 0o644
    assert checks.parse_telnet(TELNET)["telnet.installed"] is True
    assert checks.parse_auditd(AUDITD)["auditd.active"] == "inactive"


# -------------------------------------------------------------------- evaluate

def test_evaluation_covers_pass_fail_and_unknown():
    facts = checks.facts_from_outputs(OUTPUTS)
    results = {item["rule"]: item for item in checks.evaluate(facts)}

    assert results["SSH-3"]["result"] == "pass"       # PermitEmptyPasswords no
    assert results["SSH-1"]["result"] == "fail"       # PermitRootLogin yes
    assert results["SSH-5"]["result"] == "fail"       # MaxAuthTries 6 > 4
    assert results["KRN-1"]["result"] == "pass"
    assert results["ACC-3"]["result"] == "fail"       # bob also has UID 0
    assert results["SVC-2"]["result"] == "fail"       # telnetd installed
    assert results["FS-1"]["result"] == "fail"        # 644 is wider than 640
    assert results["FS-3"]["result"] == "pass"        # 440

    counts = checks.summary(list(results.values()))
    assert counts["pass"] + counts["fail"] + counts["unknown"] == len(checks.RULES)
    assert counts["unknown"] == 0


def test_missing_fact_is_unknown_not_pass():
    results = checks.evaluate({})
    assert {item["result"] for item in results} == {"unknown"}


# --------------------------------------------------------------------- adapter

class FakeChannel:
    def recv_exit_status(self) -> int:
        return 0


class FakeStream(io.StringIO):
    def __init__(self, text: str = ""):
        super().__init__(text)
        self.channel = FakeChannel()


class FakeSSHClient:
    instance = None
    outputs: dict[str, str] = {}

    def __init__(self):
        self.commands: list[str] = []
        self.connect_kwargs: dict = {}
        self.closed = False
        FakeSSHClient.instance = self

    def load_system_host_keys(self):
        pass

    def set_missing_host_key_policy(self, policy):
        pass

    def connect(self, **kwargs):
        self.connect_kwargs = kwargs

    def exec_command(self, command, timeout=None):
        self.commands.append(command)
        return FakeStream(""), FakeStream(self.outputs.get(command, "")), FakeStream("")

    def close(self):
        self.closed = True


def _fake_paramiko(monkeypatch):
    FakeSSHClient.outputs = COMMAND_OUTPUTS
    monkeypatch.setattr(
        linux_audit, "_load_paramiko",
        lambda: types.SimpleNamespace(SSHClient=FakeSSHClient,
                                      RejectPolicy=lambda: "reject", __version__="test"))


def _seed(tmp_path):
    project_id = db.uid("prj_")
    now = db.now()
    db.insert("projects", {"id": project_id, "name": "linux audit", "client": "",
                           "description": "", "status": "active", "tags": "[]",
                           "created_at": now, "updated_at": now})
    asset_id = db.uid("ast_")
    db.insert("assets", {"id": asset_id, "project_id": project_id, "host": "10.0.0.5",
                         "ip": "10.0.0.5", "hostname": "web1", "os_family": "linux",
                         "os_name": "Debian", "os_version": "12", "os_accuracy": 90,
                         "owner": "", "criticality": "high", "exposure": "internal",
                         "source": "nmap", "tags": "[]", "first_seen": now,
                         "last_seen": now, "created_at": now, "updated_at": now})
    authorization = evidence.create_authorization(
        project_id, purpose="linux audit test", approver="ciso", hosts=["10.0.0.5"])
    scan_id = db.uid("scn_")
    db.insert("scans", {"id": scan_id, "project_id": project_id, "name": "audit",
                        "profile": "custom", "status": "running", "progress": 10,
                        "enabled_tools": db.dumps(["linux_audit"]), "options": "{}",
                        "stats": "{}", "error": None, "authorization_note": "test",
                        "authorization_id": authorization["id"], "created_at": now,
                        "started_at": now, "finished_at": None})
    return project_id, scan_id, asset_id


def _ctx(tmp_path, project_id, scan_id):
    return ToolContext(
        scan_id=scan_id, project_id=project_id, tool="linux_audit", binary="paramiko",
        executor=None, targets=[ToolTarget(host="10.0.0.5", kind="ip")],
        workdir=tmp_path, remote_dir="/tmp/x", options={
            "_credential": {"username": "auditor", "secret": "not-a-real-secret",
                            "target": "10.0.0.5", "port": 22, "auth_type": "password"},
        }, profile="custom", shared={})


def test_adapter_collects_runs_checks_and_records_evidence(tmp_path, monkeypatch):
    _fake_paramiko(monkeypatch)
    project_id, scan_id, asset_id = _seed(tmp_path)

    outcome = linux_audit.LinuxAuditTool().run(_ctx(tmp_path, project_id, scan_id))

    assert outcome.ok is True
    assert outcome.summary["authenticated"] is True
    assert outcome.summary["privilege"] == "limited"       # uid 1000
    assert outcome.summary["fail"] == 11 and outcome.summary["pass"] == 6
    assert len(outcome.findings) == 11
    failing = {finding["template_id"] for finding in outcome.findings}
    assert {"SSH-1", "SSH-2", "ACC-3", "SVC-1", "SVC-2", "FS-1"} <= failing
    assert all(finding["tool"] == "linux_audit" for finding in outcome.findings)
    assert not any("not-a-real-secret" in str(finding) for finding in outcome.findings)

    # Only the allow-listed read-only commands were executed.
    executed = set(FakeSSHClient.instance.commands)
    assert executed <= set(checks.COMMANDS.values())
    assert not any(command.startswith("sudo") or " sudo " in command
               for command in executed)

    # Evidence records: one assessment, one artifact, one observation/evaluation per rule.
    assessment = db.query_one("SELECT * FROM assessments WHERE project_id = ?", (project_id,))
    assert assessment["provider"] == "assay-agent"
    assert assessment["authentication"] == "attested"
    assert assessment["privilege"] == "limited"
    observations = db.query("SELECT * FROM observations WHERE asset_id = ?", (asset_id,))
    assert len(observations) == len(checks.RULES)
    evaluations = db.query("SELECT * FROM evaluations WHERE observation_id IN "
                           "(SELECT id FROM observations WHERE asset_id = ?)", (asset_id,))
    assert len(evaluations) == len(checks.RULES)
    assert sum(1 for row in evaluations if row["result"] == "fail") == 11
    issues = db.query("SELECT * FROM issues WHERE project_id = ?", (project_id,))
    assert len(issues) == 11


def test_repeat_run_replays_the_same_artifact_without_duplicates(tmp_path, monkeypatch):
    _fake_paramiko(monkeypatch)
    project_id, scan_id, asset_id = _seed(tmp_path)
    tool = linux_audit.LinuxAuditTool()

    first = tool.run(_ctx(tmp_path, project_id, scan_id))
    second = tool.run(_ctx(tmp_path, project_id, scan_id))

    assert first.summary["evidence"]["artifact_id"] == second.summary["evidence"]["artifact_id"]
    assert second.summary["evidence"]["replayed"] is True
    assert db.query_one("SELECT COUNT(*) AS c FROM artifacts WHERE assessment_id = ?",
                        (first.summary["evidence"]["assessment_id"],))["c"] == 1
    assert db.query_one("SELECT COUNT(*) AS c FROM observations WHERE asset_id = ?",
                        (asset_id,))["c"] == len(checks.RULES)


def test_adapter_skips_without_a_credential(tmp_path):
    project_id, scan_id, _ = _seed(tmp_path)
    ctx = _ctx(tmp_path, project_id, scan_id)
    ctx.options.pop("_credential")
    outcome = linux_audit.LinuxAuditTool().run(ctx)
    assert outcome.ok is True
    assert outcome.summary["skipped"] == "no credential configured"
    assert outcome.findings == []


def test_preflight_requires_a_credential_when_options_are_supplied(monkeypatch):
    _fake_paramiko(monkeypatch)
    tool = linux_audit.LinuxAuditTool()
    ok, detail = tool.preflight(None, {})
    assert ok is False and "no credential configured" in detail
    ok, detail = tool.preflight(None, {"_credential": {"username": "u", "secret": "s",
                                                       "target": "10.0.0.5"}})
    assert ok is True and "paramiko" in detail
