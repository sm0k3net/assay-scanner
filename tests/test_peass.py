"""PEASS privilege-escalation enumeration (item 3): LinPEAS and WinPEAS."""
from __future__ import annotations

import base64
import io
import types

import pytest

from app import db
from app.core import evidence
from app.core.tools import linpeas, winpeas
from app.core.tools.base import ToolContext, ToolTarget

db.init_db()

LINPEAS_OUTPUT = """\x1b[1;34m╔══════════╗\x1b[0m
[+] sudo -l: (ALL) NOPASSWD: ALL
[+] user john is in the docker group
[+] SUID binary: /usr/bin/find
[+] Kernel CVE-2023-0386 available
"""

WINPEAS_OUTPUT = """AlwaysInstallElevated set to 1
SeImpersonatePrivilege Enabled
Found unquoted service path: C:\\Program Files\\Svc\\svc.exe
Credential found: svc:FakeFixturePassword
"""


# ------------------------------------------------------------------ parsing

def test_linpeas_markers_are_detected_once_each():
    markers = {item["rule"]: item for item in linpeas.parse_markers(LINPEAS_OUTPUT)}
    assert {"PEASS-1", "PEASS-2", "PEASS-5", "PEASS-6"} <= set(markers)
    assert "NOPASSWD" in markers["PEASS-1"]["evidence"]
    assert "\x1b" not in markers["PEASS-1"]["evidence"]   # ANSI stripped
    assert len(markers["PEASS-1"]["evidence"]) <= 300


def test_winpeas_markers_are_detected():
    markers = {item["rule"] for item in winpeas.parse_markers(WINPEAS_OUTPUT)}
    assert {"WPEAS-1", "WPEAS-2", "WPEAS-3", "WPEAS-5"} <= markers


def test_clean_output_has_no_markers():
    assert linpeas.parse_markers("nothing interesting here") == []
    assert winpeas.parse_markers("") == []


def test_winpeas_stage_command_is_self_cleaning():
    script = b"@echo off\r\necho hello\r\n"
    command = winpeas.stage_command(script)
    encoded = base64.b64encode(script).decode()
    assert encoded in command
    assert "WriteAllBytes" in command
    assert "Remove-Item" in command and "finally" in command
    assert "$env:TEMP" in command


# ------------------------------------------------------------------ adapter gates

def _seed(tmp_path, tool="linpeas"):
    project_id = db.uid("prj_")
    now = db.now()
    db.insert("projects", {"id": project_id, "name": "peass", "client": "",
                           "description": "", "status": "active", "tags": "[]",
                           "created_at": now, "updated_at": now})
    authorization = evidence.create_authorization(
        project_id, purpose="peass test", approver="ciso", hosts=["10.0.0.8"])
    scan_id = db.uid("scn_")
    db.insert("scans", {"id": scan_id, "project_id": project_id, "name": "peass",
                        "profile": "custom", "scan_type": "infrastructure",
                        "status": "running", "progress": 10,
                        "enabled_tools": db.dumps([tool]), "options": "{}",
                        "stats": "{}", "error": None, "authorization_note": "test",
                        "authorization_id": authorization["id"], "created_at": now,
                        "started_at": now, "finished_at": None})
    return project_id, scan_id


def _ctx(tmp_path, project_id, scan_id, tool, options):
    windows = tool == "winpeas"
    base = {"_credentials": [{
        "username": "auditor", "secret": "ssh-secret", "target": "10.0.0.8",
        "port": 5985 if windows else 22,
        "auth_type": "windows" if windows else "password",
    }]}
    base.update(options)
    return ToolContext(scan_id=scan_id, project_id=project_id, tool=tool,
                       binary="paramiko", executor=None,
                       targets=[ToolTarget(host="10.0.0.8", kind="ip")],
                       workdir=tmp_path, remote_dir="/tmp/x", options=base,
                       profile="custom", shared={})


class FakeStdin:
    def __init__(self):
        self.written = b""
        self.channel = types.SimpleNamespace(shutdown_write=lambda: None)

    def write(self, payload):
        self.written += payload

    def close(self):
        pass


class FakeStream(io.StringIO):
    def __init__(self, text=""):
        super().__init__(text)
        self.channel = types.SimpleNamespace(recv_exit_status=lambda: 0)


class FakeSSH:
    instance = None
    output = ""

    def __init__(self):
        FakeSSH.instance = self
        self.closed = False

    def load_system_host_keys(self):
        pass

    def set_missing_host_key_policy(self, policy):
        pass

    def connect(self, **kwargs):
        self.kwargs = kwargs

    def exec_command(self, command, timeout=None):
        self.command = command
        return FakeStdin(), FakeStream(FakeSSH.output), FakeStream("")

    def close(self):
        self.closed = True


@pytest.fixture()
def linpeas_env(tmp_path, monkeypatch):
    monkeypatch.setattr(linpeas.config, "PEASS_DIR", tmp_path)
    script = tmp_path / "linpeas.sh"
    script.write_text("#!/bin/bash\necho hi\n")

    def factory():
        return types.SimpleNamespace(SSHClient=FakeSSH, RejectPolicy=lambda: "reject")

    monkeypatch.setattr(linpeas, "_load_paramiko", factory)
    monkeypatch.setattr(linpeas, "_load_private_key", lambda *a, **k: "key")
    return script


def test_linpeas_requires_explicit_authorization(tmp_path):
    project_id, scan_id = _seed(tmp_path)
    outcome = linpeas.LinPeasTool().run(
        _ctx(tmp_path, project_id, scan_id, "linpeas", {"script": "/nonexistent"}))
    assert outcome.ok is True
    assert outcome.summary["skipped"] == "privilege escalation enumeration not authorized"
    assert outcome.findings == []


def test_linpeas_reports_missing_script_without_failing(tmp_path, monkeypatch):
    monkeypatch.setattr(linpeas.config, "PEASS_DIR", tmp_path)
    project_id, scan_id = _seed(tmp_path)
    outcome = linpeas.LinPeasTool().run(
        _ctx(tmp_path, project_id, scan_id, "linpeas",
             {"allow_peass": True, "script": str(tmp_path / "absent.sh")}))
    assert outcome.ok is True
    assert "not found" in outcome.summary["skipped"]
    assert any("ASSAY_PEASS_DIR" in note for note in outcome.summary["limitations"])


def test_linpeas_streams_the_script_and_reports_findings(tmp_path, linpeas_env):
    FakeSSH.output = LINPEAS_OUTPUT
    project_id, scan_id = _seed(tmp_path)
    outcome = linpeas.LinPeasTool().run(
        _ctx(tmp_path, project_id, scan_id, "linpeas",
             {"allow_peass": True, "script": str(linpeas_env)}))

    assert outcome.ok is True
    assert outcome.summary["authenticated"] is True
    assert FakeSSH.instance.command == "bash -s 2>&1"
    assert FakeSSH.instance.closed is True
    assert len(outcome.findings) >= 3
    assert {f["template_id"] for f in outcome.findings} >= {"PEASS-1", "PEASS-2"}
    assert all(f["tool"] == "linpeas" for f in outcome.findings)
    assert "ssh-secret" not in str(outcome.summary)

    assessment = db.query_one("SELECT * FROM assessments WHERE project_id = ?", (project_id,))
    assert assessment["provider"] == "assay-agent"
    assert db.query_one("SELECT COUNT(*) AS c FROM observations WHERE asset_id = ?",
                        ("",))["c"] >= 1


def test_winpeas_requires_authorization_and_runs_staged_script(tmp_path, monkeypatch):
    monkeypatch.setattr(winpeas.config, "PEASS_DIR", tmp_path)
    project_id, scan_id = _seed(tmp_path, "winpeas")
    script = tmp_path / "winpeas.bat"
    script.write_text("@echo off\necho x\n")

    calls = []

    class Result:
        status_code = 0

    class Session:
        def __init__(self, endpoint, auth=None, transport=None):
            self.endpoint = endpoint

        def run_ps(self, command):
            calls.append(command)
            return types.SimpleNamespace(stdout=b"", stderr=b"",
                                         status_code=0,
                                         std_out=WINPEAS_OUTPUT.encode())

    monkeypatch.setitem(__import__("sys").modules, "winrm",
                        types.SimpleNamespace(Session=Session))

    gate = winpeas.WinPeasTool().run(
        _ctx(tmp_path, project_id, scan_id, "winpeas", {"script": str(script)}))
    assert gate.summary["skipped"].startswith("privilege escalation")
    assert calls == []

    outcome = winpeas.WinPeasTool().run(
        _ctx(tmp_path, project_id, scan_id, "winpeas",
             {"allow_peass": True, "script": str(script)}))
    assert outcome.ok is True
    assert len(calls) == 1 and "FromBase64String" in calls[0]
    assert {f["template_id"] for f in outcome.findings} >= {"WPEAS-1", "WPEAS-2"}
    assert "ssh-secret" not in str(outcome.summary)


def test_script_outside_the_peass_directory_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(linpeas.config, "PEASS_DIR", tmp_path / "peass")
    outside = tmp_path / "evil.sh"
    outside.write_text("#!/bin/bash\n")
    project_id, scan_id = _seed(tmp_path)
    outcome = linpeas.LinPeasTool().run(
        _ctx(tmp_path, project_id, scan_id, "linpeas",
             {"allow_peass": True, "script": str(outside)}))
    assert outcome.ok is True
    assert "not found" in outcome.summary["skipped"]
    assert outcome.findings == []


def test_peass_is_intrusive_and_registered():
    assert linpeas.LinPeasTool().intrusive is True
    assert winpeas.WinPeasTool().intrusive is True
    from app.core.tools.registry import tool_names

    assert {"linpeas", "winpeas"} <= set(tool_names())
