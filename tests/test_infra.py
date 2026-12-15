"""Offline tests for the v3 infrastructure detection stack.

No network and no external binaries: nmap XML, OSV payloads and SSH command
output are served from fixtures; OSV/KVS lookups are monkeypatched. Only
loopback/private lab addresses appear in fixtures.
"""
from __future__ import annotations

import io
import json
import types
from datetime import date
from pathlib import Path



from app import db
from app.core import assets, eol, intel, osv
from app.core.executor import ExecResult
from app.core.tools import ssh_inventory as si
from app.core.tools.base import ToolContext, ToolTarget
from app.core.tools.nmap import NmapTool

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def fixture_json(name: str) -> dict:
    return json.loads(fixture_text(name))


# --------------------------------------------------------------------- nmap __

class FakeBackend:
    name = "host"

    @staticmethod
    def map_host(host: str) -> str:
        return host


class FakeExecutor:
    def __init__(self, result: ExecResult):
        self.backend = FakeBackend()
        self.docker = self.backend
        self.result = result
        self.calls: list[list[str]] = []

    def backend_for(self, binary: str):
        return self.backend

    def version(self, tool: str) -> str:
        return "7.99"

    def run(self, tool, argv, timeout=300, on_line=None, stdin=None, env=None,
            cwd=None, should_cancel=None):
        self.calls.append(list(argv))
        if on_line and self.result.output:
            for line in self.result.output.splitlines():
                on_line(line)
        return self.result

    def remote_tmp(self, scan_id: str) -> str:  # pragma: no cover - unused
        return f"/tmp/{scan_id}"


def nmap_ctx(tmp_path: Path, xml: str, options: dict | None = None,
             profile: str = "standard") -> tuple[ToolContext, FakeExecutor]:
    executor = FakeExecutor(ExecResult(0, xml))
    ctx = ToolContext(
        scan_id="scan-infra", project_id="project-infra", tool="nmap",
        binary="nmap", executor=executor, targets=[ToolTarget(host="10.10.10.5")],
        workdir=tmp_path, remote_dir=str(tmp_path / "remote"),
        options=options or {}, profile=profile, shared={},
        _log=lambda message: None, _cancel=lambda: False,
    )
    return ctx, executor


def test_nmap_extended_xml_assets_cves_eol(tmp_path):
    ctx, executor = nmap_ctx(
        tmp_path, fixture_text("nmap_infra.xml"),
        options={"scripts": "vulners", "allow_vuln_scripts": True, "os_detection": True, "ports": "1-1000",
                 "max_hosts": 8})
    outcome = NmapTool().run(ctx)

    assert outcome.ok is True
    argv = next(call for call in executor.calls if "-sn" not in call)
    assert "-O" in argv and "--osscan-guess" in argv
    assert "--script" in argv and argv[argv.index("--script") + 1] == "vulners"
    assert "--script-timeout" in argv
    assert outcome.summary["hosts"] == 2
    assert outcome.summary["open_ports"] == 4
    assert outcome.summary["os_matches"] == 1
    assert outcome.summary["scripts_run"] == 3
    assert outcome.summary["cve_findings"] == 2
    assert outcome.summary["eol_findings"] >= 3
    for key in ("hosts", "open_ports", "os_matches", "scripts_run", "cve_findings",
                "eol_findings", "assets", "duration_s", "errors"):
        assert key in outcome.summary
    assert outcome.summary["errors"] == []

    # Structured asset inventory, also published to the shared context.
    assets_summary = {a["host"]: a for a in outcome.summary["assets"]}
    web = assets_summary["lab-web.internal"]
    assert web["ip"] == "10.10.10.5"
    assert web["os_family"] == "Linux"
    assert web["os_accuracy"] == 98
    ports = {s["port"]: s for s in web["services"]}
    assert ports[22]["product"] == "OpenSSH" and ports[22]["version"] == "7.9p1"
    assert ports[80]["banner"].startswith("Apache httpd 2.2.34")
    assert ctx.shared["assets"] and ctx.shared["services"]

    vulners = next(f for f in outcome.findings
                   if f.get("cve") == "CVE-2021-41773")
    assert vulners["name"].startswith("Unpatched Apache httpd 2.2.34")
    assert vulners["severity"] == "high"
    assert vulners["cvss"] == 7.5
    assert vulners["confidence"] == "likely"
    assert vulners["port"] == 80
    assert vulners["cvss_vector"].startswith("CVSS:3.1/")
    assert "vulners" in vulners["evidence"]

    # The same CVE from another NSE script on the same port is not duplicated.
    duplicates = [f for f in outcome.findings
                  if f.get("cve") == "CVE-2021-41773" and f["port"] == 80]
    assert len(duplicates) == 1

    nse = next(f for f in outcome.findings if f.get("cve") == "CVE-2017-0143")
    assert nse["name"].startswith("smb-vuln-ms17-010")
    assert nse["confidence"] == "likely"
    assert "smb-vuln-ms17-010" in nse["evidence"]

    eol_findings = [f for f in outcome.findings if f.get("eol")]
    assert any("apache httpd 2.2" in f["name"].lower() for f in eol_findings)
    assert any("ubuntu 18.04" in f["name"].lower() for f in eol_findings)
    assert all(f["severity"] == "medium" for f in eol_findings)  # private lab host
    assert all("Vendor support ended" in f["evidence"] for f in eol_findings)
    assert all(f["confidence"] == "likely" for f in eol_findings)


def test_nmap_failure_degrades_without_raising(tmp_path):
    ctx, _executor = nmap_ctx(tmp_path, "nmap: unrecognized option '-O'\n")
    outcome = NmapTool().run(ctx)
    assert outcome.ok is True
    assert outcome.findings == []
    assert "no XML report produced" in outcome.summary.get("note", "")


def test_nmap_quick_profile_skips_default_vulners(tmp_path):
    ctx, executor = nmap_ctx(tmp_path, fixture_text("nmap_infra.xml"), profile="quick")
    NmapTool().run(ctx)
    assert "--script" not in executor.calls[0]


# ---------------------------------------------------------------------- EOL __

def test_eol_curated_table_matches_contract_minimum():
    required = ["ubuntu", "debian", "rhel", "centos", "windows server", "windows 7",
                "windows 8.1", "apache httpd", "nginx", "openssh", "php", "mysql",
                "postgresql", "redis", "tomcat", "iis", "openssl"]
    products = {entry["product"] for entry in eol.EOL_TABLE}
    assert set(required) <= products

    expectations = {
        ("Ubuntu", "14.04.6"): "2019-04-30",
        ("Ubuntu", "16.04.7"): "2021-04-30",
        ("Ubuntu", "18.04.6"): "2023-05-31",
        ("Ubuntu", "20.04.6"): "2025-05-31",
        ("Debian", "9.13"): "2022-06-30",
        ("Debian", "10.13"): "2024-06-30",
        ("Debian", "11.11"): "2026-08-31",
        ("RHEL", "7.9"): "2024-06-30",
        ("RHEL", "8.10"): "2029-05-31",
        ("CentOS", "7.9"): "2024-06-30",
        ("CentOS", "8.5"): "2021-12-31",
        ("Windows Server", "2012 R2"): "2023-10-10",
        ("Windows 7", ""): "2020-01-14",
        ("Windows 8.1", ""): "2023-01-10",
        ("Apache httpd", "2.2.34"): "2017-12-31",
        ("nginx", "1.14.2"): "2020-04-30",
        ("OpenSSH", "7.9p1"): "2019-10-09",
        ("PHP", "5.6.40"): "2018-12-31",
        ("MySQL", "5.7.44"): "2023-10-21",
        ("PostgreSQL", "9.6.24"): "2021-11-11",
        ("Redis", "5.0.14"): "2020-04-30",
        ("Tomcat", "8.5.100"): "2024-03-31",
        ("Microsoft IIS", "8.5"): "2023-10-10",
        ("OpenSSL", "1.1.1w"): "2023-09-11",
    }
    for (product, version), expected in expectations.items():
        record = eol.lookup(product, version)
        assert record is not None, (product, version)
        assert record["eol_date"] == expected, (product, version)
        assert record["confidence"] == "confirmed"
        assert record["source"].startswith("http")

    # Never guess: unknown products/branches produce no finding.
    assert eol.lookup("Apache httpd", "2.4.49") is None
    assert eol.lookup("Nginx Unit", "1.30") is None
    assert eol.lookup("SomeApp", "1.0") is None
    assert eol.lookup("Ubuntu", "") is None

    assert eol.is_eol("Ubuntu", "18.04", today=date(2026, 12, 8)) is True
    assert eol.is_eol("Ubuntu", "20.04", today=date(2024, 1, 1)) is False
    assert eol.is_eol("Ubuntu", "20.04", today=date(2026, 12, 8)) is True
    assert eol.is_eol("SomeApp", "1.0") is False


# ---------------------------------------------------------------------- OSV __

class FakeResponse:
    def __init__(self, payload: dict, status_code: int = 200):
        self._payload = payload
        self.status_code = status_code

    def json(self) -> dict:
        return self._payload


class FakeOSVClient:
    def __init__(self, payload: dict | None = None, error: Exception | None = None,
                 status_code: int = 200):
        self.payload = payload or {}
        self.error = error
        self.status_code = status_code
        self.calls: list[dict] = []

    def post(self, url, json=None, timeout=None):
        if self.error:
            raise self.error
        self.calls.append(json or {})
        return FakeResponse(self.payload, self.status_code)


def test_osv_normalization_and_fixed_version():
    vulns = osv.normalize_vulns(fixture_json("osv_sample.json")["vulns"],
                                package="openssl", ecosystem="Debian:11")
    assert len(vulns) == 2  # withdrawn advisory dropped
    first = vulns[0]
    assert first["id"] == "CVE-2023-0286"
    assert first["cve"] == "CVE-2023-0286"
    assert first["cvss"] == 9.1
    assert first["severity"] == "critical"
    assert first["vector"].startswith("CVSS:3.1/")
    assert first["fixed_version"] == "1.1.1t-0+deb11u1"
    # OSV id without a CVE alias still resolves through aliases.
    assert vulns[1]["cve"] == "CVE-2023-0464"

    assert osv.cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert osv.cvss_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N") == 1.8
    assert osv.cvss_base_score("AV:N/AC:L/Au:N/C:P/I:P/A:P") is None  # v2: no guess
    assert osv.severity_from_score(9.0) == "critical"
    assert osv.severity_from_score(7.0) == "high"
    assert osv.severity_from_score(4.0) == "medium"
    assert osv.severity_from_score(None) == "medium"


def test_osv_query_cache_and_failure(tmp_path):
    client = FakeOSVClient(fixture_json("osv_sample.json"))
    detail = osv.query_package_detailed("openssl", "1.1.1n-0+deb11u3", "Debian:11",
                                        client=client)
    assert detail["reason"] is None and detail["count"] == 2
    assert detail["cached"] is False
    assert client.calls[0]["package"] == {"name": "openssl", "ecosystem": "Debian:11"}

    # Second call is served from intel_cache even with a broken client.
    broken = FakeOSVClient(error=RuntimeError("network down"))
    cached = osv.query_package_detailed("openssl", "1.1.1n-0+deb11u3", "Debian:11",
                                        client=broken)
    assert cached["cached"] is True and cached["count"] == 2

    failed = osv.query_package_detailed("openssl", "1.1.1n-0+deb11u3", "Debian:11",
                                        client=broken, use_cache=False)
    assert failed["vulns"] == [] and "OSV query failed" in failed["reason"]

    http_error = osv.query_package_detailed("nginx", "1.18.0", "Debian:11",
                                            client=FakeOSVClient(status_code=503),
                                            use_cache=False)
    assert http_error["vulns"] == [] and "503" in http_error["reason"]


def test_osv_ecosystem_mapping():
    assert osv.ecosystem_for("ubuntu", "22.04") == "Ubuntu:22.04"
    assert osv.ecosystem_for("debian", "11") == "Debian:11"
    assert osv.ecosystem_for("rocky", "8.9") == "Rocky Linux:8"
    assert osv.ecosystem_for("alpine", "3.18.4") == "Alpine:v3.18"
    assert osv.ecosystem_for("rhel", "8.9") == ""  # not mapped: avoids noisy results
    assert osv.ecosystem_for("", "") == ""


# ------------------------------------------------------------------- assets __

def _seed_asset_scan(project_id: str = "prj_infra_assets",
                     scan_id: str = "scn_infra_assets") -> None:
    db.init_db()
    # Only touch this fixture's rows: other test modules share the session DB.
    db.execute("DELETE FROM findings WHERE project_id = ?", (project_id,))
    for row in db.query("SELECT id FROM assets WHERE project_id = ?", (project_id,)):
        db.execute("DELETE FROM asset_services WHERE asset_id = ?", (row["id"],))
    db.execute("DELETE FROM assets WHERE project_id = ?", (project_id,))
    db.execute("DELETE FROM scan_steps WHERE scan_id = ?", (scan_id,))
    db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    db.execute("DELETE FROM projects WHERE id = ?", (project_id,))
    db.insert("projects", {
        "id": project_id, "name": "Infra Lab", "client": "QA", "description": "",
        "status": "active", "tags": "[]", "created_at": db.now(), "updated_at": db.now(),
        "owner": "", "criticality": "high", "tenant_id": "default", "exposure": "internal",
    })
    db.insert("scans", {
        "id": scan_id, "project_id": project_id, "name": "infra", "profile": "standard",
        "status": "completed", "progress": 100, "enabled_tools": db.dumps(["nmap"]),
        "options": "{}", "stats": "{}", "error": None, "authorization_note": "",
        "created_at": db.now(), "started_at": db.now(), "finished_at": db.now(),
    })
    finding = {
        "id": "fnd_infra_1", "scan_id": scan_id, "project_id": project_id,
        "target": "http://10.0.0.5/", "host": "10.0.0.5", "port": 80,
        "service": "http", "tool": "nmap", "phase": "discovery", "template_id": "",
        "name": "Unpatched Apache httpd — CVE-2021-41773", "severity": "high",
        "cvss": 7.5, "cve": "CVE-2021-41773", "cwe": "", "owasp": "",
        "description": "", "evidence": "", "remediation": "", "refs": "[]",
        "status": "open", "fingerprint": "fp-infra-1", "created_at": db.now(),
        "confidence": "likely", "asset_id": "",
    }
    db.insert("findings", finding)
    db.insert("findings", {**finding, "id": "fnd_infra_2",
                           "target": "https://db.example.com/",
                           "host": "db.example.com", "port": 443,
                           "fingerprint": "fp-infra-2"})


def test_asset_ingest_is_idempotent_and_links_findings():
    _seed_asset_scan()
    shared = {
        "assets": [{
            "host": "10.0.0.5", "ip": "10.0.0.5", "hostname": "lab-web.internal",
            "os_family": "Linux", "os_name": "Ubuntu 18.04", "os_version": "18.04",
            "os_accuracy": 95,
            "services": [{"port": 22, "protocol": "tcp", "service": "ssh",
                          "product": "OpenSSH", "version": "7.9p1",
                          "banner": "OpenSSH 7.9p1", "cpe": ["cpe:/a:openbsd:openssh:7.9p1"]},
                         {"port": 80, "protocol": "tcp", "service": "http",
                          "product": "Apache httpd", "version": "2.2.34"}],
        }],
        "services": [{"host": "10.0.0.5", "port": 80, "service": "http",
                      "product": "Apache httpd", "version": "2.2.34"}],
    }
    summaries = [{"summary": db.dumps({
        "assets": [{
            "host": "DB.Example.COM.", "ip": "10.0.0.7",
            "hostname": "db.example.com", "os_family": "Linux",
            "os_name": "Debian GNU/Linux", "os_version": "11", "os_accuracy": 90,
            "services": [{"port": 5432, "protocol": "tcp", "service": "postgresql",
                          "product": "PostgreSQL", "version": "13.11"}],
        }]
    })}]

    assert assets.ingest_scan_assets("prj_infra_assets", "scn_infra_assets",
                                     shared, summaries) == 2
    rows = {row["host"]: row for row in db.query(
        "SELECT * FROM assets WHERE project_id = ?", ("prj_infra_assets",))}
    assert set(rows) == {"10.0.0.5", "db.example.com"}
    assert rows["10.0.0.5"]["exposure"] == "internal"
    assert rows["10.0.0.5"]["criticality"] == "high"
    assert rows["db.example.com"]["ip"] == "10.0.0.7"
    services = db.query(
        "SELECT s.* FROM asset_services s JOIN assets a ON a.id = s.asset_id "
        "WHERE a.project_id = ?", ("prj_infra_assets",))
    assert {(row["port"], row["protocol"]) for row in services} == {
        (22, "tcp"), (80, "tcp"), (5432, "tcp")}

    web = rows["10.0.0.5"]
    linked = db.query_one("SELECT asset_id FROM findings WHERE id = 'fnd_infra_1'")
    assert linked["asset_id"] == web["id"]
    db_linked = db.query_one("SELECT asset_id FROM findings WHERE id = 'fnd_infra_2'")
    assert db_linked["asset_id"] == rows["db.example.com"]["id"]

    # Operator ownership survives re-ingestion, and nothing is duplicated.
    db.update("assets", web["id"], {"owner": "alice"})
    first_seen = web["first_seen"]
    assert assets.ingest_scan_assets("prj_infra_assets", "scn_infra_assets",
                                     shared, summaries) == 2
    # Project-scoped: the test database is shared for the whole session, so a
    # global count would depend on other test modules' fixtures.
    assert db.query_one("SELECT COUNT(*) AS n FROM assets WHERE project_id = ?",
                        ("prj_infra_assets",))["n"] == 2
    assert db.query_one("SELECT COUNT(*) AS n FROM asset_services")["n"] == 3
    again = db.query_one("SELECT * FROM assets WHERE id = ?", (web["id"],))
    assert again["owner"] == "alice"
    assert again["first_seen"] == first_seen


def test_asset_exposure_scoping():
    assert assets.exposure_for("10.0.0.5", "10.0.0.5", {}) == "internal"
    assert assets.exposure_for("127.0.0.1", "127.0.0.1", {}) == "internal"
    assert assets.exposure_for("93.184.216.34", "93.184.216.34", {}) == "external"
    assert assets.exposure_for("app.example.com", "", {}) == "external"
    assert assets.exposure_for("10.0.0.5", "10.0.0.5",
                               {"exposure": "external"}) == "external"
    assert assets.canonical_host("HTTPS://App.Example.COM:8443/x") == "app.example.com"
    assert assets.canonical_host("Lab-Web.Internal.") == "lab-web.internal"


# --------------------------------------------------------------------- intel __

def test_kev_parse_refresh_and_lookup(tmp_path):
    payload = fixture_json("kev_sample.json")
    result = intel.refresh_kev(force=True, fetcher=lambda url: payload)
    assert result["ok"] is True
    assert result["cves"] == 2
    assert Path(result["path"]).exists()
    record = intel.kev_lookup("cve-2021-44228")
    assert record and record["product"] == "Log4j2"
    assert intel.is_kev("CVE-2021-44228") is True
    assert intel.kev_lookup("CVE-1999-0001") is None
    feed = intel.status()
    assert feed["present"] is True and feed["cves"] == 2 and feed["stale"] is False

    # Failed refresh keeps the existing catalogue and reports a reason.
    failed = intel.refresh_kev(force=True, fetcher=lambda url: (_ for _ in ()).throw(
        RuntimeError("feed down")))
    assert failed["ok"] is False and "feed down" in failed["reason"]
    assert failed["cves"] == 2


def test_risk_score_formula_and_enrich(monkeypatch):
    assert intel.risk_score(9.8, 1, 0.9) == 100.0
    assert intel.risk_score(5.5, 0, 0.2) == 41.5
    assert intel.risk_score(7.5, 0, None) == 52.5
    assert intel.risk_score(None, 1, 0.9) is None

    monkeypatch.setattr(intel, "status", lambda: {
        "present": True, "stale": False, "cves": 1, "updated": db.now(),
        "source": intel.KEV_URL, "path": "", "ttl_hours": 24})
    monkeypatch.setattr(intel, "_load_kev", lambda: {
        "CVE-2021-44228": {"cve": "CVE-2021-44228", "product": "Log4j2"}})
    monkeypatch.setattr(intel, "epss_lookup", lambda cves: {
        "CVE-2021-44228": {"epss": 0.97, "percentile": 0.99}})

    rows = intel.enrich_findings([
        {"id": "a", "cve": "CVE-2021-44228", "cvss": 10.0},
        {"id": "b", "cve": "CVE-2000-0001", "cvss": 5.0},
        {"id": "c", "cve": "", "cvss": None},
    ])
    assert rows[0]["kev"] == 1 and rows[0]["epss"] == 0.97
    assert rows[0]["risk_score"] == 100.0
    assert rows[1]["kev"] == 0 and "epss" not in rows[1]
    assert rows[1]["risk_score"] == 35.0
    assert rows[2]["risk_score"] is None

    _seed_asset_scan()
    db.update("findings", "fnd_infra_1", {"cve": "CVE-2021-44228", "cvss": 10.0})
    result = intel.enrich_scan("scn_infra_assets")
    assert result["updated"] >= 1
    row = db.query_one("SELECT kev, epss, risk_score FROM findings "
                       "WHERE id = 'fnd_infra_1'")
    assert row["kev"] == 1
    assert row["epss"] == 0.97
    assert row["risk_score"] == 100.0


# ----------------------------------------------------------------------- SSH __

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
        self.loaded = True

    def set_missing_host_key_policy(self, policy) -> None:
        self.policy = policy

    def connect(self, **kwargs) -> None:
        assert self.loaded and self.policy == "reject"
        self.connect_kwargs = kwargs

    def exec_command(self, command: str, timeout: int | None = None):
        self.commands.append(command)
        return FakeStream(""), FakeStream(self.outputs.get(command, "")), FakeStream("")

    def close(self) -> None:
        self.closed = True


def fake_paramiko(outputs: dict[str, str]):
    def factory():
        FakeSSHClient.outputs = outputs
        return types.SimpleNamespace(
            SSHClient=FakeSSHClient, RejectPolicy=lambda: "reject", __version__="test")

    return factory


def ssh_finding_payload() -> dict:
    return {
        "id": "CVE-2023-0286", "cve": "CVE-2023-0286",
        "aliases": ["GHSA-5r5r-6dww-x6jc"], "summary": "X.400 type confusion",
        "severity": "critical", "cvss": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "fixed_version": "1.1.1t-0+deb11u1",
    }


def ssh_ctx(tmp_path: Path, options: dict) -> ToolContext:
    executor = FakeExecutor(ExecResult(0, ""))
    return ToolContext(
        scan_id="scan-ssh", project_id="prj_infra_ssh", tool="ssh_inventory",
        binary="paramiko", executor=executor, targets=[ToolTarget(host="10.0.0.5")],
        workdir=tmp_path, remote_dir=str(tmp_path / "remote"), options=options,
        profile="custom", shared={}, _log=lambda message: None,
        _cancel=lambda: False,
    )


def test_ssh_inventory_authenticated_inventory(tmp_path, monkeypatch):
    outputs = {
        si.COMMANDS["uname"]: "Linux lab-web 5.4.0-150-generic #167-Ubuntu SMP x86_64 GNU/Linux",
        si.COMMANDS["os_release"]: fixture_text("ssh_os_release.txt"),
        si.COMMANDS["hostname"]: "lab-web\n",
        si.COMMANDS["id"]: "uid=1000(aegis) gid=1000(aegis) groups=1000(aegis)\n",
        si.COMMANDS["listeners"]: fixture_text("ssh_ss.txt"),
        si.COMMANDS["packages_dpkg"]: fixture_text("ssh_packages_debian.txt"),
    }
    monkeypatch.setattr(si, "_load_paramiko", fake_paramiko(outputs))
    osv_calls: list[tuple[str, str]] = []

    def fake_query(name, version, ecosystem, **kwargs):
        osv_calls.append((name, ecosystem))
        if name == "openssl":
            return {"vulns": [ssh_finding_payload()], "reason": None, "count": 1}
        return {"vulns": [], "reason": None, "count": 0}

    monkeypatch.setattr(si.osv, "query_package_detailed", fake_query)

    secret = "s3cr3t-passphrase"
    ctx = ssh_ctx(tmp_path, {"_credential": {
        "username": "aegis", "secret": secret, "auth_type": "password",
        "target": "10.0.0.5", "port": 22}})
    outcome = si.SshInventoryTool().run(ctx)

    assert outcome.ok is True
    summary = outcome.summary
    assert summary["authenticated"] is True
    assert summary["host"] == "10.0.0.5"
    assert summary["os"]["id"] == "ubuntu"
    assert summary["os"]["version"] == "18.04"
    assert summary["packages"] == 6
    assert summary["osv_queries"] == 6
    assert summary["findings"] == len(outcome.findings) == 2
    assert summary["missing_patches"] == 1
    assert summary["eol"] == 1
    assert osv_calls and osv_calls[0][1] == "Ubuntu:18.04"

    patch = next(f for f in outcome.findings if f.get("patch_status") == "available")
    assert patch["name"] == ("Missing patch: openssl 1.1.1n-0+deb11u3 "
                             "(CVE-2023-0286)")
    assert patch["severity"] == "critical"
    assert patch["confidence"] == "confirmed"
    assert patch["fixed_version"] == "1.1.1t-0+deb11u1"
    assert patch["cvss"] == 9.8
    assert patch["cvss_vector"].startswith("CVSS:3.1/")
    assert patch["eol"] is False

    eol_finding = next(f for f in outcome.findings if f.get("eol"))
    assert "ubuntu 18.04" in eol_finding["name"].lower()
    assert eol_finding["confidence"] == "confirmed"

    # Only the fixed read-only command set was executed; no sudo, no writes.
    assert set(FakeSSHClient.instance.commands) <= set(si.COMMANDS.values())
    assert not any("sudo" in command for command in FakeSSHClient.instance.commands)
    assert not any(token in command for command in FakeSSHClient.instance.commands
                   for token in (">", "tee ", "rm ", "chmod "))

    # The secret is used for auth but never appears in the outcome.
    assert FakeSSHClient.instance.connect_kwargs["password"] == secret
    blob = json.dumps({"summary": summary, "findings": outcome.findings,
                       "error": outcome.error}, default=str)
    assert secret not in blob
    assert FakeSSHClient.instance.closed is True

    asset = summary["assets"][0]
    assert asset["host"] == "10.0.0.5"
    assert {service["port"] for service in asset["services"]} == {22, 5432}
    assert ctx.shared["assets"][0]["os_accuracy"] == 100


def test_ssh_inventory_without_credential(tmp_path, monkeypatch):
    monkeypatch.setattr(si, "_load_paramiko", fake_paramiko({}))
    ctx = ssh_ctx(tmp_path, {})
    outcome = si.SshInventoryTool().run(ctx)
    assert outcome.ok is True
    assert outcome.findings == []
    assert outcome.summary["skipped"] == "no credential configured"
    assert outcome.summary["authenticated"] is False
    assert outcome.summary["limitations"]

    tool = si.SshInventoryTool()
    assert tool.preflight(None)[0] is True  # paramiko importable
    available, detail = tool.preflight(None, {})
    assert available is False and detail == "no credential configured"


def test_ssh_package_selection_prioritises_server_software():
    packages = [{"name": f"pkg{i}", "version": "1.0"} for i in range(60)]
    packages += [{"name": "openssl", "version": "3.0.1"},
                 {"name": "nginx", "version": "1.18.0"},
                 {"name": "libc6", "version": "2.31"}]
    selected = si.select_packages_for_osv(packages)
    assert len(selected) == si.MAX_OSV_QUERIES
    names = [package["name"] for package in selected]
    assert names[0] == "openssl"
    assert "nginx" in names and "libc6" in names
    assert len(si.parse_packages(
        "\n".join(f"pkg{i}\t1.0" for i in range(500)), "dpkg")) == si.MAX_PACKAGES
