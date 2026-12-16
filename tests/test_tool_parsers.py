"""Offline parser/contract tests for the Aegis tool adapters.

No network access and no external binaries: every command is served by a fake
executor, and report files are staged in an in-memory remote filesystem.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.core.executor import ExecResult  # noqa: E402
from app.core.tools import ffuf as ffuf_module  # noqa: E402
from app.core.tools.base import ToolContext, ToolTarget, web_urls  # noqa: E402
from app.core.tools.ffuf import FfufTool  # noqa: E402
from app.core.tools.hydra import HydraTool  # noqa: E402
from app.core.tools.nikto import NiktoTool  # noqa: E402
from app.core.tools.nmap import NmapTool, _parse_hosts  # noqa: E402
from app.core.tools.nuclei import NucleiTool  # noqa: E402
from app.core.tools.registry import tool_names  # noqa: E402
from app.core.tools.searchsploit import SearchsploitTool  # noqa: E402
from app.core.tools.sqlmap import SqlmapTool  # noqa: E402
from app.core.tools.subfinder import SubfinderTool  # noqa: E402
from app.core.tools.whatweb import WhatwebTool  # noqa: E402
from app.core.tools.zap import ZapTool  # noqa: E402
from tests.fixtures import http_baselines as lab  # noqa: E402


# ---------------------------------------------------------------- fake runtime

class FakeBackend:
    name = "docker"

    @staticmethod
    def map_host(host: str) -> str:
        if host in {"127.0.0.1", "localhost", "::1"}:
            return "host.docker.internal"
        return host


class FakeExecutor:
    """Implements the parts of ExecutorManager that ToolContext touches."""

    def __init__(self) -> None:
        self.backend = FakeBackend()
        self.docker = self.backend
        self.files: dict[str, str] = {}
        self.calls: list[tuple[str, list[str]]] = []
        self.handler: Callable[[str, list[str]], ExecResult] = (
            lambda tool, argv: ExecResult(0, ""))

    def backend_for(self, binary: str):
        return self.backend

    def available(self, binary: str) -> bool:
        return False

    def version(self, tool: str) -> str:
        return "test"

    def run(self, tool: str, argv: list[str], timeout: int = 300, on_line=None,
            stdin=None, env=None, cwd=None, should_cancel=None) -> ExecResult:
        self.calls.append((tool, list(argv)))
        result = self.handler(tool, list(argv))
        if on_line and result.output:
            for line in result.output.splitlines():
                if on_line(line) is False:
                    break
        return result

    def write_bytes(self, tool: str, path: str, data: bytes) -> None:
        self.files[path] = data.decode("utf-8", "replace")

    def read_text(self, tool: str, path: str, limit: int = 2_000_000) -> str:
        return self.files.get(path, "")

    def copy_out(self, tool: str, remote: str, local: Path) -> bool:
        return False


def make_ctx(tmp_path: Path, tool_cls, handler, *, targets=None, options=None,
             shared=None) -> tuple[ToolContext, FakeExecutor]:
    executor = FakeExecutor()
    ctx = ToolContext(
        scan_id="scan-test", project_id="project-test", tool=tool_cls.name,
        binary=tool_cls.binary, executor=executor, targets=targets or [],
        workdir=tmp_path, remote_dir=str(tmp_path / "remote"),
        options=options or {}, profile="standard", shared=shared if shared is not None else {},
        _log=lambda message: None, _cancel=lambda: False,
    )
    executor.handler = lambda tool, argv: handler(ctx, tool, argv)
    return ctx, executor


def arg_after(argv: list[str], flag: str, default: str | None = None) -> str | None:
    if flag in argv:
        index = argv.index(flag)
        if index + 1 < len(argv):
            return argv[index + 1]
    return default


def prefixed_value(argv: list[str], prefix: str) -> str | None:
    for token in argv:
        if token.startswith(prefix):
            return token[len(prefix):]
    return None


# -------------------------------------------------------------------- fixtures

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -oX - -sV" version="7.99">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="192.168.65.254" addrtype="ipv4"/>
    <hostnames><hostname name="host.docker.internal" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="23">
        <state state="open"/>
        <service name="telnet" product="Linux telnetd" version=""/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="open"/>
        <service name="mysql" product="MySQL" version="8.0.32"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.49"/>
      </port>
      <port protocol="tcp" portid="9090">
        <state state="open"/>
        <service name="http" product="SimpleHTTPServer" version="0.6"/>
      </port>
    </ports>
  </host>
</nmaprun>"""

NMAP_XML_VULNERS = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -oX - -sV --script vulners" version="7.99">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="192.168.65.254" addrtype="ipv4"/>
    <hostnames><hostname name="host.docker.internal" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.49"/>
        <script id="vulners" output="CVE-2021-41773 7.5 https://vulners.com/cve/CVE-2021-41773">
          <table key="CVE-2021-41773">
            <elem key="cvss">7.5</elem>
            <elem key="type">cve</elem>
          </table>
        </script>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="open"/>
        <service name="mysql" product="MySQL" version="8.0.32"/>
      </port>
    </ports>
  </host>
</nmaprun>"""

NMAP_XML_TCP_UDP = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.99"><host><status state="up"/>
<address addr="192.0.2.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="53"><state state="open"/><service name="domain" product="BIND" version="9.18"/></port>
<port protocol="udp" portid="53"><state state="open"/><service name="domain" product="BIND" version="9.18"/></port>
</ports></host></nmaprun>"""

NUCLEI_JSONL = "\n".join([
    json.dumps({
        "template-id": "CVE-2021-41773",
        "info": {
            "name": "Apache 2.4.49 Path Traversal",
            "severity": "critical",
            "description": "Apache 2.4.49 allows path traversal.",
            "remediation": "Upgrade Apache.",
            "classification": {"cve-id": ["CVE-2021-41773"],
                               "cwe-id": ["cwe-22"], "cvss-score": 9.8},
            "reference": ["https://httpd.apache.org/security/vulnerabilities_24.html"],
            "tags": ["cve", "apache"],
        },
        "matched-at": "http://host.docker.internal:9090/cgi-bin/.%2e/.%2e/etc/passwd",
        "host": "host.docker.internal:9090", "port": "9090", "type": "http",
    }),
    json.dumps({
        "template-id": "tech-detect",
        "info": {"name": "Apache Detection", "severity": "info",
                 "description": "Apache detected.", "tags": ["tech"]},
        "matched-at": "http://host.docker.internal:9090/",
        "host": "host.docker.internal:9090", "port": "9090", "type": "http",
    }),
]) + "\n"

ZAP_XML = """<?xml version="1.0"?>
<OWASPZAPReport programName="ZAP" version="2.17.0">
  <site name="http://host.docker.internal:9090" host="host.docker.internal" port="9090" ssl="false">
    <alerts>
      <alertitem>
        <pluginid>40034</pluginid>
        <alert>.env Information Leak</alert>
        <riskcode>2</riskcode>
        <confidence>2</confidence>
        <riskdesc>Medium (Medium)</riskdesc>
        <desc>&lt;p&gt;One or more .env files were located on the server.&lt;/p&gt;</desc>
        <instances>
          <instance>
            <uri>http://host.docker.internal:9090/.env</uri>
            <method>GET</method><param></param><attack></attack>
            <evidence>HTTP/1.0 200 OK</evidence><otherinfo></otherinfo>
          </instance>
        </instances>
        <solution>&lt;p&gt;Ensure the .env file is not accessible.&lt;/p&gt;</solution>
        <reference>&lt;p&gt;https://owasp.org/www-community/vulnerabilities/Information_exposure&lt;/p&gt;</reference>
        <cweid>215</cweid><wascid>13</wascid>
      </alertitem>
      <alertitem>
        <pluginid>10038</pluginid>
        <alert>Content Security Policy (CSP) Header Not Set</alert>
        <riskcode>2</riskcode>
        <confidence>3</confidence>
        <riskdesc>Medium (High)</riskdesc>
        <desc>&lt;p&gt;CSP is missing.&lt;/p&gt;</desc>
        <instances>
          <instance><uri>http://host.docker.internal:9090/</uri><method>GET</method>
            <param></param><attack></attack><evidence></evidence><otherinfo></otherinfo></instance>
        </instances>
        <solution>&lt;p&gt;Set a CSP header.&lt;/p&gt;</solution>
        <reference>&lt;p&gt;https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP&lt;/p&gt;</reference>
        <cweid>693</cweid><wascid>15</wascid>
      </alertitem>
      <alertitem>
        <pluginid>10111</pluginid>
        <alert>Authentication Request Identified</alert>
        <riskcode>0</riskcode>
        <confidence>2</confidence>
        <riskdesc>Informational (Medium)</riskdesc>
        <desc>&lt;p&gt;An authentication request was identified.&lt;/p&gt;</desc>
        <instances>
          <instance><uri>http://host.docker.internal:9090/login</uri><method>POST</method>
            <param>username</param><attack></attack><evidence>username</evidence>
            <otherinfo></otherinfo></instance>
        </instances>
        <solution>&lt;p&gt;None.&lt;/p&gt;</solution>
        <reference>&lt;p&gt;&lt;/p&gt;</reference>
        <cweid>0</cweid><wascid>0</wascid>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>"""

NIKTO_JSON = json.dumps([{
    "host": "host.docker.internal", "ip": "192.168.65.254", "port": 9090,
    "vulnerabilities": [
        {"id": "999001", "method": "GET", "url": "/cgi-bin/test.cgi",
         "msg": "Remote code execution vulnerability (CVE-2021-41773) in cgi-bin.",
         "references": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"},
        {"id": "013587", "method": "GET", "url": "/",
         "msg": "Suggested security header missing: x-frame-options.",
         "references": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"},
        {"id": "000999", "method": "GET", "url": "/files/",
         "msg": "Directory indexing found: /files/", "references": ""},
        {"id": "000500", "method": "OPTIONS", "url": "/",
         "msg": "Allowed HTTP methods: GET, POST, OPTIONS", "references": ""},
        {"id": "000123", "method": "GET", "url": "/",
         "msg": "Server leaks a private IP address.", "references": ""},
    ],
}])

SEARCHSPLOIT_JSON = json.dumps({
    "SEARCH": "Apache httpd 2.4.49",
    "RESULTS_EXPLOIT": [
        {"Title": "Apache HTTP Server 2.4.49 - Path Traversal", "EDB-ID": "50383",
         "Path": "/usr/share/exploitdb/exploits/multiple/webapps/50383.py",
         "Date": "2021-10-05", "Author": "x", "Type": "webapps", "Platform": "multiple",
         "Codes": "CVE-2021-41773"},
        {"Title": "Apache Tomcat 9.0.0 - Remote Code Execution", "EDB-ID": "99999",
         "Path": "/tmp/99999", "Date": "2020-01-01", "Author": "y", "Type": "remote",
         "Platform": "java", "Codes": ""},
        {"Title": "macOS 11 - Local Privilege Escalation", "EDB-ID": "88888",
         "Path": "/tmp/88888", "Date": "2021-01-01", "Author": "z", "Type": "local",
         "Platform": "macOS", "Codes": ""},
    ],
})

SQLMAP_FP = """
[INFO] testing connection to the target URL
[INFO] GET parameter 'q' appears to be 'AND boolean-based blind - WHERE or HAVING clause' injectable
[WARNING] false positive or unexploitable injection point detected
[WARNING] GET parameter 'q' does not seem to be injectable
[ERROR] all tested parameters do not appear to be injectable
"""

SQLMAP_CONFIRMED = """
[INFO] testing connection to the target URL
[INFO] GET parameter 'q' appears to be 'AND boolean-based blind - WHERE or HAVING clause' injectable
[INFO] GET parameter 'q' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N
sqlmap identified the following injection point(s) with a total of 3 HTTP(s) requests:
---
Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: q=test' AND 1=1-- -
---
[INFO] the back-end DBMS is MySQL
"""

HYDRA_OUTPUT = ("[DATA] max 4 tasks per 1 server, overall 4 tasks, 24 login tries "
                "(3l/8p), ~6 tries per task\n"
                "[22][ssh] host: 10.0.0.5   login: root   password: toor\n"
                "[STATUS] attack finished for 10.0.0.5 (valid pair found)\n")

SUBFINDER_JSONL = "\n".join([
    json.dumps({"host": "api.example.com", "input": "example.com", "source": "crtsh"}),
    json.dumps({"host": "dev.example.com", "input": "example.com", "source": "dnsdumpster"}),
    json.dumps({"host": "api.example.com", "input": "example.com", "source": "crtsh"}),
]) + "\n"

WHATWEB_JSON = json.dumps([{
    "target": "http://host.docker.internal:9090/",
    "http_status": 200,
    "plugins": {
        "Country": {"string": ["RESERVED"], "module": ["ZZ"]},
        "HTTPServer": {"string": ["SimpleHTTP/0.6 Python/3.9.6"]},
        "Python": {"version": ["3.9.6"]},
        "IP": {"string": ["192.168.65.254"]},
    },
}])


# ----------------------------------------------------------------------- tests

def test_registry_discovers_all_adapters():
    assert set(tool_names()) == {
        "nmap", "nmap_vuln", "nuclei", "searchsploit", "zap", "ffuf", "wapiti",
        "sqlmap", "hydra", "subfinder", "amass", "whatweb", "nikto", "ssh_inventory",
        "linux_audit", "aws_audit", "azure_audit", "windows_audit", "linpeas", "winpeas",
        "dnsx", "naabu", "param_fuzz",
    }


def test_nmap_parses_xml_maps_loopback_and_emits_sensitive_ports(tmp_path):
    def handler(ctx, tool, argv):
        assert tool == "nmap"
        assert "-oX" in argv
        return ExecResult(0, "Warning: host discovery changed\n" + NMAP_XML)

    ctx, executor = make_ctx(
        tmp_path, NmapTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="ip")],
        options={"nmap_timing": "T4", "nmap_ports": "1-1000"},
    )
    outcome = NmapTool().run(ctx)

    assert outcome.ok is True
    assert outcome.summary["open_ports"] == 4
    assert outcome.summary["hosts"] == 1
    assert "-T4" in executor.calls[0][1]
    assert "host.docker.internal" in executor.calls[0][1]
    assert "127.0.0.1" not in executor.calls[0][1]

    by_port = {finding["port"]: finding for finding in outcome.findings}
    assert by_port[23]["severity"] == "high"
    assert by_port[3306]["severity"] == "medium"
    # A web server on a non-standard port is discovery context, never a finding.
    assert 9090 not in by_port
    assert 80 not in by_port  # plain standard HTTP stays in the port table only
    assert all(finding["severity"] != "info" for finding in outcome.findings)
    assert by_port[23]["confidence"] == "likely"
    assert by_port[23]["host"] == "127.0.0.1"

    services = ctx.shared["services"]
    assert {(s["host"], s["port"]) for s in services} >= {("127.0.0.1", 23),
                                                          ("127.0.0.1", 3306)}
    assert "http://127.0.0.1:9090/" in ctx.shared["urls"]
    assert all("host.docker.internal" not in url for url in ctx.shared["urls"])


def test_nmap_timing_accepts_bare_integer(tmp_path):
    def handler(ctx, tool, argv):
        return ExecResult(0, NMAP_XML)

    ctx, executor = make_ctx(
        tmp_path, NmapTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="ip")],
        options={"nmap_timing": 5, "nmap_ports": "1-1000"},
    )
    NmapTool().run(ctx)
    assert "-T5" in executor.calls[0][1]


def test_nmap_vulners_scripts_emit_likely_cve_findings(tmp_path):
    def handler(ctx, tool, argv):
        assert tool == "nmap"
        if "-sn" in argv:
            return ExecResult(0, NMAP_XML_VULNERS)
        assert arg_after(argv, "--script") == "vulners"
        return ExecResult(0, NMAP_XML_VULNERS)

    ctx, executor = make_ctx(
        tmp_path, NmapTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="ip")],
        options={"nmap_scripts": "vulners", "allow_vuln_scripts": True, "nmap_ports": "1-1000"},
    )
    outcome = NmapTool().run(ctx)

    assert outcome.ok is True
    assert outcome.summary["vulners"] == 1
    cve = next(f for f in outcome.findings if f["cve"])
    assert cve["cve"] == "CVE-2021-41773"
    assert cve["cvss"] == 7.5
    assert cve["severity"] == "high"
    assert cve["confidence"] == "likely"
    assert cve["port"] == 80
    assert "vulners" in cve["evidence"]
    assert any("nvd.nist.gov" in ref for ref in cve["refs"])
    mysql = [f for f in outcome.findings if f["port"] == 3306]
    assert mysql and mysql[0]["confidence"] == "likely"


def test_nuclei_parses_jsonl_and_rewrites_mapped_origin(tmp_path):
    def handler(ctx, tool, argv):
        assert tool == "nuclei"
        assert "-jsonl" in argv and "-l" in argv
        return ExecResult(0, NUCLEI_JSONL)

    ctx, executor = make_ctx(
        tmp_path, NucleiTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/")],
        options={"nuclei_severity": "critical,high,medium,low,info"},
    )
    outcome = NucleiTool().run(ctx)

    assert outcome.ok is True
    assert len(outcome.findings) == 2
    cve = next(f for f in outcome.findings if f["cve"])
    assert cve["cve"] == "CVE-2021-41773"
    assert cve["severity"] == "critical"
    assert cve["cvss"] == 9.8
    assert cve["cwe"] == "CWE-22"
    assert cve["target"].startswith("http://127.0.0.1:9090/")
    assert any("nvd.nist.gov" in ref for ref in cve["refs"])
    assert all("host.docker.internal" not in f["target"] for f in outcome.findings)
    assert ctx.shared["urls"] and all("host.docker.internal" not in u for u in ctx.shared["urls"])
    assert cve["confidence"] == "likely"
    tech = next(f for f in outcome.findings if f["severity"] == "info")
    assert tech["confidence"] == "informational"


def test_nuclei_passes_exclude_tags(tmp_path):
    captured: list[list[str]] = []

    def handler(ctx, tool, argv):
        captured.append(list(argv))
        return ExecResult(0, "")

    ctx, executor = make_ctx(
        tmp_path, NucleiTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/")],
        options={"nuclei_exclude_tags": "dos, fuzz ,intrusive"},
    )
    outcome = NucleiTool().run(ctx)

    assert outcome.ok is True
    assert captured
    assert arg_after(captured[0], "-etags") == "dos,fuzz,intrusive"
    assert arg_after(captured[0], "-severity")


def test_nuclei_tolerates_missing_templates_as_zero_results(tmp_path):
    def handler(ctx, tool, argv):
        return ExecResult(1, "[FTL] Could not run nuclei: no templates provided for scan")

    ctx, executor = make_ctx(
        tmp_path, NucleiTool, handler,
        targets=[ToolTarget(host="example.com", kind="domain")],
    )
    outcome = NucleiTool().run(ctx)
    assert outcome.ok is True
    assert outcome.findings == []
    assert outcome.summary["matches"] == 0


def test_zap_baseline_parses_xml_alerts(tmp_path):
    def handler(ctx, tool, argv):
        assert tool == "zap-baseline.py"
        quickout = arg_after(argv, "-x")
        assert quickout
        executor.files[quickout] = ZAP_XML
        return ExecResult(0, "Attack complete")

    ctx, executor = make_ctx(
        tmp_path, ZapTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/")],
    )
    executor.available = lambda name: name == "zap-baseline.py"
    outcome = ZapTool().run(ctx)

    assert outcome.ok is True
    assert len(outcome.findings) == 3
    env = next(f for f in outcome.findings if ".env" in f["name"])
    assert env["severity"] == "medium"
    assert env["cwe"] == "CWE-215"
    assert env["host"] == "127.0.0.1"
    assert "host.docker.internal" not in env["evidence"]
    assert ".env" in env["evidence"]
    assert any("http" in ref for ref in env["refs"])
    assert env["confidence"] == "likely"
    assert outcome.summary["mode"] == "baseline"
    auth = next(f for f in outcome.findings if f["template_id"] == "10111")
    assert auth["severity"] == "info"
    assert auth["confidence"] == "informational"


def _ffuf_handler(document: str, captured: list[list[str]]):
    """Serve an ffuf JSON document and record the ffuf argv."""
    def handler(ctx, tool, argv):
        if tool == "/bin/sh":
            return ExecResult(1, "")  # configured wordlist does not exist
        assert tool == "ffuf"
        captured.append(list(argv))
        out = arg_after(argv, "-o")
        assert out
        ctx.executor.files[out] = document
        return ExecResult(0, "")

    return handler


def test_ffuf_uses_bundled_wordlist_and_maps_loopback(tmp_path, monkeypatch):
    shell = lab.SPA_SHELL
    probe_map = lab.ProbeMap(lab.response(200, shell))
    monkeypatch.setattr(ffuf_module, "http_probe", probe_map)
    document = lab.ffuf_json([
        {"path": ".env", "status": 200, "length": len(shell), "content_type": "text/html"},
        {"path": ".git/config", "status": 200, "length": len(shell),
         "content_type": "text/html; charset=utf-8"},
        {"path": "admin", "status": 200, "length": len(shell), "content_type": "text/html"},
    ])
    captured: list[list[str]] = []
    ctx, executor = make_ctx(
        tmp_path, FfufTool, _ffuf_handler(document, captured),
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/")],
    )
    outcome = FfufTool().run(ctx)

    assert outcome.ok is True
    assert outcome.summary["wordlist"] == "bundled"
    assert captured and "host.docker.internal" in arg_after(captured[0], "-u", "")
    # ffuf quality flags: auto-calibration plus a 200/206-only match set.
    assert "-ac" in captured[0]
    assert arg_after(captured[0], "-mc") == "200,206"
    assert arg_after(captured[0], "-fc") == "404"
    # SPA soft-404: every hit is the shell, so nothing is a finding.
    assert outcome.findings == []
    assert outcome.summary["hits"] == 3
    assert outcome.summary["baseline_filtered"] == 3
    assert outcome.summary["discovered_paths"] == []
    assert outcome.summary["baseline"][0]["status"] == 200
    assert outcome.summary["baseline"][0]["available"] is True
    assert probe_map.calls and all("127.0.0.1:9090" in url for url in probe_map.calls)


def test_ffuf_403_everything_yields_no_findings(tmp_path, monkeypatch):
    """A WAF answering 403 to every path is a denial, not exposure."""
    probe_map = lab.ProbeMap(lab.response(403, b"Access denied\n", "text/plain"))
    monkeypatch.setattr(ffuf_module, "http_probe", probe_map)
    document = lab.ffuf_json([
        {"path": ".git/config", "status": 403, "length": 14, "content_type": "text/plain"},
        {"path": ".env", "status": 403, "length": 14, "content_type": "text/plain"},
        {"path": "admin", "status": 301, "length": 0, "content_type": "text/html",
         "location": "/admin/"},
        {"path": "backup.zip", "status": 500, "length": 0, "content_type": "text/html"},
    ])
    captured: list[list[str]] = []
    ctx, executor = make_ctx(
        tmp_path, FfufTool, _ffuf_handler(document, captured),
        targets=[ToolTarget(host="finstore.by", kind="url", url="https://finstore.by/")],
    )
    outcome = FfufTool().run(ctx)

    assert outcome.ok is True
    assert outcome.findings == []
    assert outcome.summary["baseline"][0]["status"] == 403
    assert outcome.summary["baseline_filtered"] == 0
    assert outcome.summary["discovered_paths"] == []
    reasons = " ".join(item["reason"] for item in outcome.summary["rejected_paths"])
    assert "HTTP 403" in reasons and "HTTP 301" in reasons and "HTTP 500" in reasons


def test_ffuf_confirms_only_validated_sensitive_files(tmp_path, monkeypatch):
    """A real .git/config, .env and backup.zip still produce confirmed findings."""
    base = "http://127.0.0.1:9090"
    routes = {
        f"{base}/.git/config": lab.response(200, lab.REAL_GIT_CONFIG, "text/plain"),
        f"{base}/.env": lab.response(200, lab.REAL_ENV, "text/plain"),
        f"{base}/backup.zip": lab.response(200, lab.REAL_ZIP, "application/zip"),
        f"{base}/admin": lab.response(200, lab.ADMIN_PAGE, "text/html; charset=utf-8"),
    }
    probe_map = lab.ProbeMap(
        lab.response(404, b"<!doctype html><title>404</title>", "text/html"), routes)
    monkeypatch.setattr(ffuf_module, "http_probe", probe_map)
    document = lab.ffuf_json([
        {"path": ".git/config", "status": 200, "length": len(lab.REAL_GIT_CONFIG),
         "content_type": "text/plain"},
        {"path": ".env", "status": 200, "length": len(lab.REAL_ENV),
         "content_type": "text/plain"},
        {"path": "backup.zip", "status": 200, "length": len(lab.REAL_ZIP),
         "content_type": "application/zip"},
        {"path": "admin", "status": 200, "length": len(lab.ADMIN_PAGE),
         "content_type": "text/html; charset=utf-8"},
    ])
    captured: list[list[str]] = []
    ctx, executor = make_ctx(
        tmp_path, FfufTool, _ffuf_handler(document, captured),
        targets=[ToolTarget(host="127.0.0.1", kind="url", url=f"{base}/")],
    )
    outcome = FfufTool().run(ctx)

    assert outcome.ok is True
    assert len(outcome.findings) == 3
    assert {finding["severity"] for finding in outcome.findings} == {"high"}
    assert all(finding["confidence"] == "confirmed" for finding in outcome.findings)
    targets = {finding["target"] for finding in outcome.findings}
    assert targets == {f"{base}/.git/config", f"{base}/.env", f"{base}/backup.zip"}
    assert all(finding["host"] == "127.0.0.1:9090" for finding in outcome.findings)
    env = next(f for f in outcome.findings if f["target"].endswith("/.env"))
    assert "KEY=value" in env["description"]
    assert "DB_HOST=***" in env["evidence"]
    assert "s3cr3t-db-password" not in env["evidence"]
    assert "sk_live" not in env["evidence"]
    # Page-class paths are scan context, never findings.
    assert not any(finding["target"].endswith("/admin")
                   for finding in outcome.findings)
    assert any(item["path"] == "/admin"
               for item in outcome.summary["discovered_paths"])
    assert outcome.summary["sensitive"] == 4
    assert outcome.summary["verified"] == 4


def test_ffuf_collapses_default_port_and_host_duplicates(tmp_path, monkeypatch):
    probe_map = lab.ProbeMap(lab.response(404, b"nope", "text/plain"))
    monkeypatch.setattr(ffuf_module, "http_probe", probe_map)
    captured: list[list[str]] = []
    ctx, executor = make_ctx(
        tmp_path, FfufTool, _ffuf_handler(lab.ffuf_json([]), captured),
        targets=[
            ToolTarget(host="example.com", kind="url", url="https://example.com/"),
            ToolTarget(host="example.com", kind="url", url="https://example.com:443/"),
            ToolTarget(host="example.com", kind="url", url="https://example.com:443"),
        ],
        shared={"urls": ["https://example.com:443/"]},
    )
    outcome = FfufTool().run(ctx)

    assert outcome.ok is True
    assert outcome.summary["urls"] == 1
    assert outcome.summary["origins"] == 1
    assert len(captured) == 1
    assert arg_after(captured[0], "-u") == "https://example.com/FUZZ"


def test_web_urls_canonical_dedupe_preserves_order(tmp_path):
    ctx, _ = make_ctx(
        tmp_path, FfufTool, lambda ctx, tool, argv: ExecResult(0, ""),
        targets=[ToolTarget(host="example.com", kind="url",
                            url="https://example.com:443/")],
        shared={"urls": ["https://example.com/", "http://example.com/",
                         "https://example.com/#fragment"]},
    )
    # An HTTPS-only URL does not authorize downgrades, alternate ports or other hosts.
    ctx.shared["urls"].extend(["https://other.test/", "https://example.com:8443/"])
    assert web_urls(ctx) == ["https://example.com/"]
    ctx.targets.append(ToolTarget(host="example.com", kind="url", url="http://example.com/"))
    assert web_urls(ctx) == ["https://example.com/", "http://example.com/"]


def test_ffuf_without_baseline_emits_no_findings(tmp_path, monkeypatch):
    """If the origin cannot be baselined, sensitive hits must not become findings."""
    probe_map = lab.ProbeMap(lab.unreachable("connect timeout"))
    monkeypatch.setattr(ffuf_module, "http_probe", probe_map)
    document = lab.ffuf_json([
        {"path": ".env", "status": 200, "length": len(lab.REAL_ENV),
         "content_type": "text/plain"},
    ])
    captured: list[list[str]] = []
    ctx, executor = make_ctx(
        tmp_path, FfufTool, _ffuf_handler(document, captured),
        targets=[ToolTarget(host="example.com", kind="url", url="https://example.com/")],
    )
    outcome = FfufTool().run(ctx)

    assert outcome.ok is True
    assert outcome.findings == []
    assert outcome.summary["baseline"][0]["available"] is False
    assert outcome.summary["baseline_filtered"] == 0
    assert "-ac" in captured[0]  # auto-calibration still runs
    reasons = " ".join(item["reason"] for item in outcome.summary["rejected_paths"])
    assert "baseline unavailable" in reasons


def test_nikto_parses_json_array_and_classifies(tmp_path):
    def handler(ctx, tool, argv):
        assert tool == "nikto"
        out = arg_after(argv, "-output")
        assert out
        executor.files[out] = NIKTO_JSON
        return ExecResult(0, "")

    ctx, executor = make_ctx(
        tmp_path, NiktoTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/"),
                 ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/login")],
    )
    outcome = NiktoTool().run(ctx)

    assert outcome.ok is True
    # The same messages reported for two URLs are deduped per host.
    assert outcome.summary["items"] == 10
    assert len(outcome.findings) == 5
    rce = next(f for f in outcome.findings if "Remote code execution" in f["name"])
    assert rce["severity"] == "critical"
    assert rce["cve"] == "CVE-2021-41773"
    assert rce["confidence"] == "likely"
    header = next(f for f in outcome.findings if "x-frame-options" in f["name"])
    assert header["severity"] == "low"
    assert header["confidence"] == "informational"
    indexing = next(f for f in outcome.findings if "Directory indexing" in f["name"])
    assert indexing["severity"] == "medium"
    assert indexing["confidence"] == "likely"


def test_searchsploit_requires_product_and_version_match(tmp_path):
    shared = {
        "services": [
            {"host": "127.0.0.1", "port": 80, "service": "http",
             "product": "Apache httpd", "version": "2.4.49"},
            {"host": "127.0.0.1", "port": 8080, "service": "http",
             "product": "nginx", "version": "1.18.0"},
        ],
        "technologies": ["HTML5", "Title Search", "jQuery"],
    }

    def handler(ctx, tool, argv):
        assert tool == "searchsploit"
        query = argv[argv.index("--json") + 1]
        return ExecResult(0, SEARCHSPLOIT_JSON if "Apache" in query else
                          json.dumps({"RESULTS_EXPLOIT": []}))

    ctx, executor = make_ctx(
        tmp_path, SearchsploitTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="ip")], shared=shared,
    )
    outcome = SearchsploitTool().run(ctx)

    assert outcome.ok is True
    assert outcome.summary["queries"] == 2  # only the two nmap services, no technologies
    assert len(outcome.findings) == 1
    finding = outcome.findings[0]
    assert finding["severity"] == "medium"
    assert finding["confidence"] == "likely"
    assert "Path Traversal" in finding["name"]
    assert finding["cve"] == "CVE-2021-41773"
    assert finding["refs"][0].endswith("/exploits/50383")
    assert "Tomcat" not in finding["name"]
    assert "macOS" not in finding["evidence"]


def test_sqlmap_rejects_false_positive_warnings(tmp_path):
    def handler(ctx, tool, argv):
        if tool == "/bin/sh":
            return ExecResult(0, "")
        assert "host.docker.internal" in arg_after(argv, "-u", "")
        return ExecResult(0, SQLMAP_FP)

    ctx, executor = make_ctx(
        tmp_path, SqlmapTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/search?q=test")],
    )
    outcome = SqlmapTool().run(ctx)

    assert outcome.ok is True
    assert outcome.findings == []
    assert outcome.summary["urls_tested"] == 1
    assert outcome.summary["findings"] == 0


def test_sqlmap_rejects_false_positive_csv_row(tmp_path):
    """A results CSV row is not proof when its Note(s) says false positive."""
    csv_text = ("Target URL,Place,Parameter,Technique(s),Note(s)\n"
                "http://host.docker.internal:9090/search?q=test,GET,q,U,"
                "false positive or unexploitable\n")

    def handler(ctx, tool, argv):
        if tool == "/bin/sh":
            return ExecResult(0, csv_text)
        return ExecResult(0, SQLMAP_FP)

    ctx, executor = make_ctx(
        tmp_path, SqlmapTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/search?q=test")],
    )
    outcome = SqlmapTool().run(ctx)
    assert outcome.ok is True
    assert outcome.findings == []
    assert outcome.summary["findings"] == 0


def test_sqlmap_accepts_confirmed_csv_only(tmp_path):
    """A clean results CSV row is accepted when sqlmap prints no Parameter block."""
    csv_text = ("Target URL,Place,Parameter,Technique(s),Note(s)\n"
                "http://host.docker.internal:9090/item?id=1,GET,id,"
                "boolean-based blind,confirmed by sqlmap\n")

    def handler(ctx, tool, argv):
        if tool == "/bin/sh":
            return ExecResult(0, csv_text)
        return ExecResult(0, "[INFO] GET parameter 'id' appears to be dynamic")

    ctx, executor = make_ctx(
        tmp_path, SqlmapTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/item?id=1")],
    )
    outcome = SqlmapTool().run(ctx)
    assert outcome.ok is True
    assert len(outcome.findings) == 1
    assert "'id'" in outcome.findings[0]["name"]


def test_sqlmap_confirms_vulnerable_parameter_and_dedupes_crawl(tmp_path):
    def handler(ctx, tool, argv):
        if tool == "/bin/sh":
            return ExecResult(0, "")
        return ExecResult(0, SQLMAP_CONFIRMED)

    ctx, executor = make_ctx(
        tmp_path, SqlmapTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/search?q=a")],
        shared={"urls": ["http://127.0.0.1:9090/search?q=b"]},
    )
    outcome = SqlmapTool().run(ctx)

    assert outcome.ok is True
    assert outcome.summary["urls_tested"] == 2
    assert len(outcome.findings) == 1  # same host/path/param discovered twice
    finding = outcome.findings[0]
    assert finding["severity"] == "high"
    assert finding["confidence"] == "confirmed"
    assert finding["cwe"] == "CWE-89"
    assert "'q'" in finding["name"]
    assert finding["host"] == "127.0.0.1"
    assert "boolean-based blind" in finding["evidence"]


def test_sqlmap_forms_mode_tests_queryless_url(tmp_path):
    seen: list[list[str]] = []

    def handler(ctx, tool, argv):
        if tool == "/bin/sh":
            return ExecResult(0, "")
        seen.append(argv)
        return ExecResult(0, SQLMAP_CONFIRMED)

    ctx, executor = make_ctx(
        tmp_path, SqlmapTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/login")],
        options={"sqlmap_forms": True},
    )
    outcome = SqlmapTool().run(ctx)

    assert outcome.ok is True
    assert seen and "--forms" in seen[0] and "--crawl=1" in seen[0]
    assert len(outcome.findings) == 1


def test_hydra_refuses_without_authorization(tmp_path):
    calls: list[list[str]] = []

    def handler(ctx, tool, argv):
        calls.append(argv)
        return ExecResult(0, HYDRA_OUTPUT)

    ctx, executor = make_ctx(
        tmp_path, HydraTool, handler,
        targets=[ToolTarget(host="10.0.0.5", kind="ip")],
        shared={"services": [{"host": "10.0.0.5", "port": 22, "service": "ssh"}]},
        options={},
    )
    outcome = HydraTool().run(ctx)

    assert outcome.ok is True
    assert outcome.findings == []
    assert outcome.summary["skipped"] == "credential attacks not authorized"
    assert calls == []


def test_hydra_authorized_finds_credential(tmp_path):
    def handler(ctx, tool, argv):
        return ExecResult(0, HYDRA_OUTPUT)

    ctx, executor = make_ctx(
        tmp_path, HydraTool, handler,
        targets=[ToolTarget(host="10.0.0.5", kind="ip")],
        shared={"services": [{"host": "10.0.0.5", "port": 22, "service": "ssh"}]},
        options={"allow_credential_attacks": True, "hydra_acknowledge": True},
    )
    outcome = HydraTool().run(ctx)

    assert outcome.ok is True
    assert len(outcome.findings) == 1
    finding = outcome.findings[0]
    assert finding["severity"] == "critical"
    assert "root" in finding["name"]
    # Recovered passwords are evidence of compromise, never stored: the finding
    # carries a non-reversible marker so it is safe to export in a report.
    assert "toor" not in finding["evidence"]
    assert "sha256:" in finding["evidence"]


def test_hydra_degrades_when_binary_missing(tmp_path):
    def handler(ctx, tool, argv):
        return ExecResult(127, "", error="hydra is not installed")

    ctx, executor = make_ctx(
        tmp_path, HydraTool, handler,
        targets=[ToolTarget(host="10.0.0.5", kind="ip")],
        shared={"services": [{"host": "10.0.0.5", "port": 22, "service": "ssh"}]},
        options={"allow_credential_attacks": True, "hydra_acknowledge": True},
    )
    outcome = HydraTool().run(ctx)

    assert outcome.ok is True
    assert outcome.findings == []
    assert "not available" in outcome.summary["skipped"]


def test_subfinder_parses_jsonl_and_dedupes(tmp_path):
    def handler(ctx, tool, argv):
        assert tool == "subfinder"
        assert arg_after(argv, "-d") == "example.com"
        return ExecResult(0, SUBFINDER_JSONL)

    ctx, executor = make_ctx(
        tmp_path, SubfinderTool, handler,
        targets=[ToolTarget(host="example.com", kind="domain")],
    )
    outcome = SubfinderTool().run(ctx)

    assert outcome.ok is True
    assert len(outcome.findings) == 2
    assert ctx.shared["subdomains"] == ["api.example.com", "dev.example.com"]


def test_nmap_parser_preserves_tcp_and_udp_same_port_services():
    records = _parse_hosts(NMAP_XML_TCP_UDP, {})
    assert [(item["protocol"], item["port"]) for item in records[0]["ports"]] == [
        ("tcp", 53), ("udp", 53)
    ]


def test_nmap_adapter_preserves_tcp_and_udp_services_in_shared_inventory(tmp_path):
    def handler(ctx, tool, argv):
        assert tool == "nmap"
        return ExecResult(0, NMAP_XML_TCP_UDP)

    ctx, _executor = make_ctx(
        tmp_path, NmapTool, handler,
        targets=[ToolTarget(host="192.0.2.10", kind="ip")],
        options={"nmap_discovery": False, "nmap_ports": "53", "nmap_transport": "both"},
    )
    outcome = NmapTool().run(ctx)
    assert outcome.ok is True
    assert {(row["port"], row["protocol"]) for row in ctx.shared["services"]} >= {
        (53, "tcp"), (53, "udp")
    }


def test_whatweb_parses_json_log_and_aggregates_technologies(tmp_path):
    def handler(ctx, tool, argv):
        assert tool == "whatweb"
        log = prefixed_value(argv, "--log-json=")
        assert log
        executor.files[log] = WHATWEB_JSON
        return ExecResult(0, "")

    ctx, executor = make_ctx(
        tmp_path, WhatwebTool, handler,
        targets=[ToolTarget(host="127.0.0.1", kind="url",
                            url="http://127.0.0.1:9090/")],
    )
    outcome = WhatwebTool().run(ctx)

    assert outcome.ok is True
    # Technology metadata is context, never a finding.
    assert outcome.findings == []
    assert outcome.summary["findings"] == 0
    assert any("Python 3.9.6" in tech for tech in outcome.summary["technologies"])
    assert outcome.summary["technology_count"] >= 2
    assert "Python 3.9.6" in ctx.shared["technologies"]
    assert outcome.summary["hosts_detail"][0]["host"] == "127.0.0.1:9090"
    assert "host.docker.internal" in " ".join(executor.calls[0][1])


def test_nikto_no_reports_is_failure(tmp_path):
    ctx, _ = make_ctx(tmp_path, NiktoTool, lambda *args: ExecResult(1, "Invalid output format"),
                      targets=[ToolTarget(host="example.test", kind="url", url="https://example.test/")])
    outcome = NiktoTool().run(ctx)
    assert not outcome.ok and outcome.summary["failures"] == 1


def test_zap_missing_baseline_never_falls_back(tmp_path):
    ctx, executor = make_ctx(tmp_path, ZapTool, lambda *_: pytest.fail("unexpected execution"),
                             targets=[ToolTarget(host="example.test", kind="url", url="https://example.test/")])
    executor.available = lambda name: name == "zap-full-scan.py"
    result = ZapTool().run(ctx)
    assert not result.ok and "zap-baseline.py" in result.error


def test_zap_preserves_instance_identity(tmp_path):
    from app.core.tools.zap import _parse_report
    ctx, _ = make_ctx(tmp_path, ZapTool, None)
    url = "https://example.test/"
    instances = "".join(f"<instance><uri>{url}{path}</uri><param>{param}</param></instance>"
                        for path, param in [("a", "x"), ("b", "x"), ("b", "y"), ("a", "x")])
    xml = f"<report><alertitem><pluginid>1</pluginid><instances>{instances}</instances></alertitem></report>"
    rows = _parse_report(xml, ctx, url, url)
    assert len({r["fingerprint"] for r in rows}) == 3


def test_zap_catalog_checks_baseline_on_selected_backend():
    executor = FakeExecutor()
    executor.backend.available = lambda name: name == "zaproxy"
    row = ZapTool().as_catalog(executor)
    assert not row["available"] and not row["baseline_available"]
    assert "zap-baseline.py" in row["baseline_note"]
    executor.backend.available = lambda name: name == "zap-baseline.py"
    row = ZapTool().as_catalog(executor)
    assert row["available"] and row["baseline_available"]
    assert not executor.calls
