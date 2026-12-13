"""Offline regression cases for the operator boundary."""
import io
import socket
import sys

import httpx
import pytest
from fastapi.testclient import TestClient

from app import config
from app.core.csvsafe import safe_row
from app.core.executor import HostBackend
from app.core.pipeline import _probe_web_urls
from app.core.scanning import sanitize_options
from app.core.targets import parse_target, validated_addresses
from app.core.tools.base import ToolTarget
from app.main import app


def test_instance_key(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "API_KEY", "")
    key = config.load_api_key()
    assert len(key) >= 40 and key == config.load_api_key()
    assert (tmp_path / ".api_key").stat().st_mode & 0o777 == 0o600


def test_access():
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/", headers={"host": "unknown.example"}).status_code == 400
        for path in ("/api/status", "/api/projects", "/api/docs", "/api/openapi.json"):
            response = client.get(path)
            assert response.status_code == 401
            assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        auth = {"Authorization": "Bearer test-only-key"}
        assert client.get("/api/system/meta", headers=auth).status_code == 200
        for origin in ("null", "http://localhost:4444", "https://testserver"):
            deny = client.post("/api/session", headers={**auth, "Origin": origin})
            assert deny.status_code == 403 and "access-control-allow-origin" not in deny.headers
        result = client.post("/api/session", headers={"X-API-Key": "test-only-key"})
        assert result.status_code == 204 and "HttpOnly" in result.headers["set-cookie"]
        assert client.get("/api/system/meta").status_code == 200
        assert client.post("/api/session").status_code == 401
        assert client.delete("/api/session").status_code == 403
        cookie = client.cookies.get("assay_session")
        assert client.delete("/api/session", headers={"Origin": "http://testserver"}).status_code == 204
        assert client.get("/api/system/meta", headers={"cookie": f"assay_session={cookie}"}).status_code == 401


@pytest.mark.parametrize("key", ["nmap_args", "nuclei_args", "ffuf_args", "sqlmap_args",
                                 "zap_args", "ffuf_wordlist", "nmap_scripts", "extra_headers"])
def test_forbidden_options(key):
    with pytest.raises(ValueError, match="unsupported"):
        sanitize_options({key: "operator input"})


@pytest.mark.parametrize("value", [
    "::ffff:169.254.169.254", "http://2852039166/", "0xa9fea9fe", "http://127.1",
    "http://0177.0.0.1/", "metadata.google.internal.", "100.100.100.200", "192.0.0.192",
    "http://localhost/", "http://foo.localhost/", "http://bad host/", "http://$(id)/",
    "https://host%0d%0a.invalid", "http://[::ffff:127.0.0.1]/",
])
def test_rejected_targets(value, monkeypatch):
    monkeypatch.setattr(config, "ALLOW_LOCAL_TARGETS", False)
    assert not parse_target(value).valid


def test_idn_and_mixed_dns(monkeypatch):
    parsed = parse_target("https://прыклад.бел/test")
    assert parsed.valid and parsed.host.startswith("xn--") and parsed.url.isascii()
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [
        (0, 0, 0, "", (host, 0)) for host in ["192.0.2.1", "169.254.169.254"]])
    with pytest.raises(ValueError, match="blocked"):
        validated_addresses(parsed.host)


def test_probe_does_not_follow_or_replay_credentials(monkeypatch):
    calls = []

    def redirect(request):
        calls.append(request)
        return httpx.Response(302, headers={"Location": "https://other.test/"})

    monkeypatch.setattr("app.core.pipeline.validated_addresses", lambda host: ["192.0.2.20"])
    client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(redirect), **kw))
    result = _probe_web_urls([ToolTarget("example.test", kind="url", url="https://example.test/")],
                             {"extra_headers": ["X-API-Key: secret"]}, io.StringIO(), shared={})
    assert result == [] and len(calls) == 1
    assert calls[0].url.host == "192.0.2.20" and calls[0].headers["host"] == "example.test"
    assert "x-api-key" not in calls[0].headers


def test_bounded_process_output(monkeypatch):
    monkeypatch.setenv("PRIVATE_SERVER_VALUE", "hidden")
    code = """import os,sys
assert 'PRIVATE_SERVER_VALUE' not in os.environ
print('diagnostic',file=sys.stderr)
print('first' + 'x'*4100000 + 'last',end='')"""
    result = HostBackend().run([sys.executable, "-c", code], timeout=10)
    assert result.ok and result.truncated and result.stderr.strip() == "diagnostic"
    assert result.output.startswith("first") and result.output.endswith("last")
    assert "diagnostic" not in result.output


def test_csv_cells():
    assert list(safe_row(["=1", "+2", "  -3", "\t@x", 12, "ok"])) == [
        "'=1", "'+2", "'  -3", "'\t@x", 12, "ok"]


def test_docker_cancel_uses_same_job_marker(monkeypatch):
    import subprocess
    from app.core import executor

    backend = executor.DockerBackend("test-only")
    calls = []
    monkeypatch.setattr(backend, "_docker", lambda: "docker")
    monkeypatch.setattr(backend, "running", lambda: True)
    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: calls.append(cmd))
    monkeypatch.setattr(executor, "_pump", lambda *args: executor.ExecResult(cancelled=True))

    def cleanup(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", cleanup)
    assert backend.run(["true"], 10).cancelled
    job, stop = calls
    assert job[job.index("-e") + 1] == stop[-1]
    assert stop[-1].startswith("ASSAY_JOB=")
    assert job[-4:] == ["timeout", "--kill-after=3s", "10s", "true"]
    assert stop[:4] == ["docker", "exec", "test-only", "python3"]


def test_profile_rejects_unlisted_tools():
    with TestClient(app, headers={"X-API-Key": "test-only-key"}) as client:
        project = client.post("/api/projects", json={"name": "Profile limits"}).json()
        path = "/api/projects/" + project["id"]
        try:
            assert client.post(path + "/targets", json={"values": ["192.0.2.30"]}).status_code == 201
            result = client.post("/api/scans", json={
                "project_id": project["id"], "profile": "quick", "tools": ["nikto"],
                "authorization": {"confirmed": True}})
            assert result.status_code == 400 and "outside" in result.json()["detail"]
        finally:
            client.delete(path)
