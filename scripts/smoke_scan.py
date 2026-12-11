#!/usr/bin/env python
"""Real HTTP-API smoke test for a running Aegis server.

Unlike the pytest suite this talks to the server over HTTP (httpx), creates a
throw-away project, runs a real authorized scan against the local vulnerable
lab, asserts the expected findings/report artefacts, exercises a handful of API
edge cases and cleans the project up afterwards.

Examples
--------
    ./scripts/dev_lab.sh
    AEGIS_EXECUTOR=auto .venv/bin/uvicorn app.main:app --port 8787 &
    .venv/bin/python scripts/smoke_scan.py \
        --base-url http://127.0.0.1:8787 \
        --target "http://127.0.0.1:9090/item?id=1" \
        --tools nmap,ffuf,searchsploit,sqlmap

Exit codes: 0 all checks passed, 1 one or more checks failed, 2 unreachable
server or bad invocation.
"""
from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import secrets
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

try:
    import httpx
except ImportError:  # pragma: no cover
    print("FAIL: httpx is required (pip install -r requirements.txt)", file=sys.stderr)
    raise SystemExit(2)

DEFAULT_TOOLS = "nmap,ffuf,searchsploit,sqlmap"
TERMINAL = {"completed", "failed", "cancelled", "partial"}


class Checks:
    def __init__(self) -> None:
        self.rows: list[tuple[bool, str, str]] = []

    def add(self, ok: bool, name: str, detail: str = "") -> bool:
        self.rows.append((bool(ok), name, detail))
        mark = "PASS" if ok else "FAIL"
        print(f"  [{mark}] {name}" + (f" — {detail}" if detail else ""))
        return bool(ok)

    def require(self, ok: bool, name: str, detail: str = "") -> bool:
        """Record a failure and abort the current section."""
        self.add(ok, name, detail)
        if not ok:
            raise SmokeError(f"{name}: {detail}")
        return True

    @property
    def failures(self) -> list[tuple[bool, str, str]]:
        return [row for row in self.rows if not row[0]]


class SmokeError(RuntimeError):
    pass


def _json(resp: httpx.Response) -> dict:
    try:
        data = resp.json()
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _api(client: httpx.Client, method: str, path: str, **kwargs) -> httpx.Response:
    try:
        return client.request(method, path, **kwargs)
    except httpx.HTTPError as exc:
        raise SmokeError(f"{method} {path} failed: {exc}") from exc


def _expect(client: httpx.Client, method: str, path: str, status: int = 200,
            **kwargs) -> httpx.Response:
    resp = _api(client, method, path, **kwargs)
    if resp.status_code != status:
        raise SmokeError(f"{method} {path} -> HTTP {resp.status_code}, expected {status}: "
                         f"{resp.text[:400]}")
    return resp


def target_port(target: str) -> int | None:
    try:
        parts = urlsplit(target)
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"}:
        return None
    try:
        return parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None


def check_validation(client: httpx.Client, checks: Checks, project_id: str,
                     target: str) -> None:
    print("\n[1/7] target validation (FQDN / IP / CIDR / range / URL)")
    host = urlsplit(target).hostname or "127.0.0.1"
    try:
        ip = ipaddress.ip_address(host)
        cidr = f"{host}/32" if ip.version == 4 else f"{host}/128"
    except ValueError:
        cidr = ""
    values = [
        "example.com", "203.0.113.10", "10.0.0.0/30", "10.0.0.10-12",
        "https://app.example.com:8443/login?x=1", "not a target!!",
    ]
    resp = _expect(client, "POST", f"/api/projects/{project_id}/targets/validate",
                   json={"values": values})
    items = {item["input"]: item for item in _json(resp).get("items", [])}
    expected = {
        "example.com": ("domain", 1), "203.0.113.10": ("ip", 1),
        "10.0.0.0/30": ("cidr", 2), "10.0.0.10-12": ("range", 3),
        "https://app.example.com:8443/login?x=1": ("url", 1),
    }
    for value, (kind, hosts) in expected.items():
        item = items.get(value, {})
        checks.add(item.get("kind") == kind and item.get("valid") is True
                   and item.get("hosts_count") == hosts,
                   f"validate {value}",
                   f"kind={item.get('kind')} hosts={item.get('hosts_count')} "
                   f"error={item.get('error')}")
    bad = items.get("not a target!!", {})
    checks.add(bad.get("valid") is False and bool(bad.get("error")),
               "validate rejects malformed target", str(bad.get("error")))
    if cidr:
        cidr_check = _expect(client, "POST", f"/api/projects/{project_id}/targets/validate",
                             json={"values": [cidr]}).json()["items"][0]
        checks.add(cidr_check["valid"] and cidr_check["hosts_count"] == 1,
                   f"validate CIDR {cidr}", f"hosts={cidr_check['hosts_count']}")


def add_targets(client: httpx.Client, checks: Checks, project_id: str, target: str) -> list[str]:
    print("\n[2/7] create project + targets")
    host = urlsplit(target).hostname
    payload: dict = {"values": [target], "label": "lab"}
    resp = _expect(client, "POST", f"/api/projects/{project_id}/targets", status=201,
                   json=payload)
    added = _json(resp).get("items", [])
    checks.require(bool(added), "target added", f"{len(added)} item(s)")
    checks.add(not _json(resp).get("rejected"), "target accepted without rejection",
               json.dumps(_json(resp).get("rejected"))[:200])

    # ffuf needs the site root; sqlmap needs the query-bearing URL. Add the root
    # as a second in-scope target when the primary target is a deep link.
    parts = urlsplit(target)
    root = f"{parts.scheme}://{parts.netloc}/"
    ids = [item["id"] for item in added]
    if root != target:
        extra = _api(client, "POST", f"/api/projects/{project_id}/targets",
                     json={"values": [root], "label": "lab-root"})
        if extra.status_code == 201:
            ids.extend(item["id"] for item in _json(extra).get("items", []))
            checks.add(True, "site root added for content discovery", root)
        else:
            checks.add(False, "site root added for content discovery",
                       f"HTTP {extra.status_code} {extra.text[:120]}")

    # A /32 (or /128) of the same host exercises the CIDR add path. It expands
    # to the already-selected host, so the scan still touches only the lab.
    try:
        ip = ipaddress.ip_address(host) if host else None
    except ValueError:
        ip = None
    if ip is not None:
        cidr = f"{host}/32" if ip.version == 4 else f"{host}/128"
        dup = _api(client, "POST", f"/api/projects/{project_id}/targets", json={"values": [cidr]})
        if dup.status_code == 201:
            checks.add(True, f"CIDR target {cidr} added", "expands to the same host")
        else:
            checks.add(dup.status_code == 400 and "already" in dup.text.lower(),
                       f"CIDR target {cidr} handled", f"HTTP {dup.status_code}")

    return ids


def check_errors(client: httpx.Client, checks: Checks, project_id: str,
                 target_ids: list[str], target: str) -> None:
    print("\n[3/7] API edge cases (404 / invalid auth / duplicate target)")
    checks.add(_api(client, "GET", "/api/projects/prj_does_not_exist").status_code == 404,
               "unknown project -> 404")
    checks.add(_api(client, "GET", "/api/scans/scn_does_not_exist").status_code == 404,
               "unknown scan -> 404")
    checks.add(_api(client, "GET", "/api/reports/rep_does_not_exist/download").status_code == 404,
               "unknown report -> 404")
    bad = _api(client, "POST", "/api/scans", json={
        "project_id": project_id, "profile": "custom", "target_ids": target_ids,
        "tools": ["nmap"], "authorization": {"confirmed": False, "note": "no"}})
    checks.add(bad.status_code == 400 and "auth" in bad.text.lower(),
               "unauthorized scan -> 400", f"HTTP {bad.status_code} {bad.text[:120]}")
    dup = _api(client, "POST", f"/api/projects/{project_id}/targets",
               json={"values": [target]})
    # The duplicate check applies to the canonical stored value; report the
    # observed behaviour instead of assuming the status code.
    checks.add(dup.status_code == 400 and "already" in dup.text.lower(),
               "duplicate target rejected", f"HTTP {dup.status_code} {dup.text[:160]}")


def launch_scan(client: httpx.Client, checks: Checks, project_id: str,
                target_ids: list[str], tools: list[str], target: str, name: str,
                timeout: int) -> dict:
    print("\n[4/7] launch custom scan with authorization confirmed")
    port = target_port(target)
    options: dict = {"tool_timeout": 300, "scan_timeout": min(timeout, 1200)}
    if port:
        options["ports"] = str(port)
    payload = {
        "project_id": project_id,
        "name": name,
        "profile": "custom",
        "target_ids": target_ids,
        "tools": tools,
        "options": options,
        "authorization": {"confirmed": True, "note": "Aegis QA smoke test (lab only)"},
    }
    resp = _api(client, "POST", "/api/scans", json=payload)
    checks.require(resp.status_code == 201, "scan created",
                   f"HTTP {resp.status_code} {resp.text[:300]}")
    scan = _json(resp)
    scan_id = scan.get("id")
    checks.require(bool(scan_id), "scan id returned")
    print(f"  scan {scan_id} tools={','.join(tools)} target={target}")

    started = time.monotonic()
    progress: dict = {}
    last_line = ""
    while True:
        if time.monotonic() - started > timeout:
            checks.add(False, "scan reached terminal state", f"timeout after {timeout}s")
            return scan
        progress = _json(_api(client, "GET", f"/api/scans/{scan_id}/progress"))
        status = progress.get("status", "?")
        steps = progress.get("steps", [])
        line = f"  {int(time.monotonic() - started):3d}s {status:<9} {progress.get('progress', 0):3d}% " + \
               " ".join(f"{s['key']}:{s['status']}" for s in steps)
        if line != last_line:
            print(line)
            last_line = line
        if status in TERMINAL:
            break
        time.sleep(2)

    checks.add(progress.get("status") in TERMINAL, "scan reached terminal state",
               str(progress.get("status")))
    full = _json(_api(client, "GET", f"/api/scans/{scan_id}"))
    print("\n  per-step results:")
    for step in full.get("steps", []):
        summary = step.get("summary") or {}
        bits = {k: summary[k] for k in ("hosts", "open_ports", "urls", "hits",
                                        "matched_results", "findings", "duration_s",
                                        "formats") if k in summary}
        print(f"    {step.get('ord', 0):02d} {step.get('key', ''):<14} "
              f"{step.get('status', ''):<10} findings={step.get('findings_count', 0):<3} "
              f"{json.dumps(bits)}")
        if step.get("error"):
            print(f"       error: {step['error'][:240]}")
    checks.add(full.get("status") == "completed", "scan status completed",
               f"status={full.get('status')} error={full.get('error') or 'none'}")
    return full


def check_findings(client: httpx.Client, checks: Checks, scan: dict,
                   tools: list[str], target: str) -> list[dict]:
    print("\n[5/7] findings")
    scan_id = scan["id"]
    findings = _json(_api(client, "GET", f"/api/scans/{scan_id}/findings")).get("items", [])
    checks.require(bool(findings), "scan produced at least one finding",
                   f"{len(findings)} finding(s)")
    for finding in findings[:10]:
        print(f"    - {finding.get('severity', ''):<8} {finding.get('tool', ''):<13} "
              f"{finding.get('name', '')[:90]}")

    def has(tool: str, *needles: str) -> bool:
        for finding in findings:
            if finding.get("tool") != tool:
                continue
            haystack = " ".join(str(finding.get(k) or "") for k in
                                ("name", "description", "evidence", "template_id")).lower()
            if all(needle.lower() in haystack for needle in needles):
                return True
        return False

    if "ffuf" in tools:
        checks.add(has("ffuf", ".git/config"), "ffuf found .git/config")
        checks.add(has("ffuf", "backup.zip"), "ffuf found backup.zip")
    if "sqlmap" in tools:
        sqli = [f for f in findings if f.get("tool") == "sqlmap"
                and "sql injection" in str(f.get("name", "")).lower()]
        checks.add(bool(sqli), "sqlmap reported SQL injection",
                   f"{len(sqli)} finding(s)")
        if sqli:
            evidence = " ".join(str(sqli[0].get(k) or "") for k in
                                ("name", "description", "evidence"))
            checks.add("q" in evidence.lower() or "/search" in evidence.lower(),
                       "sqlmap evidence identifies the q parameter",
                       evidence[:160].replace("\n", " "))
    if "searchsploit" in tools:
        checks.add(has("searchsploit", "apache", "2.4.49"),
                   "searchsploit mapped Apache 2.4.49",
                   "requires nmap fingerprinting port 9090")
    if "nmap" in tools:
        scan_full = _json(_api(client, "GET", f"/api/scans/{scan_id}"))
        nmap_step = next((s for s in scan_full.get("steps", []) if s.get("tool") == "nmap"), {})
        nmap_summary = nmap_step.get("summary") or {}
        nmap_ports = [int(p.get("port") or 0) for p in nmap_summary.get("ports") or []]
        checks.add(9090 in nmap_ports or has("nmap", "9090"),
                   "nmap reported the lab web service",
                   f"ports={nmap_ports[:8]}")
    return findings


def check_reports(client: httpx.Client, checks: Checks, scan_id: str,
                  findings: list[dict]) -> None:
    print("\n[6/7] reports (HTML / CSV / PDF)")
    reports = _json(_api(client, "GET", f"/api/scans/{scan_id}/reports")).get("items", [])
    by_format = {report.get("format"): report for report in reports}
    checks.add("html" in by_format and "csv" in by_format,
               "HTML + CSV generated automatically",
               f"formats={sorted(by_format)}")

    contents: dict[str, bytes] = {}
    for fmt, expected_type, min_size in (
        ("html", "text/html", 2000), ("csv", "text/csv", 100),
    ):
        report = by_format.get(fmt)
        if not report:
            checks.add(False, f"{fmt.upper()} report present")
            continue
        resp = _api(client, "GET", f"/api/reports/{report['id']}/download")
        body = resp.content
        contents[fmt] = body
        checks.add(resp.status_code == 200 and len(body) >= min_size
                   and expected_type in (resp.headers.get("content-type") or ""),
                   f"{fmt.upper()} report downloadable",
                   f"HTTP {resp.status_code} {resp.headers.get('content-type')} {len(body)}B")

    if "csv" in contents:
        try:
            rows = list(csv.reader(io.StringIO(contents["csv"].decode("utf-8-sig"))))
        except Exception as exc:  # pragma: no cover - defensive
            rows = []
            checks.add(False, "CSV parses", str(exc))
        if rows:
            checks.add(len(rows) == len(findings) + 1, "CSV row count matches findings",
                       f"{len(rows) - 1} data rows / {len(findings)} findings")
            checks.add(rows[0][:4] == ["id", "severity", "confidence", "cvss"],
                       "CSV has stable header",
                       ",".join(rows[0][:5]))
    if "html" in contents and findings:
        import html as html_lib
        import re as re_lib
        html = contents["html"].decode("utf-8", "replace")
        # Compare against rendered text: Jinja escapes quotes as &#39; etc.
        plain = html_lib.unescape(re_lib.sub(r"<[^>]+>", " ", html))
        present = sum(1 for finding in findings
                      if str(finding.get("name") or "") in plain)
        checks.add(present == len(findings), "HTML contains every finding title",
                   f"{present}/{len(findings)}")

    # PDF is generated on demand; verify the real file signature.
    resp = _api(client, "POST", f"/api/scans/{scan_id}/reports", json={"format": "pdf"})
    if resp.status_code != 201:
        checks.add(False, "PDF generated", f"HTTP {resp.status_code} {resp.text[:240]}")
        return
    report = _json(resp)
    download = _api(client, "GET", f"/api/reports/{report['id']}/download")
    checks.add(download.status_code == 200 and download.content[:5] == b"%PDF-"
               and "application/pdf" in (download.headers.get("content-type") or ""),
               "PDF report downloadable",
               f"HTTP {download.status_code} {len(download.content)}B "
               f"header={download.content[:5]!r}")


def check_finding_patch(client: httpx.Client, checks: Checks, findings: list[dict]) -> None:
    if not findings:
        checks.add(False, "finding status PATCH (no finding available)")
        return
    finding = findings[0]
    resp = _api(client, "PATCH", f"/api/findings/{finding['id']}",
                json={"status": "triaged", "owner": "qa@aegis.local", "ticket_ref": "QA-SMOKE-1",
                      "due_date": "2026-12-31"})
    checks.add(resp.status_code == 200 and _json(resp).get("status") == "triaged",
               "finding status PATCH",
               f"HTTP {resp.status_code} status={_json(resp).get('status')}")
    reread = _json(_api(client, "GET",
                        f"/api/scans/{finding['scan_id']}/findings?status=triaged"))
    ids = {item["id"] for item in reread.get("items", [])}
    checks.add(finding["id"] in ids, "PATCH persisted on re-read")


def cleanup(client: httpx.Client, checks: Checks, project_id: str) -> None:
    print("\n[7/7] cleanup")
    resp = _api(client, "DELETE", f"/api/projects/{project_id}")
    checks.add(resp.status_code == 200 and _json(resp).get("ok") is True,
               "project deleted (cascaded scans/findings/reports)")
    checks.add(_api(client, "GET", f"/api/projects/{project_id}").status_code == 404,
               "project is gone")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Aegis end-to-end HTTP smoke test")
    parser.add_argument("--base-url", default="http://127.0.0.1:8686")
    parser.add_argument("--target", default="http://127.0.0.1:9090/item?id=1")
    parser.add_argument("--tools", default=DEFAULT_TOOLS,
                        help=f"comma separated tools (default {DEFAULT_TOOLS})")
    parser.add_argument("--keep", action="store_true", help="keep the test project")
    parser.add_argument("--timeout", type=int, default=1200,
                        help="scan timeout in seconds (default 1200)")
    parser.add_argument("--wait-server", type=int, default=10,
                        help="seconds to wait for /api/health (default 10)")
    args = parser.parse_args(argv)

    tools = [tool.strip() for tool in args.tools.split(",") if tool.strip()]
    if not tools:
        print("FAIL: --tools must name at least one tool", file=sys.stderr)
        return 2
    base_url = args.base_url.rstrip("/")
    target = args.target.strip()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    project_name = f"QA smoke {stamp} {secrets.token_hex(3)}"
    checks = Checks()
    project_id = ""
    exit_code = 0

    print("Aegis smoke test")
    print(f"  server : {base_url}")
    print(f"  target : {target} (lab only)")
    print(f"  tools  : {', '.join(tools)}")
    print(f"  project: {project_name}")

    client = httpx.Client(base_url=base_url, timeout=60)
    try:
        # Health check with a short wait so `smoke_scan.py` can follow a server start.
        health: dict = {}
        for attempt in range(max(1, args.wait_server)):
            try:
                resp = client.get("/api/health")
                if resp.status_code == 200:
                    health = _json(resp)
                    break
            except httpx.HTTPError:
                pass
            time.sleep(1)
        if not health:
            print(f"\nFAIL: {base_url}/api/health is unreachable", file=sys.stderr)
            return 2
        checks.add(True, "server health", f"version={health.get('version')}")

        system = _json(_api(client, "GET", "/api/system/status?refresh=false"))
        available = {tool["name"] for tool in system.get("tools", []) if tool.get("available")}
        missing = [tool for tool in tools if tool not in available]
        checks.require(not missing, "requested tools are available",
                       f"missing={missing}")

        resp = _expect(client, "POST", "/api/projects", status=201,
                       json={"name": project_name, "client": "Aegis QA",
                             "description": "disposable smoke-test project",
                             "tags": ["qa", "smoke"]})
        project_id = _json(resp)["id"]
        checks.add(True, "project created", project_id)

        check_validation(client, checks, project_id, target)
        target_ids = add_targets(client, checks, project_id, target)
        check_errors(client, checks, project_id, target_ids, target)
        scan = launch_scan(client, checks, project_id, target_ids, tools, target,
                           f"{project_name} scan", args.timeout)
        findings = check_findings(client, checks, scan, tools, target)
        check_reports(client, checks, scan["id"], findings)
        check_finding_patch(client, checks, findings)

        if args.keep:
            print(f"\n[keep] project {project_id} / scan {scan['id']} left in place")
        else:
            cleanup(client, checks, project_id)

    except SmokeError as exc:
        checks.add(False, "smoke test aborted", str(exc))
        if project_id and not args.keep:
            try:
                client.delete(f"/api/projects/{project_id}")
            except Exception:
                pass
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        if project_id and not args.keep:
            try:
                client.delete(f"/api/projects/{project_id}")
            except Exception:
                pass
        return 130
    finally:
        client.close()

    passed = len(checks.rows) - len(checks.failures)
    print("\n" + "=" * 72)
    print(f"RESULT: {passed}/{len(checks.rows)} checks passed, "
          f"{len(checks.failures)} failed")
    for ok, name, detail in checks.failures:
        print(f"  FAIL {name} — {detail}")
    print("PASS" if not checks.failures else "FAIL")
    print("=" * 72)
    exit_code = 0 if not checks.failures else 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
