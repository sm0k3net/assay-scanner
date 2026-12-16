"""Tests for Aegis report generation.

The environment is redirected to a throwaway data directory *before* importing
:mod:`app.config` / :mod:`app.db`, so the suite never touches ``data/``.
"""
from __future__ import annotations

import csv
import io
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app import config, db
from app.core import reports

# tests/conftest.py points AEGIS_DATA_DIR / AEGIS_DB_PATH at a temporary
# directory before FastAPI (and therefore app.config) is imported. Work against
# that active database, clean up only this module's rows and artifacts, and
# keep working when this file is run on its own.

SCAN = "scan_test_01"
EMPTY_SCAN = "scan_test_empty"
INFO_SCAN = "scan_test_info_only"
PARTIAL_SCAN = "scan_test_partial"
PROJECT = "prj_test_01"

FINDING_NAMES = [
    "Remote code execution in edge appliance",
    "Unauthenticated database service exposed",
    "Reflected cross-site scripting in search",
    "Weak TLS protocols enabled",
    "Directory listing on static host",
    "Outdated JavaScript library with known XSS",
    "Missing security headers",
    "Predictable session identifiers",
    "Verbose error pages leak stack traces",
    "Server banner discloses versions",
    "Exposed source repository metadata",
    "Permissive cross-origin resource sharing",
    "Missing patch: openssh-server 7.4p1 (CVE-2023-38408)",
    "End-of-life software: Ubuntu 18.04",
]
SEVERITIES = [
    "critical", "critical", "high", "high", "high",
    "medium", "medium", "medium", "low", "low", "info", "info",
    "high", "high",
]
CONFIDENCES = [
    "confirmed", "confirmed", "confirmed", "likely", "likely",
    "likely", "likely", "likely", "likely", "likely",
    "informational", "informational", "confirmed", "likely",
]
STATUSES = [
    "open", "triaged", "assigned", "accepted_risk", "mitigated",
    "verified_fixed", "open", "open", "triaged", "open", "open", "open",
    "assigned", "open",
]
INFORMATIONAL_NAMES = {
    "Exposed source repository metadata",
    "Permissive cross-origin resource sharing",
}
FALSE_POSITIVE_NAME = "SPA fallback reported as exposed backup path"
PATCH_NAME = "Missing patch: openssh-server 7.4p1 (CVE-2023-38408)"
EOL_NAME = "End-of-life software: Ubuntu 18.04"

XSS_EVIDENCE = (
    "GET /search?q=%3Cscript%3Ealert(%22xss%22)%3C%2Fscript%3E HTTP/1.1\n"
    "Host: shop.acme.test\n\n"
    "HTTP/1.1 200 OK\n"
    "Content-Type: text/html\n\n"
    '<h2>Results for <script>alert("xss")</script></h2>\n'
    "<p>A & B <tag> stays escaped</p>\n"
)

LONG_EVIDENCE = (
    "HTTP/1.1 200 OK\n"
    "Server: nginx/1.18.0 (Ubuntu)\n"
    "X-Powered-By: PHP/7.4.33\n"
    "Content-Type: text/html; charset=UTF-8\n\n"
    + "\n".join(
        f"line {i:03d}: nuclei template matched request=GET /path/{i} "
        f"status=200 size={1000 + i} payload='../../etc/passwd'"
        for i in range(1, 41)
    )
    + "\n\n[nuclei] matched 1 template in 2.41s\n"
)

LONG_DESCRIPTION = (
    "The affected service exposes a remotely reachable weakness that allows an "
    "unauthenticated attacker to influence application behaviour. This paragraph is "
    "intentionally long so the report layout has to wrap and paginate realistically.\n\n"
    "A second paragraph documents impact, affected components and the conditions under "
    "which exploitation is practical. Automated evidence was captured and normalized "
    "across tools before being de-duplicated into this finding."
)

PATCH_EVIDENCE = (
    "package: openssh-server\n"
    "installed: 1:7.4p1-3ubuntu0.1\n"
    "fixed: 1:8.9p1-3ubuntu0.4\n"
    "OSV: UBUNTU-CVE-2023-38408\n"
    "os: Ubuntu 18.04.6 LTS\n"
)

EOL_EVIDENCE = (
    "OS release: Ubuntu 18.04.6 LTS\n"
    "Vendor support ended: 2023-05-31\n"
    "Latest supported: Ubuntu 24.04 LTS\n"
)


def _seed() -> None:
    db.insert("projects", {
        "id": PROJECT,
        "name": "Acme Public Web",
        "client": "Acme Testing Ltd",
        "description": "External web and infrastructure assessment for the Acme storefront.",
        "status": "active",
        "tags": db.dumps(["web", "external"]),
        "owner": "Acme Security",
        "criticality": "high",
        "exposure": "external",
        "tenant_id": "default",
        "created_at": "2026-11-01T09:00:00+00:00",
        "updated_at": "2026-11-02T09:00:00+00:00",
    })

    targets = [
        ("tgt_01", "domain", "acme.test"),
        ("tgt_02", "url", "https://shop.acme.test"),
        ("tgt_03", "cidr", "203.0.113.0/28"),
    ]
    for tid, kind, value in targets:
        db.insert("targets", {
            "id": tid, "project_id": PROJECT, "kind": kind, "value": value,
            "label": value, "tags": db.dumps(["external"]),
            "created_at": "2026-11-01T09:05:00+00:00",
        })

    # ---- v3 asset inventory + services
    assets = [
        {
            "id": "ast_shop", "project_id": PROJECT, "host": "shop.acme.test", "ip": "203.0.113.10",
            "hostname": "shop", "os_family": "linux", "os_name": "Ubuntu",
            "os_version": "18.04", "os_accuracy": 96, "owner": "Web Platform",
            "criticality": "critical", "exposure": "external", "source": "nmap",
            "tags": db.dumps([]),
            "first_seen": "2026-11-03T09:02:00+00:00",
            "last_seen": "2026-11-03T09:40:00+00:00",
            "created_at": "2026-11-03T09:02:00+00:00",
            "updated_at": "2026-11-03T09:40:00+00:00",
        },
        {
            "id": "ast_db", "project_id": PROJECT, "host": "db.acme.test", "ip": "203.0.113.11",
            "hostname": "db", "os_family": "linux", "os_name": "Debian",
            "os_version": "11", "os_accuracy": 92, "owner": "Data Platform",
            "criticality": "high", "exposure": "internal", "source": "nmap",
            "tags": db.dumps([]),
            "first_seen": "2026-11-03T09:02:00+00:00",
            "last_seen": "2026-11-03T09:40:00+00:00",
            "created_at": "2026-11-03T09:02:00+00:00",
            "updated_at": "2026-11-03T09:40:00+00:00",
        },
        {
            "id": "ast_admin", "project_id": PROJECT, "host": "203.0.113.10", "ip": "203.0.113.10",
            "hostname": "admin", "os_family": "linux", "os_name": "Ubuntu",
            "os_version": "20.04", "os_accuracy": 80, "owner": "IT Operations",
            "criticality": "medium", "exposure": "internal", "source": "nmap",
            "tags": db.dumps([]),
            "first_seen": "2026-11-03T09:02:00+00:00",
            "last_seen": "2026-11-03T09:40:00+00:00",
            "created_at": "2026-11-03T09:02:00+00:00",
            "updated_at": "2026-11-03T09:40:00+00:00",
        },
    ]
    for asset in assets:
        db.insert("assets", asset)
    services = [
        ("svc_01", "ast_shop", 443, "tcp", "https", "nginx", "1.18.0",
         "nginx/1.18.0 (Ubuntu)", ["cpe:/a:nginx:nginx:1.18.0"]),
        ("svc_02", "ast_shop", 22, "tcp", "ssh", "OpenSSH", "7.4p1",
         "SSH-2.0-OpenSSH_7.4p1 Ubuntu-10", ["cpe:/a:openbsd:openssh:7.4p1"]),
        ("svc_03", "ast_db", 6379, "tcp", "redis", "Redis", "5.0.7", "",
         ["cpe:/a:redis:redis:5.0.7"]),
        ("svc_04", "ast_admin", 9090, "tcp", "http", "Apache httpd", "2.4.49", "",
         ["cpe:/a:apache:http_server:2.4.49"]),
    ]
    for sid, aid, port, proto, service, product, version, banner, cpe in services:
        db.insert("asset_services", {
            "id": sid, "asset_id": aid, "port": port, "protocol": proto,
            "service": service, "product": product, "version": version,
            "banner": banner, "cpe": db.dumps(cpe), "state": "open",
            "first_seen": "2026-11-03T09:02:00+00:00",
            "last_seen": "2026-11-03T09:40:00+00:00",
        })

    # ---- v3 credential metadata (never a secret) + schedule
    db.insert("credentials", {
        "id": "cred_shop", "project_id": PROJECT, "name": "Shop SSH (read-only)",
        "protocol": "ssh", "username": "aegis_ro", "auth_type": "key",
        "secret_enc": "ENCRYPTED-NOT-FOR-REPORT", "passphrase_enc": "",
        "target": "shop.acme.test", "port": 22, "created_by": "operator",
        "created_at": "2026-11-02T10:00:00+00:00",
        "updated_at": "2026-11-02T10:00:00+00:00",
        "last_used_at": "2026-11-03T09:20:00+00:00",
    })
    db.insert("schedules", {
        "id": "sch_weekly", "project_id": PROJECT, "name": "Weekly external baseline",
        "profile": "standard", "target_ids": db.dumps(["tgt_01", "tgt_02"]),
        "tools": db.dumps(["nmap", "nuclei"]), "options": db.dumps({}),
        "interval_hours": 168, "enabled": 1,
        "last_run_at": "2026-11-03T09:00:00+00:00",
        "next_run_at": "2026-11-10T09:00:00+00:00",
        "last_scan_id": SCAN,
        "created_at": "2026-11-02T10:00:00+00:00",
        "updated_at": "2026-11-02T10:00:00+00:00",
    })

    db.insert("scans", {
        "id": SCAN,
        "project_id": PROJECT,
        "name": "Acme External Assessment — Test Run",
        "profile": "standard",
        "status": "completed",
        "progress": 100,
        "enabled_tools": db.dumps(["nmap", "whatweb", "ffuf", "nuclei", "nikto", "ssh_inventory"]),
        "options": db.dumps({"ports": "1-1000", "rate": 150, "timeout": 900,
                             "credential_id": "cred_shop", "password": "SHOULD-NOT-APPEAR"}),
        "stats": db.dumps({"hosts_up": 3, "urls": 12}),
        "error": None,
        "authorization_note": "Signed authorization on file for the test range.",
        "created_at": "2026-11-03T09:00:00+00:00",
        "started_at": "2026-11-03T09:01:00+00:00",
        "finished_at": "2026-11-03T09:41:00+00:00",
    })
    for tid, _, _ in targets:
        db.insert("scan_targets", {"scan_id": SCAN, "target_id": tid})

    nmap_summary = {
        "hosts": 2, "open_ports": 4, "urls": 3, "findings": 2, "duration_s": 183,
        "ports": [
            {"port": 443, "protocol": "tcp", "service": "https", "product": "nginx",
             "version": "1.18.0", "host": "shop.acme.test"},
            {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
             "version": "7.4p1", "host": "shop.acme.test"},
            {"port": 6379, "protocol": "tcp", "service": "redis", "product": "Redis",
             "version": "5.0.7", "host": "db.acme.test"},
        ],
        "assets": [
            {"host": "shop.acme.test", "ip": "203.0.113.10", "os_family": "linux",
             "os_name": "Ubuntu", "os_version": "18.04", "os_accuracy": 96},
            {"host": "db.acme.test", "ip": "203.0.113.11", "os_family": "linux",
             "os_name": "Debian", "os_version": "11", "os_accuracy": 92},
        ],
    }
    ssh_summary = {
        "authenticated": True, "host": "shop.acme.test", "os": "Ubuntu 18.04.6 LTS",
        "packages": 214, "findings": 3, "osv_queries": 12,
        "limitations": ["read-only commands only"],
    }
    steps = [
        ("stp_01", "nmap", "Service discovery", "discovery", "nmap", "completed", 0,
         "nmap -sV -Pn -p- 203.0.113.0/28", 183, 4, nmap_summary),
        ("stp_02", "whatweb", "Technology fingerprint", "enumeration", "whatweb",
         "completed", 0, "whatweb -a 3 https://shop.acme.test", 24, 1, {"urls": 3}),
        ("stp_03", "ffuf", "Content discovery", "enumeration", "ffuf", "completed", 0,
         "ffuf -u https://shop.acme.test/FUZZ -w common.txt", 61, 2,
         {"urls": 3, "requests": 420, "hits": 12}),
        ("stp_04", "nuclei", "Template scan", "vulnerability-analysis", "nuclei",
         "completed", 0, "nuclei -l urls.txt -severity info,low,medium,high,critical", 133, 5,
         {"targets": 3, "matches": 5}),
        ("stp_05", "sqlmap", "Injection verification", "verification-exploitation",
         "sqlmap", "failed", 1, "sqlmap -u 'https://shop.acme.test/search?q=1' --batch", 47, 0,
         {"urls_tested": 2, "failures": 1}),
        ("stp_06", "ssh_inventory", "Credentialed package inventory",
         "vulnerability-analysis", "ssh_inventory", "completed", 0,
         "ssh aegis_ro@shop.acme.test 'dpkg-query -W'", 38, 3, ssh_summary),
    ]
    for idx, (sid, key, name, phase, tool, status, code, command, secs, found, summary) in enumerate(steps):
        db.insert("scan_steps", {
            "id": sid, "scan_id": SCAN, "key": key, "name": name, "phase": phase,
            "tool": tool, "status": status,
            "started_at": f"2026-11-03T09:{1 + idx * 5:02d}:00+00:00",
            "finished_at": f"2026-11-03T09:{1 + idx * 5 + secs // 60:02d}:{secs % 60:02d}+00:00",
            "exit_code": code, "command": command,
            "output_file": f"/data/scans/{SCAN}/{key}.out",
            "summary": db.dumps(summary), "findings_count": found,
            "error": "Rate limited by target (HTTP 429)." if status == "failed" else "",
            "ord": idx,
        })

    services_list = ["https", "redis", "http", "https", "http"]
    for idx, (name, sev, conf, status) in enumerate(
            zip(FINDING_NAMES, SEVERITIES, CONFIDENCES, STATUSES), start=1):
        tool = ["nuclei", "nmap", "nikto", "ffuf", "whatweb"][idx % 5]
        evidence = XSS_EVIDENCE if idx == 3 else (
            LONG_EVIDENCE if idx % 2 == 0 else LONG_EVIDENCE[:600]
        )
        is_patch = name == PATCH_NAME
        is_eol = name == EOL_NAME
        if is_patch:
            evidence = PATCH_EVIDENCE
        if is_eol:
            evidence = EOL_EVIDENCE
        db.insert("findings", {
            "id": f"fnd_test_{idx:02d}",
            "scan_id": SCAN,
            "project_id": PROJECT,
            "target": "https://shop.acme.test" if idx % 2 else "acme.test",
            "host": "shop.acme.test" if idx % 3 else "203.0.113.10",
            "port": 443 if idx % 3 else 6379,
            "service": "ssh" if is_patch else services_list[idx % len(services_list)],
            "tool": "ssh_inventory" if (is_patch or is_eol) else tool,
            "phase": "vulnerability-analysis" if idx > 4 else "discovery",
            "template_id": f"test-template-{idx}",
            "name": name,
            "severity": sev,
            "confidence": conf,
            "cvss": (8.1 if is_patch else (None if is_eol else round(9.8 - idx * 0.6, 1))),
            "cve": ("CVE-2023-38408" if is_patch else
                    ("" if is_eol else (f"CVE-2025-{1000 + idx}" if idx <= 6 else ""))),
            "cwe": f"CWE-{20 + idx}",
            "owasp": f"A0{(idx % 10) + 1}:2021",
            "description": LONG_DESCRIPTION,
            "evidence": evidence,
            "remediation": (
                "Apply the vendor patch, restrict network access to trusted sources and "
                "re-test after the change window. Rotate any credentials exposed to the "
                "affected service."
            ),
            "refs": db.dumps([
                "https://owasp.org/www-project-web-security-testing-guide/",
                f"https://example.test/advisory/{idx}",
                f"https://cwe.mitre.org/data/definitions/{20 + idx}.html",
            ]),
            "status": status,
            "fingerprint": f"fp{idx:014d}",
            "created_at": f"2026-11-03T09:{idx:02d}:30+00:00",
            "owner": "Web Platform" if idx % 2 else "IT Operations",
            "due_date": ("2026-11-10" if idx == 1 else "2026-12-20"),
            "asset_id": "ast_shop" if idx % 3 else "ast_db",
            "kev": 1 if idx in (1, 2, 13) else 0,
            "epss": (0.97 if idx == 1 else (0.84 if idx == 13 else
                                            (0.42 if idx == 2 else None))),
            "risk_score": (100.0 if idx == 1 else (96.0 if idx == 13 else
                                                  (82.0 if idx == 2 else round(90 - idx * 5.5, 1)))),
            "cvss_vector": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                            if idx <= 5 else "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"),
            "fixed_version": ("1:8.9p1-3ubuntu0.4" if is_patch else
                              ("Ubuntu 24.04 LTS" if is_eol else
                               ("1.24.0" if idx == 3 else ""))),
            "eol": 1 if is_eol else 0,
            "patch_status": ("missing" if is_patch else
                             ("update_available" if idx == 3 else "")),
            "first_seen": "2026-11-03T09:05:00+00:00",
            "last_seen": "2026-11-03T09:40:00+00:00",
            "scan_count": 2,
            "is_new": 0,
        })

    db.insert("findings", {
        "id": "fnd_test_fp",
        "scan_id": SCAN,
        "project_id": PROJECT,
        "target": "https://shop.acme.test",
        "host": "shop.acme.test",
        "port": 443,
        "service": "https",
        "tool": "ffuf",
        "phase": "enumeration",
        "template_id": "",
        "name": FALSE_POSITIVE_NAME,
        "severity": "medium",
        "confidence": "likely",
        "cvss": None,
        "cve": "",
        "cwe": "",
        "owasp": "",
        "description": "The response matched the SPA shell; manual review rejected it.",
        "evidence": "200, 165823 bytes, identical to baseline",
        "remediation": "None required; tune the soft-404 baseline.",
        "refs": db.dumps([]),
        "status": "false_positive",
        "fingerprint": "fpfalsepositive01",
        "created_at": "2026-11-03T09:30:00+00:00",
        "owner": "",
        "kev": 0,
        "eol": 0,
        "patch_status": "",
    })

    # A second scan with no findings, to exercise the empty report path.
    db.insert("scans", {
        "id": EMPTY_SCAN, "project_id": PROJECT, "name": "Acme Empty Scan",
        "profile": "quick", "status": "completed", "progress": 100,
        "enabled_tools": db.dumps(["nmap"]), "options": db.dumps({}),
        "stats": db.dumps({}), "error": None, "authorization_note": "",
        "created_at": "2026-11-04T09:00:00+00:00",
        "started_at": "2026-11-04T09:00:30+00:00",
        "finished_at": "2026-11-04T09:02:00+00:00",
    })

    # A third scan with observations only: informational items must not be
    # rendered as vulnerabilities and must not create a risk score.
    db.insert("scans", {
        "id": INFO_SCAN, "project_id": PROJECT, "name": "Acme Observations Only",
        "profile": "quick", "status": "completed", "progress": 100,
        "enabled_tools": db.dumps(["whatweb", "nmap"]), "options": db.dumps({}),
        "stats": db.dumps({}), "error": None, "authorization_note": "",
        "created_at": "2026-11-05T09:00:00+00:00",
        "started_at": "2026-11-05T09:00:30+00:00",
        "finished_at": "2026-11-05T09:05:00+00:00",
    })
    for idx, (name, sev) in enumerate([
        ("Web technologies detected on shop.acme.test", "info"),
        ("Access-Control-Allow-Origin wildcard on API", "low"),
    ], start=1):
        db.insert("findings", {
            "id": f"fnd_info_{idx:02d}",
            "scan_id": INFO_SCAN,
            "project_id": PROJECT,
            "target": "https://shop.acme.test",
            "host": "shop.acme.test",
            "port": 443,
            "service": "https",
            "tool": "whatweb" if idx == 1 else "nikto",
            "phase": "enumeration",
            "template_id": "",
            "name": name,
            "severity": sev,
            "confidence": "informational",
            "cvss": None,
            "cve": "",
            "cwe": "",
            "owasp": "",
            "description": "Observation recorded for context.",
            "evidence": "Access-Control-Allow-Origin: *",
            "remediation": "Confirm the header is intentional.",
            "refs": db.dumps([]),
            "status": "open",
            "fingerprint": f"fpinfo{idx:08d}",
            "created_at": f"2026-11-05T09:0{idx}:00+00:00",
            "owner": "",
            "kev": 0,
            "eol": 0,
        })

    # A partial scan: a failed tool and an interrupted assessment must produce
    # explicit cannot-verify limitations rather than silent coverage.
    db.insert("scans", {
        "id": PARTIAL_SCAN, "project_id": PROJECT, "name": "Acme Partial Scan",
        "profile": "quick", "status": "partial", "progress": 60,
        "enabled_tools": db.dumps(["nmap", "nuclei"]), "options": db.dumps({}),
        "stats": db.dumps({}), "error": "nuclei timed out",
        "authorization_note": "",
        "created_at": "2026-11-06T09:00:00+00:00",
        "started_at": "2026-11-06T09:00:30+00:00",
        "finished_at": "2026-11-06T09:12:00+00:00",
    })
    db.insert("scan_steps", {
        "id": "stp_partial_01", "scan_id": PARTIAL_SCAN, "key": "nmap",
        "name": "Discovery", "phase": "discovery", "tool": "nmap",
        "status": "completed", "started_at": "2026-11-06T09:00:30+00:00",
        "finished_at": "2026-11-06T09:01:30+00:00", "exit_code": 0,
        "command": "nmap -sV 203.0.113.0/28", "output_file": "",
        "summary": db.dumps({"hosts": 2, "ports": 7, "assets": [{"host": "test.invalid", "services": 3}]}), "findings_count": 0, "error": "", "ord": 0,
    })
    db.insert("scan_steps", {
        "id": "stp_partial_02", "scan_id": PARTIAL_SCAN, "key": "nuclei",
        "name": "Template scan", "phase": "vulnerability-analysis", "tool": "nuclei",
        "status": "failed", "started_at": "2026-11-06T09:01:30+00:00",
        "finished_at": "2026-11-06T09:12:00+00:00", "exit_code": 1,
        "command": "nuclei -l urls.txt", "output_file": "",
        "summary": db.dumps({"timed_out": True, "failures": 1}),
        "findings_count": 0, "error": "timed out after 600s", "ord": 1,
    })


def _cleanup() -> None:
    """Remove only the rows and files created by this module."""
    scan_ids = (SCAN, EMPTY_SCAN, INFO_SCAN, PARTIAL_SCAN)
    marks = ", ".join("?" for _ in scan_ids)
    db.execute(f"DELETE FROM reports WHERE scan_id IN ({marks})", scan_ids)
    db.execute(f"DELETE FROM findings WHERE scan_id IN ({marks})", scan_ids)
    db.execute(f"DELETE FROM scan_steps WHERE scan_id IN ({marks})", scan_ids)
    db.execute(f"DELETE FROM scan_targets WHERE scan_id IN ({marks})", scan_ids)
    db.execute(f"DELETE FROM scans WHERE id IN ({marks})", scan_ids)
    db.execute(f"DELETE FROM audit WHERE scan_id IN ({marks})", scan_ids)
    asset_ids = ("ast_shop", "ast_db", "ast_admin")
    asset_marks = ", ".join("?" for _ in asset_ids)
    db.execute(f"DELETE FROM asset_services WHERE asset_id IN ({asset_marks})", asset_ids)
    db.execute("DELETE FROM assets WHERE project_id = ?", (PROJECT,))
    db.execute("DELETE FROM credentials WHERE project_id = ?", (PROJECT,))
    db.execute("DELETE FROM schedules WHERE project_id = ?", (PROJECT,))
    db.execute("DELETE FROM targets WHERE project_id = ?", (PROJECT,))
    db.execute("DELETE FROM projects WHERE id = ?", (PROJECT,))
    for scan_id in scan_ids:
        shutil.rmtree(config.REPORTS_DIR / scan_id, ignore_errors=True)


@pytest.fixture(scope="session", autouse=True)
def seeded():
    # conftest.py already redirected the environment before app.config import,
    # so this is the session's isolated temp database.
    db.init_db()
    _cleanup()
    _seed()
    yield
    _cleanup()


@pytest.fixture(scope="session")
def generated(seeded):
    return {fmt: reports.generate_report(SCAN, fmt) for fmt in ("html", "csv")}


def test_html_report(generated):
    out = generated["html"]
    path = Path(out["path"])
    assert out["format"] == "html"
    assert out["scan_id"] == SCAN
    assert out["id"].startswith("rep_")
    assert out["url"] == f"/api/reports/{out['id']}/download"
    assert path.exists() and path.stat().st_size > 30000
    assert re.fullmatch(r"aegis-scan_test_01-\d{8}-\d{6}\.html", path.name)
    assert config.REPORTS_DIR in path.parents

    html = path.read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    assert "CONFIDENTIAL" in html
    # v3 report structure.
    for heading in ("Executive summary", "Scope &amp; methodology", "Asset inventory",
                    "Missing patches &amp; end-of-life", "Findings overview",
                    "Detailed findings", "Observations &amp; informational items",
                    "False-positive triage", "Tool run log", "Target inventory",
                    "Glossary"):
        assert heading in html, heading
    assert 'aria-label="Contents"' in html
    for name in FINDING_NAMES:
        assert name in html
    # Jinja autoescape: markup in tool evidence must never become live HTML.
    assert "&lt;script&gt;" in html
    assert '<script>alert("xss")</script>' not in html
    assert "&lt;tag&gt;" in html
    assert "<h2>Results for" not in html
    # Multi-page print layout hooks.
    assert "@page" in html
    assert "break-inside: avoid" in html
    # Confidence is visible in the summary, the overview and the detail cards.
    assert ">Confidence<" in html
    assert "chip-confirmed" in html
    assert "chip-likely" in html
    assert "chip-informational" in html
    assert "Assessment confidence" in html
    # Only confirmed + likely findings are rendered as detailed vulnerabilities.
    assert html.count('class="finding sev-') == 10
    assert "Additional findings (compact register)" in html
    assert 'class="observation"' in html
    # v3 asset inventory.
    assert "shop.acme.test" in html and "db.acme.test" in html
    assert "203.0.113.10" in html
    assert "Ubuntu 18.04" in html
    assert "Web Platform" in html
    assert "Critical" in html
    assert "redis" in html and "OpenSSH" in html
    # v3 patch / EOL register.
    assert PATCH_NAME in html
    assert "1:8.9p1-3ubuntu0.4" in html
    assert "CVE-2023-38408" in html
    assert EOL_NAME in html
    assert "24.04 LTS" in html
    assert "Missing patch" in html or "Missing patches" in html
    assert "End-of-life" in html or "End of life" in html
    # v3 risk signals and lifecycle.
    assert "badge-kev" in html
    assert "badge-epss" in html
    assert "EPSS 97.0%" in html or "EPSS 97.0" in html
    assert "risk-score" in html or "risk-critical" in html
    assert "Verified fixed" in html
    assert "Accepted risk" in html
    assert "Web Platform" in html
    # v3 credentialed coverage, never the secret.
    assert "Credentialed coverage" in html
    assert "Authenticated read-only verification" in html
    assert "aegis_ro" in html
    assert "ENCRYPTED-NOT-FOR-REPORT" not in html
    assert "SHOULD-NOT-APPEAR" not in html
    assert "[redacted]" in html
    # Limitations are explicit.
    assert "cannot verify" in html.lower()
    assert "Limitations" in html
    assert "Weekly external baseline" in html


def test_false_positive_exclusion(generated):
    html = Path(generated["html"]["path"]).read_text(encoding="utf-8")
    # The FP is never presented as a vulnerability...
    exec_block = html.split('id="summary"', 1)[1].split('id="scope"', 1)[0]
    overview_block = html.split('id="findings-summary"', 1)[1].split('id="findings"', 1)[0]
    detail_block = html.split('id="findings"', 1)[1].split('id="appendix"', 1)[0]
    assert FALSE_POSITIVE_NAME not in exec_block
    assert FALSE_POSITIVE_NAME not in overview_block
    assert FALSE_POSITIVE_NAME not in detail_block
    # ... but is retained in the triage appendix with its evidence.
    fp_block = html.split('id="false-positives"', 1)[1].split('id="tool-log"', 1)[0]
    assert FALSE_POSITIVE_NAME in fp_block
    assert "SPA shell" in fp_block
    # Counts exclude it: 14 active findings, 12 assessed, 2 observations, 1 FP.
    assert "14</div>" in html  # findings recorded KPI
    assert "12 assessed" in html
    assert "· 1 rejected" in html


def test_csv_report(generated):
    out = generated["csv"]
    path = Path(out["path"])
    assert out["format"] == "csv"
    assert path.exists() and path.stat().st_size > 3000
    raw = path.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf"), "CSV must start with a UTF-8 BOM for Excel"
    assert b"\r\n" in raw, "CSV must use CRLF line endings"

    text = raw.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text, newline="")))
    header = rows[0]
    assert "https://owasp.org/www-project-web-security-testing-guide/" not in text
    assert "https://example.test/advisory/" in text
    assert header == reports.CSV_COLUMNS
    assert header[1:3] == ["severity", "confidence"], (
        "confidence must be the column immediately after severity")
    # v3 columns are present.
    for column in ("owner", "due_date", "kev", "epss", "risk_score", "cvss_vector",
                   "fixed_version", "eol", "patch_status", "first_seen", "last_seen",
                   "scan_count"):
        assert column in header, column
    assert len(rows) == len(FINDING_NAMES) + 2  # active findings + false positive + header
    assert all(len(row) == len(header) for row in rows)
    assert text.splitlines()[0].startswith('"id"')

    by_name = {row[header.index("name")]: row for row in rows[1:]}
    row = by_name["Reflected cross-site scripting in search"]
    assert row[header.index("severity")] == "high"
    assert row[header.index("confidence")] == "likely"  # Legacy row has no validation method.
    assert row[header.index("host")] == "203.0.113.10"
    assert row[header.index("port")] == "6379"
    assert row[header.index("status")] == "assigned"
    assert row[header.index("owner")] == "Web Platform"
    assert row[header.index("kev")] == "0"
    assert row[header.index("fixed_version")] == "1.24.0"
    assert row[header.index("patch_status")] == "update_available"
    patch_row = by_name[PATCH_NAME]
    assert patch_row[header.index("kev")] == "1"
    assert patch_row[header.index("epss")] == "0.84"
    assert patch_row[header.index("risk_score")] == "96.00"
    assert patch_row[header.index("fixed_version")] == "1:8.9p1-3ubuntu0.4"
    assert patch_row[header.index("eol")] == "0"
    eol_row = by_name[EOL_NAME]
    assert eol_row[header.index("eol")] == "1"
    assert by_name["Exposed source repository metadata"][header.index("confidence")] == "informational"
    # False positives are retained in the export, clearly flagged.
    fp_row = by_name[FALSE_POSITIVE_NAME]
    assert fp_row[header.index("status")] == "false_positive"
    assert fp_row[header.index("severity")] == "medium"
    assert fp_row[header.index("confidence")] == "likely"


def test_pdf_report(seeded):
    try:
        ready = config.CHROME_PATH and subprocess.run(
            [config.CHROME_PATH, "--version"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ready = False
    if not ready:
        try:
            import weasyprint  # noqa: F401
        except Exception:
            pytest.skip("neither headless Chrome nor WeasyPrint is available")
    out = reports.generate_report(SCAN, "pdf")
    path = Path(out["path"])
    assert out["format"] == "pdf"
    assert path.exists() and path.stat().st_size > 2048
    assert path.read_bytes()[:5] == b"%PDF-"
    pages = reports._pdf_page_count(path)
    assert pages >= 8, f"expected an infrastructure report of 8+ pages, got {pages}"

    found = reports.report_file(out["id"])
    assert found is not None
    resolved, row = found
    assert resolved == path
    assert row["format"] == "pdf"


def test_list_and_locate(generated):
    assert reports.report_file("rep_missing") is None
    rows = reports.list_reports(SCAN)
    assert set(generated) <= {row["format"] for row in rows}
    assert all(row["url"] == f"/api/reports/{row['id']}/download" for row in rows)

    for fmt in generated:
        found = reports.report_file(generated[fmt]["id"])
        assert found is not None
        path, row = found
        assert path.is_file()
        assert row["scan_id"] == SCAN
        assert row["format"] == fmt


def test_invalid_inputs(generated):
    with pytest.raises(ValueError):
        reports.generate_report("scan_does_not_exist", "html")
    with pytest.raises(ValueError):
        reports.generate_report(SCAN, "docx")
    with pytest.raises(ValueError):
        reports.generate_report("", "html")
    assert reports.list_reports("scan_does_not_exist") == []


def test_zero_findings_report(seeded):
    out = reports.generate_report(EMPTY_SCAN, "html")
    path = Path(out["path"])
    assert path.exists() and path.stat().st_size > 10000
    html = path.read_text(encoding="utf-8")
    assert "No findings were recorded" in html
    assert "No detailed findings" in html
    assert "No findings to report" in html
    assert "No informational observations were recorded" in html
    assert "No missing-patch findings" in html
    assert "cannot verify" in html.lower()
    assert "No credentialed verification" in html
    assert "No-proof result" in html
    # Zero-finding report must stay honest about coverage, not invent a score.
    assert '<span class="posture-denom">/100</span>' in html
    assert 'posture-minimal' in html


def test_informational_only_report(seeded):
    out = reports.generate_report(INFO_SCAN, "html")
    html = Path(out["path"]).read_text(encoding="utf-8")
    assert "No confirmed or likely vulnerabilities" in html
    assert "No assessed vulnerabilities" in html
    assert "No detailed findings" in html
    assert "Observations &amp; informational items" in html
    assert html.count('class="observation"') == 2
    # Observations must not be counted as findings in the exposure summary.
    assert "0/100" in html
    assert "Informational" in html


def test_partial_scan_report(seeded):
    assert Path(reports.generate_report(PARTIAL_SCAN, "csv")["path"]).is_file()
    out = reports.generate_report(PARTIAL_SCAN, "html")
    html = Path(out["path"]).read_text(encoding="utf-8")
    assert "partial coverage" in html
    assert "7 ports" in html
    assert "Scan did not complete" in html
    assert "Failed tool runs" in html
    assert "Timed-out or partially failing checks" in html
    assert "cannot verify" in html.lower()
    # The partial scan has no findings, so the no-proof statement must appear.
    assert "No-proof result" in html
    assert "No findings were recorded" in html


def test_credentialed_coverage_report(seeded):
    """The main scan has an authenticated SSH step; the report must show it."""
    out = reports.generate_report(SCAN, "html")
    html = Path(out["path"]).read_text(encoding="utf-8")
    scope_block = html.split('id="scope"', 1)[1].split('id="assets"', 1)[0]
    assert "Authenticated read-only verification: 1 host" in scope_block
    assert "shop.acme.test" in scope_block
    assert "214" in scope_block  # packages queried
    assert "aegis_ro" in scope_block
    assert "SSH" in html
    # Credential metadata must never include the encrypted secret.
    assert "ENCRYPTED-NOT-FOR-REPORT" not in html
    assert "SHOULD-NOT-APPEAR" not in html
    assert "password" not in scope_block.lower() or "[redacted]" in scope_block


def test_confidence_normalisation_and_scoring():
    assert reports._norm_confidence(None) == "likely"
    assert reports._norm_confidence("") == "likely"
    assert reports._norm_confidence("Confirmed") == "confirmed"
    assert reports._norm_confidence("information") == "informational"
    assert reports._norm_confidence("something-else") == "likely"

    only_info = reports._risk_assessment(
        {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}, 0, 4)
    assert only_info["score"] == 0
    assert only_info["label"] == "Minimal"
    assert "excluded" in only_info["summary"]

    counts = {"critical": 1, "high": 2, "medium": 0, "low": 0, "info": 0}
    assessed = reports._risk_assessment(counts, 3, 9)
    assert assessed["score"] == 24  # 1*12 + 2*6; six observations add nothing
    assert "6 informational observations" in assessed["summary"]


def test_patch_and_epss_normalisation():
    assert reports._norm_patch_status("missing") == "missing"
    assert reports._norm_patch_status("Update Available") == "update_available"
    assert reports._norm_patch_status("up-to-date") == "patched"
    assert reports._norm_patch_status(None) == ""
    assert reports._norm_patch_status("weird-vendor-state") == "unknown"
    assert reports._fmt_epss(0.42) == "42.0%"
    assert reports._fmt_epss(42) == "42.0%"
    assert reports._fmt_epss(None) == "—"
    assert reports._fmt_risk(86.4) == "86.4"
    assert reports._risk_tone(92) == "critical"
    assert reports._risk_tone(None) == "na"


def test_host_normalisation_and_option_masking():
    assert reports._norm_host("https://Shop.Acme.Test:443/admin") == "shop.acme.test"
    assert reports._norm_host("203.0.113.10:9090") == "203.0.113.10"
    masked = reports._masked_options(db.dumps({
        "rate": 150, "password": "hunter2", "api_key": "abc", "_credential": {"secret": "x"},
    }))
    assert masked["rate"] == "150"
    assert masked["password"] == "[redacted]"
    assert masked["api_key"] == "[redacted]"
    assert masked["_credential"] == "[redacted]"
