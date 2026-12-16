"""Finding prose enrichment: structure, safety and idempotency."""
from __future__ import annotations

from app.core.finding_content import enrich_finding


def base(**overrides):
    finding = {
        "name": "Unpatched OpenSSH 9.0 — CVE-2023-38408", "severity": "critical",
        "confidence": "likely", "tool": "nmap", "host": "10.0.0.5", "port": 22,
        "service": "ssh", "cve": "CVE-2023-38408", "cvss": 9.8,
        "description": "Banner correlation.", "evidence": "22/tcp ssh OpenSSH 9.0",
        "remediation": "", "refs": [], "fixed_version": "9.0p1", "kev": 1,
        "epss": 0.79,
    }
    finding.update(overrides)
    return finding


def test_cve_content_has_impact_verification_remediation_and_refs():
    out = enrich_finding(base())
    assert "Impact:" in out["description"]
    assert "How to verify:" in out["description"]
    assert "Steps:" in out["remediation"]
    assert "9.0p1" in out["remediation"]
    assert "https://nvd.nist.gov/vuln/detail/CVE-2023-38408" in out["refs"]
    assert "known exploited" in out["description"].lower()
    assert out["evidence"].startswith("22/tcp ssh OpenSSH 9.0")
    assert "Assessment evidence:" in out["evidence"]


def test_no_invented_fixed_version():
    out = enrich_finding(base(fixed_version=""))
    assert "9.0p1" not in out["remediation"]
    assert "Steps:" in out["remediation"]


def test_eol_content():
    out = enrich_finding(base(name="End-of-life software: debian 11", cve="", cvss=None,
                              eol=1, description="Support ended 2026-08-31.", tool="ssh_inventory"))
    assert "no longer receives vendor security updates" in out["description"]
    assert "migration" in out["remediation"].lower()
    assert any("endoflife.date" in ref for ref in out["refs"])


def test_exposed_file_content_is_specific():
    out = enrich_finding(base(name="Exposed Git repository: /.git/config", cve="",
                              cvss=None, tool="ffuf", target="https://app.test/.git/config",
                              description="Content validated.", fixed_version=""))
    assert "source" in out["description"].lower()
    assert "rotate" in out["remediation"].lower()
    assert "web-security-testing-guide" in " ".join(out["refs"])


def test_sqli_and_xss_guidance():
    sqli = enrich_finding(base(name="SQL injection in 'id' parameter", cve="", cvss=8.8,
                               tool="sqlmap", description="Confirmed.", confidence="confirmed"))
    assert "parameterised" in sqli["remediation"].lower() or "parameterized" in sqli["remediation"].lower()
    xss = enrich_finding(base(name="Cross Site Scripting (Reflected)", cve="", cvss=None,
                              tool="zap", description="Alert."))
    assert "encode" in xss["remediation"].lower()
    assert "Content-Security-Policy" in xss["remediation"] or "CSP" in xss["description"]


def test_idempotent_and_bounded():
    once = enrich_finding(base(description="x" * 7000, remediation="y" * 5000))
    twice = enrich_finding(once)
    assert once["description"] == twice["description"]
    assert once["remediation"] == twice["remediation"]
    assert len(once["description"]) <= 6000
    assert len(once["remediation"]) <= 4200
    assert len(once["refs"]) <= 10


def test_informational_confidence_caveat():
    out = enrich_finding(base(name="Retrieved access-control-allow-origin header: *",
                              cve="", cvss=None, tool="nikto", confidence="informational"))
    assert "observation, not a confirmed vulnerability" in out["description"]


def test_references_for_historical_cloud_and_network_rows():
    from app.core.finding_content import finding_references
    from app.core.scanning import serialize_finding
    import json

    old = "https://owasp.org/www-project-web-security-testing-guide/"
    row = dict(id="f", scan_id="s", project_id="p", severity="high", name="[GD-1] GuardDuty",
               tool="aws_audit", refs=json.dumps([old]), template_id="GD-1")
    expected = ["https://docs.aws.amazon.com/securityhub/latest/userguide/guardduty-controls.html"]
    assert serialize_finding(row)["refs"] == expected
    assert enrich_finding({**row, "refs": [old]})["refs"] == expected
    assert finding_references({"tool": "nmap"}, [old]) == []
    assert finding_references({"tool": "azure_audit"}, [old, "https://learn.microsoft.com/azure/"]) == [
        "https://learn.microsoft.com/azure/"]


def test_reference_specificity_and_deduplication():
    advisory = "https://vendor.example/advisory"
    out = enrich_finding(dict(tool="zap", name="Cookie scope", refs=[advisory, advisory], cwe="CWE-614"))
    assert out["refs"] == [advisory, "https://cwe.mitre.org/data/definitions/614.html"]
    assert "browser security headers" not in out["description"]
    assert not enrich_finding(dict(tool="ssh_inventory", name="Backup policy missing"))["refs"]
