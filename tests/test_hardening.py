from app.core.executor import ExecutorManager
from app.core.pipeline import _nmap_port_seed, _propagate_discoveries
from app.core.scanning import _validate_scan_scope, sanitize_options
from app.core.targets import parse_target
from app.core.tools.base import ToolContext, ToolTarget
from app.core.tools.searchsploit import _build_queries
from app.core.tools.nmap import NmapTool, _configuration_entries
from app.core.tools.base import make_finding
from app.core.tools.nuclei import NucleiTool
from app.core.service_identity import normalize_service
from app.core.evaluation import evaluate_finding, evaluate_summary


class _Log:
    def write(self, _message):
        pass


def test_small_cidr_includes_all_hosts_including_slash31():
    assert parse_target("192.0.2.0/31", 10).hosts == ["192.0.2.0", "192.0.2.1"]


def test_cidr_over_host_cap_is_rejected_instead_of_silently_truncated():
    parsed = parse_target("192.0.2.0/24", 10)
    assert not parsed.valid
    assert "host limit" in (parsed.error or "")


def test_url_embedded_credentials_are_rejected_from_scope():
    parsed = parse_target("https://scanner:secret@example.com/login")
    assert not parsed.valid
    assert "credentials" in (parsed.error or "")


def test_selected_scope_rejects_aggregate_host_cap_overflow():
    targets = [{"value": "192.0.2.1"}, {"value": "192.0.2.2"}]
    try:
        _validate_scan_scope(targets, 1)
    except ValueError as exc:
        assert "exceeding host limit" in str(exc)
    else:
        raise AssertionError("scope overflow was accepted")


def test_selected_scope_rejects_invalid_legacy_target():
    try:
        _validate_scan_scope([{"value": "169.254.169.254"}], 10)
    except ValueError as exc:
        assert "scope validation failed" in str(exc)
    else:
        raise AssertionError("invalid target was accepted")


def test_expanded_range_validates_every_address():
    parsed = parse_target("169.254.169.254-169.254.169.255", 10)
    assert not parsed.valid
    assert "link-local" in (parsed.error or "") or "blocked" in (parsed.error or "")


def test_unknown_options_are_rejected_and_false_is_not_truthy():
    # Unknown keys are a client error now (they used to be dropped silently,
    # which made UI controls inert and hid the nuclei tags defect).
    options = sanitize_options({"allow_credential_attacks": "false"})
    assert options["allow_credential_attacks"] is False
    try:
        sanitize_options({"password": "secret"})
    except ValueError as exc:
        assert "unknown scan option" in str(exc)
    else:
        raise AssertionError("unknown option was accepted")


def test_explicit_docker_mode_never_falls_back_to_host():
    assert ExecutorManager(mode="docker").backend_for("not-a-real-tool") is None


def test_dns_evidence_never_expands_scope():
    targets = [ToolTarget(host="example.com", kind="domain")]
    shared = {
        "subdomains": ["api.example.com", "attacker.example.net"],
        "resolved_hosts": [{
            "host": "api.example.com",
            "a": ["192.0.2.10", "169.254.169.254"],
        }],
    }
    propagated = _propagate_discoveries(targets, shared, 10, _Log())
    assert [target.host for target in propagated] == [
        "example.com"
    ]


def test_naabu_ports_are_seeded_for_nmap():
    assert _nmap_port_seed({"services": [
        {"port": 443}, {"port": 22}, {"port": "bad"}, {"port": 443}
    ]}) == "22,443"


def test_searchsploit_queries_keep_service_identity():
    context = ToolContext(
        scan_id="s", project_id="p", tool="searchsploit", binary="searchsploit",
        executor=None, targets=[ToolTarget("192.0.2.10", kind="ip")], workdir=None,
        remote_dir="/tmp", shared={"services": [{
            "host": "192.0.2.10", "port": 443,
            "product": "Apache httpd", "version": "2.4.49",
        }]},
    )
    query = _build_queries(context)[0]
    assert query[4:6] == ("192.0.2.10", 443)


def test_nmap_named_coverage_profiles_and_udp_transport():
    context = ToolContext(
        scan_id="s", project_id="p", tool="nmap", binary="nmap", executor=None,
        targets=[ToolTarget("192.0.2.10", kind="ip")], workdir=None, remote_dir="/tmp",
        options={"port_profile": "full", "scan_transport": "tcp"},
    )
    argv = NmapTool()._argv(context, ["192.0.2.10"], "")
    assert "-p" in argv and "1-65535" in argv

    context.options = {"scan_transport": "udp", "udp_ports": "53,161"}
    argv = NmapTool()._argv(context, ["192.0.2.10"], "")
    assert "-sU" in argv and "U:53,161" in argv


def test_service_identity_normalizes_aliases_without_losing_raw_evidence():
    identity = normalize_service("microsoft-ds", "Microsoft Windows SMB", "", [])
    assert identity["service"] == "smb"
    assert identity["service_raw"] == "microsoft-ds"
    assert identity["product_key"] == ""
    assert identity["identity_confidence"] == "high"


def test_service_identity_uses_cpe_and_product_for_stable_key():
    identity = normalize_service("ssh", "OpenSSH", "8.2p1", ["cpe:/a:openbsd:openssh:8.2p1"])
    assert identity["service"] == "ssh"
    assert identity["product_key"] == "openssh"
    assert identity["version"] == "8.2p1"
    assert identity["identity_confidence"] == "high"


def test_safe_nse_configuration_check_requires_explicit_evidence():
    record = {"host": "192.0.2.10", "ports": [{
        "port": 445, "protocol": "tcp", "service": "smb",
        "scripts": [{"id": "smb2-security-mode",
                      "output": "message signing enabled but not required",
                      "tables": []}],
    }]}
    entries = _configuration_entries(record)
    assert len(entries) == 1
    assert entries[0]["severity"] == "medium"
    assert "not required" in entries[0]["evidence"]


def test_finding_contract_exposes_validation_metadata():
    finding = make_finding("safe check", validation_status="validated",
                           validation_method="read-only probe")
    assert finding["validation_status"] == "validated"
    assert finding["validation_method"] == "read-only probe"


def test_evaluation_score_rewards_direct_evidence_without_claiming_exploitability():
    observed = evaluate_finding({
        "severity": "high", "confidence": "likely", "validation_status": "observed",
        "evidence": "service banner observed",
    })
    validated = evaluate_finding({
        "severity": "high", "confidence": "likely", "validation_status": "validated",
        "validation_method": "safe Nmap NSE configuration check",
        "evidence": "read-only probe reported signing is not required",
    })
    assert validated["risk_score"] > observed["risk_score"]
    assert "direct safe verification" in validated["evaluation_reason"]
    summary = evaluate_summary([observed, validated])
    assert summary["validation_counts"]["validated"] == 1


def test_nmap_safe_script_set_includes_protocol_specific_checks():
    from app.core.tools.nmap import SAFE_NETWORK_SCRIPTS
    assert "rdp-enum-encryption" in SAFE_NETWORK_SCRIPTS
    assert "mongodb-info" in SAFE_NETWORK_SCRIPTS
    assert "redis-info" in SAFE_NETWORK_SCRIPTS


def test_authenticated_headers_are_passed_to_nuclei_but_redacted_in_command_log():
    context = ToolContext(
        scan_id="s", project_id="p", tool="nuclei", binary="nuclei", executor=None,
        targets=[ToolTarget("example.com", kind="domain")], workdir=None,
        remote_dir="/tmp", options={"extra_headers": [
            "Authorization: Bearer test-secret", "Cookie: session=test-cookie",
        ]},
    )
    argv = NucleiTool()._argv(context, "/tmp/targets", "-no-update-check", None)
    assert "Authorization: Bearer test-secret" in argv
    assert "Cookie: session=test-cookie" in argv

    class Executor:
        def run(self, *args, **kwargs):
            return None
        def backend_for(self, _binary):
            return None

    context.executor = Executor()
    context.run(["-H", "Authorization: Bearer test-secret"])
    assert "test-secret" not in context.command_log[-1]
    assert "Authorization: ***" in context.command_log[-1]
