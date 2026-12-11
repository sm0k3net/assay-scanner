"""Discovery staging: multi-probe discovery and -Pn fallback for ICMP-filtered hosts."""
from __future__ import annotations

from pathlib import Path

from app.core.executor import ExecResult
from app.core.tools.base import ToolContext, ToolTarget
from app.core.tools.nmap import NmapTool

FIXTURE = (Path(__file__).parent / "fixtures" / "nmap_infra.xml").read_text()
EMPTY_DISCOVERY = '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.99"></nmaprun>'


class Backend:
    name = "host"

    def map_host(self, host: str) -> str:
        return host


class Executor:
    def __init__(self, discovery: str):
        self.backend = Backend()
        self.docker = self.backend
        self.discovery = discovery
        self.calls: list[list[str]] = []

    def backend_for(self, binary):
        return self.backend

    def version(self, tool):
        return "7.99"

    def run(self, tool, argv, timeout=300, on_line=None, **kwargs):
        self.calls.append(list(argv))
        if "-sn" in argv:
            return ExecResult(0, self.discovery)
        return ExecResult(0, FIXTURE)


def context(executor):
    return ToolContext(
        scan_id="scan-discovery", project_id="project-discovery", tool="nmap",
        binary="nmap", executor=executor, targets=[ToolTarget(host="10.10.10.5")],
        workdir=Path("/tmp"), remote_dir="/tmp", options={
            "discovery": True, "discovery_probes": "pe,ps,pa,pu",
            "ports": "1-1000", "max_hosts": 4,
        }, profile="standard", shared={}, _log=lambda message: None,
        _cancel=lambda: False,
    )


def test_icmp_filtered_targets_fall_back_to_pn():
    executor = Executor(EMPTY_DISCOVERY)
    outcome = NmapTool().run(context(executor))
    assert outcome.ok is True
    assert "-sn" in executor.calls[0]
    assert "-Pn" in executor.calls[1]
    # Discovery found nothing; every target is service-scanned once, not twice.
    assert len(executor.calls) == 2
    assert outcome.summary["discovered_hosts"] == 2


def test_discovered_target_is_not_duplicated_by_fallback():
    executor = Executor(FIXTURE)
    outcome = NmapTool().run(context(executor))
    assert outcome.ok is True
    assert "-sn" in executor.calls[0]
    assert "-Pn" in executor.calls[1]
    assert len(executor.calls) == 2
    assert outcome.summary["hosts"] == 2


def test_script_list_is_normalized_not_stringified():
    executor = Executor(FIXTURE)
    ctx = context(executor)
    ctx.options["discovery"] = False
    ctx.options["nmap_scripts"] = ["vulners"]
    ctx.options["allow_vuln_scripts"] = True
    outcome = NmapTool().run(ctx)
    assert outcome.ok is True
    service = next(call for call in executor.calls if "-sn" not in call)
    script_index = service.index("--script")
    assert service[script_index + 1] == "vulners"
    assert "['vulners']" not in service
