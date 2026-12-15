"""Authenticated web scanning (item 5): HTTP credentials become session headers.

Covers the credential representation, the ZAP/nuclei wiring and — importantly —
that session material never reaches the persisted command log.
"""
from __future__ import annotations

from pathlib import Path

from app.core.tools.base import ToolContext, ToolTarget, session_headers
from app.core.tools.nuclei import NucleiTool
from app.core.tools.zap import _auth_config_args


class FakeExecutor:
    def __init__(self):
        self.calls = []

    def backend_for(self, tool):
        return None

    def run(self, tool, argv, timeout=300, **kwargs):
        self.calls.append((tool, list(argv), timeout))

        class Result:
            exit_code = 0
            output = ""
            error = ""
            timed_out = False
            cancelled = False

        return Result()


def _ctx(options, executor=None, targets=None):
    return ToolContext(scan_id="scn", project_id="prj", tool="nuclei", binary="nuclei",
                       executor=executor or FakeExecutor(),
                       targets=targets or [ToolTarget(host="10.0.0.5", kind="ip")],
                       workdir=Path("/tmp"), remote_dir="/tmp/x", options=options,
                       profile="custom", shared={})


# ------------------------------------------------------------------- headers

def test_credential_forms_map_to_headers():
    assert session_headers({"auth_type": "http", "username": "Authorization",
                            "secret": "Bearer t"}) == [("Authorization", "Bearer t")]
    assert session_headers({"auth_type": "http", "username": "bearer",
                            "secret": "abc"}) == [("Authorization", "Bearer abc")]
    basic = session_headers({"auth_type": "http", "username": "basic",
                             "secret": "user:pass"})
    assert basic[0][0] == "Authorization" and basic[0][1].startswith("Basic ")
    assert session_headers({"auth_type": "http", "username": "cookie",
                            "secret": "sid=1"}) == [("Cookie", "sid=1")]
    assert session_headers({"auth_type": "http", "username": "X-Api-Key",
                            "secret": "k"}) == [("X-Api-Key", "k")]
    # Non-HTTP credentials must never produce web headers.
    assert session_headers({"auth_type": "password", "username": "root",
                            "secret": "x"}) == []
    assert session_headers(None) == []


def test_nuclei_attaches_session_headers():
    ctx = _ctx({"_credential": {"auth_type": "http", "username": "Cookie",
                                "secret": "session=abc"}})
    argv = NucleiTool()._argv(ctx, "/tmp/targets.txt", "-disable-update-check",
                              "/root/nuclei-templates")
    pairs = [(argv[i + 1]) for i, value in enumerate(argv) if value == "-H"]
    assert "Cookie: session=abc" in pairs


def test_zap_replacer_carries_headers_without_shell_joining():
    args = _auth_config_args({"auth_type": "http", "username": "Authorization",
                              "secret": "Bearer secret-token"})
    assert args.count("-config") == 5
    assert any("matchstr=Authorization" in item for item in args)
    assert any(item.endswith("replacement=Bearer secret-token") for item in args)
    # No single argument smuggles the value into another flag.
    assert all("\n" not in item for item in args)


def test_command_log_redacts_session_material():
    executor = FakeExecutor()
    ctx = _ctx({"_credential": {"auth_type": "http", "username": "Cookie",
                                "secret": "session=supersecret"}},
               executor=executor, targets=[])
    ctx.run(["zap.sh", "-config", "replacer.full_list(0).replacement=session=supersecret"])
    ctx.run(["nuclei", "-H", "Cookie: session=supersecret", "-u", "https://x/"])
    log = "\n".join(ctx.command_log)
    assert "supersecret" not in log
    assert "replacement=***" in log
    assert "Cookie: ***" in log
