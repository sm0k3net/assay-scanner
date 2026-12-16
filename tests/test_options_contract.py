"""Option contract tests: adapter-derived allow-list, aliases and loud failures.

Regression cover for DEEP-DIVE D1 (UI options silently dropped) and D2 (the
nuclei tags defect that silence hid). These tests fail if the option surface and
the tool layer drift apart again.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core.scanning import (
    OPTION_ALIASES, forbidden_option, known_options, sanitize_options,
)
from app.core.tools.registry import all_tools
from app.main import app


def _probe(default):
    """A valid value of the same shape as an option's default."""
    if isinstance(default, bool):
        return True
    if isinstance(default, list):
        return ["probe"]
    if isinstance(default, (int, float)):
        return default
    return default


def test_every_adapter_option_is_settable():
    """Each adapter default key must survive sanitisation under its own name."""
    failures = []
    for tool in all_tools():
        for key, default in (tool.default_options or {}).items():
            name = f"{tool.name}_{key}"
            if forbidden_option(key) or forbidden_option(name):
                continue
            try:
                options = sanitize_options({name: _probe(default)})
            except ValueError as exc:  # pragma: no cover - reported below
                failures.append(f"{name}: rejected ({exc})")
                continue
            if name not in options:
                failures.append(f"{name}: dropped")
            elif isinstance(default, bool) and options[name] is not True:
                failures.append(f"{name}: not coerced to bool")
    assert not failures, "option contract drift: " + "; ".join(failures[:10])


@pytest.mark.parametrize("key", [
    "nmap_args", "nmap_scripts", "nmap_vuln_scripts", "nuclei_templates",
    "ffuf_wordlist", "ffuf_extra_headers", "nuclei_extra_headers",
    "zap_script", "script", "extra_headers",
])
def test_dangerous_options_stay_forbidden(key):
    assert forbidden_option(key)
    with pytest.raises(ValueError, match="unsupported scan option"):
        sanitize_options({key: "operator input"})


@pytest.mark.parametrize("alias,canonical,probe", [
    ("threads", "ffuf_threads", 20),
    ("extensions", "ffuf_extensions", ".bak"),
    ("autocalibrate", "ffuf_autocalibrate", False),
    ("rate", "rate_limit", 90),
    ("tags", "nuclei_tags", "exposure"),
    ("exclude_tags", "nuclei_exclude_tags", "dos"),
    ("severity", "nuclei_severity", "high"),
    ("level", "sqlmap_level", 2),
    ("risk", "sqlmap_risk", 1),
    ("forms", "sqlmap_forms", False),
    ("min_rate", "nmap_min_rate", 50),
    ("max_retries", "nmap_max_retries", 2),
    ("version_intensity", "nmap_version_intensity", 7),
    ("host_timeout", "nmap_host_timeout", 30),
    ("discovery", "nmap_discovery", False),
    ("discovery_probes", "nmap_discovery_probes", "ps,pa"),
    ("pn", "nmap_pn", True),
])
def test_ui_aliases_map_to_canonical(alias, canonical, probe):
    options = sanitize_options({alias: probe})
    assert options[canonical] == probe
    assert alias not in options


def test_unknown_option_is_rejected_with_suggestion():
    with pytest.raises(ValueError, match="unknown scan option: nuclei_tag"):
        sanitize_options({"nuclei_tag": "cve"})
    with pytest.raises(ValueError, match="did you mean 'ffuf_threads'"):
        sanitize_options({"ffuf_thead": 8})


def test_bounds_and_types_are_enforced():
    with pytest.raises(ValueError, match="must be between 1 and 500"):
        sanitize_options({"ffuf_threads": 5000})
    with pytest.raises(ValueError, match="expects an integer"):
        sanitize_options({"max_hosts": "many"})
    with pytest.raises(ValueError, match="expects a boolean"):
        sanitize_options({"nmap_pn": "sometimes"})
    with pytest.raises(ValueError, match="scan_transport"):
        sanitize_options({"scan_transport": "carrier-pigeon"})


def test_contract_is_derived_from_adapters():
    catalogue = known_options()
    # Core keys.
    assert {"ports", "nmap_ports", "max_hosts", "tool_timeout", "credential_id"} <= set(catalogue)
    # Adapter keys, prefixed by tool name.
    assert {"nmap_min_rate", "ffuf_threads", "nuclei_tags", "sqlmap_level", "zap_mode",
            "wapiti_depth", "hydra_acknowledge"} <= set(catalogue)
    # Blocked keys are never advertised.
    assert not any(forbidden_option(key) for key in catalogue)


def test_api_returns_400_for_unknown_option():
    """The API must not answer 201 for options it silently ignored before."""
    with TestClient(app, headers={"X-API-Key": "test-only-key"}) as client:
        project = client.post("/api/projects", json={"name": "Options contract"})
        assert project.status_code == 201, project.text
        project_id = project.json()["id"]
        added = client.post(f"/api/projects/{project_id}/targets",
                            json={"values": ["127.0.0.1"]})
        assert added.status_code == 201, added.text
        target_ids = [item["id"] for item in added.json()["items"]]

        response = client.post("/api/scans", json={
            "project_id": project_id, "profile": "custom", "target_ids": target_ids,
            "tools": ["nmap"], "options": {"nuclei_tag": "cve"},
            "authorization": {"confirmed": True, "note": "unit test"},
        })
        assert response.status_code == 400, response.text
        assert "unknown scan option" in response.text

        response = client.post("/api/scans", json={
            "project_id": project_id, "profile": "custom", "target_ids": target_ids,
            "tools": ["nmap"], "options": {"nmap_vuln_scripts": "http-*"},
            "authorization": {"confirmed": True, "note": "unit test"},
        })
        assert response.status_code == 400
        assert "unsupported scan option" in response.text
