"""Authenticated Windows configuration checks (fixture-first).

Transport-agnostic: the adapter supplies command output, this module parses it into
typed facts and evaluates a small CIS-aligned Windows baseline. Every rule states
its expected value and remediation; a missing fact is ``unknown``, never ``pass``.

The command set is read-only (`Get-*`, `net accounts`, `net user`). Nothing writes,
installs or changes policy.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

PROFILE = "assay-windows-baseline/1"
AUTHORITY = "CIS Microsoft Windows 11 / Server Benchmark (subset)"

# One PowerShell call for the machine facts, two Text calls for account policy.
COMMANDS: dict[str, str] = {
    "facts": (
        "$f=[ordered]@{};"
        "$f.smb1=((Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol "
        "-ErrorAction SilentlyContinue).State);"
        "$f.defender=((Get-MpComputerStatus -ErrorAction SilentlyContinue)."
        "RealTimeProtectionEnabled);"
        "$f.firewall=(-not (Get-NetFirewallProfile -ErrorAction SilentlyContinue | "
        "Where-Object { -not $_.Enabled }));"
        "$f.rdp=((Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\"
        "Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue)."
        "fDenyTSConnections);"
        "$f | ConvertTo-Json -Compress"
    ),
    "accounts": "net accounts",
    "guest": "net user guest",
}


@dataclass(frozen=True)
class WindowsRule:
    id: str
    title: str
    domain: str
    severity: str
    fact: str
    expected: Any
    comparison: str          # eq | ge | bool_true | bool_false
    remediation: str


RULES: tuple[WindowsRule, ...] = (
    WindowsRule("WIN-1", "SMBv1 is disabled", "services", "high",
                "windows.smb1", "disabled", "eq",
                "Disable the SMB1Protocol optional feature and reboot."),
    WindowsRule("WIN-2", "Remote Desktop is disabled", "network", "medium",
                "windows.rdp_deny", 1, "eq",
                "Set fDenyTSConnections=1 unless remote administration is required "
                "and protected by NLA and MFA."),
    WindowsRule("WIN-3", "Defender real-time protection is on", "endpoint", "high",
                "windows.defender_realtime", True, "bool_true",
                "Enable real-time protection and investigate why it was disabled."),
    WindowsRule("WIN-4", "Firewall is enabled on every profile", "network", "high",
                "windows.firewall_all", True, "bool_true",
                "Enable the domain, private and public firewall profiles."),
    WindowsRule("WIN-5", "Password policy requires 14+ characters", "accounts", "medium",
                "windows.password_min_length", 14, "ge",
                "Set 'net accounts /minpwlen:14' or the equivalent GPO."),
    WindowsRule("WIN-6", "The guest account is disabled", "accounts", "medium",
                "windows.guest_enabled", False, "bool_false",
                "Disable the local Guest account: 'net user guest /active:no'."),
)


def _json_object(text: str) -> dict:
    """Parse ConvertTo-Json output, tolerating BOM, blank lines and a single item."""
    cleaned = str(text or "").lstrip("\ufeff").strip()
    if not cleaned:
        return {}
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start < 0 or end <= start:
        return {}
    try:
        parsed = json.loads(cleaned[start:end + 1])
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def parse_facts(text: str) -> dict[str, Any]:
    raw = _json_object(text)
    facts: dict[str, Any] = {}

    smb1 = raw.get("smb1")
    if smb1 is not None:
        facts["windows.smb1"] = str(smb1).strip().lower()

    defender = raw.get("defender")
    if isinstance(defender, bool):
        facts["windows.defender_realtime"] = defender

    firewall = raw.get("firewall")
    if isinstance(firewall, bool):
        facts["windows.firewall_all"] = firewall

    rdp = raw.get("rdp")
    try:
        if rdp is not None:
            facts["windows.rdp_deny"] = int(rdp)
    except (TypeError, ValueError):
        pass
    return facts


def parse_accounts(text: str) -> dict[str, Any]:
    match = re.search(r"Minimum password length:\s*(\d+)", str(text or ""), re.I)
    return {"windows.password_min_length": int(match.group(1))} if match else {}


def parse_guest(text: str) -> dict[str, Any]:
    match = re.search(r"Account active\s+(Yes|No)", str(text or ""), re.I)
    if not match:
        return {}
    return {"windows.guest_enabled": match.group(1).strip().lower() == "yes"}


def facts_from_outputs(outputs: dict[str, str]) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    facts.update(parse_facts(outputs.get("facts", "")))
    facts.update(parse_accounts(outputs.get("accounts", "")))
    facts.update(parse_guest(outputs.get("guest", "")))
    return facts


def _compare(rule: WindowsRule, actual: Any) -> str:
    if actual is None or actual == "":
        return "unknown"
    if rule.comparison == "eq":
        return "pass" if actual == rule.expected else "fail"
    if rule.comparison == "ge":
        return "pass" if isinstance(actual, int) and actual >= rule.expected else "fail"
    if rule.comparison == "bool_true":
        return "pass" if actual is True else "fail"
    if rule.comparison == "bool_false":
        return "pass" if actual is False else "fail"
    return "unknown"


def evaluate(facts: dict[str, Any], rules: tuple[WindowsRule, ...] = RULES) -> list[dict]:
    results = []
    for rule in rules:
        actual = facts.get(rule.fact)
        results.append({
            "rule": rule.id, "title": rule.title, "domain": rule.domain,
            "severity": rule.severity, "result": _compare(rule, actual),
            "expected": rule.expected, "actual": actual, "authority": AUTHORITY,
            "remediation": rule.remediation, "fact": rule.fact,
        })
    return results


def summary(results: list[dict]) -> dict[str, int]:
    counts = {"pass": 0, "fail": 0, "unknown": 0, "excluded": 0, "disputed": 0, "manual": 0}
    for item in results:
        counts[item["result"]] = counts.get(item["result"], 0) + 1
    return counts
