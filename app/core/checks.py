"""Authenticated Linux configuration checks (CIS-aligned subset).

Pure functions only: parse the fixed read-only command output, derive typed facts,
evaluate them against a rule profile. The adapter in ``tools/linux_audit.py`` owns
the connection and the evidence records; this module stays deterministic so every
rule is unit-testable without a host or a credential.

Rule contract (prompt 01 section 6): expected type, units, applicable platform,
comparison, evidence requirement, policy authority and remediation. A missing fact
is ``unknown``, never ``pass``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

PROFILE = "assay-linux-baseline/1"

# Read-only command allow-list. Nothing here writes, escalates or reads secrets;
# outputs are capped by the SSH helper before parsing.
COMMANDS: dict[str, str] = {
    "sshd": "sshd -T 2>/dev/null || cat /etc/ssh/sshd_config 2>/dev/null",
    "sysctl": ("sysctl kernel.randomize_va_space net.ipv4.ip_forward "
               "net.ipv4.tcp_syncookies net.ipv4.conf.all.accept_redirects 2>/dev/null"),
    "login_defs": "cat /etc/login.defs 2>/dev/null",
    "passwd": "getent passwd 2>/dev/null || cat /etc/passwd 2>/dev/null",
    "auditd": "systemctl show -p ActiveState,UnitFileState auditd 2>/dev/null",
    "telnet": ("dpkg-query -W -f='${Status}\\n' telnetd 2>/dev/null; "
               "rpm -q telnet-server 2>/dev/null"),
    "modes": "stat -c '%a %n' /etc/shadow /etc/passwd /etc/sudoers 2>/dev/null",
    "uid": "id -u 2>/dev/null",
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    domain: str           # ssh | kernel | accounts | services | filesystem
    severity: str         # critical | high | medium | low | info
    fact: str             # key in the facts dict
    expected: Any
    comparison: str       # eq | le | ge | not_present | mode_at_most
    remediation: str
    authority: str = "CIS Distribution Independent Linux Benchmark"


# The profile is deliberately small and explicit: every rule states what it needs.
RULES: tuple[Rule, ...] = (
    Rule("SSH-1", "SSH root login is disabled", "ssh", "high",
         "sshd.permitrootlogin", "no", "eq",
         "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd."),
    Rule("SSH-2", "SSH password authentication is disabled", "ssh", "medium",
         "sshd.passwordauthentication", "no", "eq",
         "Prefer key-based access: 'PasswordAuthentication no'."),
    Rule("SSH-3", "SSH does not permit empty passwords", "ssh", "high",
         "sshd.permitemptypasswords", "no", "eq",
         "Set 'PermitEmptyPasswords no'."),
    Rule("SSH-4", "SSH X11 forwarding is disabled", "ssh", "low",
         "sshd.x11forwarding", "no", "eq",
         "Set 'X11Forwarding no' unless a documented exception exists."),
    Rule("SSH-5", "SSH MaxAuthTries is bounded", "ssh", "medium",
         "sshd.maxauthtries", 4, "le",
         "Set 'MaxAuthTries 4' or lower."),
    Rule("KRN-1", "Address-space randomisation is enabled", "kernel", "medium",
         "sysctl.kernel.randomize_va_space", 2, "eq",
         "Set kernel.randomize_va_space=2 in sysctl."),
    Rule("KRN-2", "IP forwarding is disabled", "kernel", "medium",
         "sysctl.net.ipv4.ip_forward", 0, "eq",
         "Set net.ipv4.ip_forward=0 unless the host is a router."),
    Rule("KRN-3", "TCP SYN cookies are enabled", "kernel", "medium",
         "sysctl.net.ipv4.tcp_syncookies", 1, "eq",
         "Set net.ipv4.tcp_syncookies=1."),
    Rule("KRN-4", "ICMP redirects are not accepted", "kernel", "low",
         "sysctl.net.ipv4.conf.all.accept_redirects", 0, "eq",
         "Set net.ipv4.conf.all.accept_redirects=0."),
    Rule("ACC-1", "Password maximum age is bounded", "accounts", "medium",
         "login_defs.PASS_MAX_DAYS", 365, "le",
         "Set PASS_MAX_DAYS 365 or lower in /etc/login.defs."),
    Rule("ACC-2", "Password minimum age is enforced", "accounts", "low",
         "login_defs.PASS_MIN_DAYS", 1, "ge",
         "Set PASS_MIN_DAYS 1 or higher in /etc/login.defs."),
    Rule("ACC-3", "Only root has UID 0", "accounts", "high",
         "passwd.uid0_users", ["root"], "eq",
         "Remove or renumber every additional UID 0 account."),
    Rule("SVC-1", "The audit daemon is active", "services", "medium",
         "auditd.active", "active", "eq",
         "Enable and start auditd; confirm with 'systemctl is-active auditd'."),
    Rule("SVC-2", "Legacy telnet server is not installed", "services", "medium",
         "telnet.installed", False, "not_present",
         "Remove the telnet server package (telnetd / telnet-server)."),
    Rule("FS-1", "shadow is not group/world readable", "filesystem", "high",
         "modes./etc/shadow", 0o640, "mode_at_most",
         "chmod 640 /etc/shadow (or 000 for root-only)."),
    Rule("FS-2", "passwd permissions are restrictive", "filesystem", "medium",
         "modes./etc/passwd", 0o644, "mode_at_most",
         "chmod 644 /etc/passwd."),
    Rule("FS-3", "sudoers permissions are restrictive", "filesystem", "medium",
         "modes./etc/sudoers", 0o440, "mode_at_most",
         "chmod 440 /etc/sudoers."),
)

_BOOL = {"yes": True, "no": False, "true": True, "false": False}


def _clean(value: str) -> str:
    return str(value or "").strip().strip('"').strip("'").lower()


# ---------------------------------------------------------------------- parsers

def parse_sshd(text: str) -> dict[str, Any]:
    """Accept both ``sshd -T`` output and sshd_config (first value wins)."""
    facts: dict[str, Any] = {}
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z0-9]+)\s+(\S+)", line)
        if not match:
            continue
        key = match.group(1).lower()
        value = match.group(2).strip()
        if key == "maxauthtries":
            try:
                facts[f"sshd.{key}"] = int(value)
            except ValueError:
                continue
        else:
            facts[f"sshd.{key}"] = _clean(value)
    return facts


def parse_sysctl(text: str) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for raw in str(text or "").splitlines():
        if "=" not in raw:
            continue
        key, value = raw.split("=", 1)
        key, value = key.strip(), value.strip()
        try:
            facts[f"sysctl.{key}"] = int(value)
        except ValueError:
            facts[f"sysctl.{key}"] = _clean(value)
    return facts


def parse_login_defs(text: str) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or not line.upper().startswith("PASS_"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            facts[f"login_defs.{parts[0]}"] = int(parts[1])
        except ValueError:
            continue
    return facts


def parse_passwd(text: str) -> dict[str, Any]:
    users = []
    for raw in str(text or "").splitlines():
        parts = raw.strip().split(":")
        if len(parts) < 4:
            continue
        if parts[2] == "0" and parts[0]:
            users.append(parts[0])
    return {"passwd.uid0_users": sorted(set(users))}


def parse_auditd(text: str) -> dict[str, Any]:
    state = {}
    for raw in str(text or "").splitlines():
        if "=" in raw:
            key, value = raw.split("=", 1)
            state[key.strip()] = value.strip().lower()
    return {"auditd.active": state.get("ActiveState", ""),
            "auditd.enabled": state.get("UnitFileState", "")}


def parse_telnet(text: str) -> dict[str, Any]:
    """True when a telnet server package is present in any package manager."""
    lowered = str(text or "").lower()
    installed = "install ok installed" in lowered or "telnet-server-" in lowered
    return {"telnet.installed": installed}


def parse_modes(text: str) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for raw in str(text or "").splitlines():
        parts = raw.strip().split(None, 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-7]{3,4}", parts[0]):
            continue
        try:
            facts[f"modes.{parts[1]}"] = int(parts[0], 8)
        except ValueError:
            continue
    return facts


def facts_from_outputs(outputs: dict[str, str]) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    facts.update(parse_sshd(outputs.get("sshd", "")))
    facts.update(parse_sysctl(outputs.get("sysctl", "")))
    facts.update(parse_login_defs(outputs.get("login_defs", "")))
    facts.update(parse_passwd(outputs.get("passwd", "")))
    facts.update(parse_auditd(outputs.get("auditd", "")))
    facts.update(parse_telnet(outputs.get("telnet", "")))
    facts.update(parse_modes(outputs.get("modes", "")))
    return facts


# --------------------------------------------------------------------- evaluate

def _compare(rule: Rule, actual: Any) -> str:
    if actual is None or actual == "" or actual == []:
        return "unknown"
    if rule.comparison == "eq":
        return "pass" if actual == rule.expected else "fail"
    if rule.comparison == "le":
        if not isinstance(actual, int):
            return "unknown"
        return "pass" if actual <= rule.expected else "fail"
    if rule.comparison == "ge":
        if not isinstance(actual, int):
            return "unknown"
        return "pass" if actual >= rule.expected else "fail"
    if rule.comparison == "not_present":
        return "pass" if not actual else "fail"
    if rule.comparison == "mode_at_most":
        if not isinstance(actual, int):
            return "unknown"
        return "pass" if (actual & ~rule.expected) == 0 else "fail"
    return "unknown"


def evaluate(facts: dict[str, Any], rules: tuple[Rule, ...] = RULES) -> list[dict]:
    """Return one decision per rule; missing evidence is ``unknown``."""
    results = []
    for rule in rules:
        actual = facts.get(rule.fact)
        outcome = _compare(rule, actual)
        results.append({
            "rule": rule.id,
            "title": rule.title,
            "domain": rule.domain,
            "severity": rule.severity,
            "result": outcome,
            "expected": rule.expected,
            "actual": actual,
            "authority": rule.authority,
            "remediation": rule.remediation,
            "fact": rule.fact,
        })
    return results


def summary(results: list[dict]) -> dict[str, int]:
    counts = {"pass": 0, "fail": 0, "unknown": 0, "excluded": 0, "disputed": 0, "manual": 0}
    for item in results:
        counts[item["result"]] = counts.get(item["result"], 0) + 1
    return counts
