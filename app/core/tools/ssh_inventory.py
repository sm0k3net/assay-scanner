"""Credentialed, read-only SSH inventory (``ssh_inventory``).

Runs a fixed set of read-only commands over SSH with credentials injected by the
pipeline (``ctx.options["_credential"]``), correlates the installed package
versions with OSV.dev and reports missing patches plus OS end-of-life.

Safety properties, enforced by construction:

* only the commands in :data:`COMMANDS` are executed (no sudo, no writes, no
  arbitrary file reads);
* output is capped at :data:`MAX_OUTPUT` bytes and the connection is always
  closed in ``finally``;
* the credential secret/passphrase is never logged, summarised or written to
  evidence — evidence contains the username at most;
* no external binary is required: the connection uses ``paramiko`` on the Assay
  host, so it works even when the scan executor is Docker-only.
"""
from __future__ import annotations

import io
import re
import time
from datetime import date
from typing import Any

from .. import eol, osv
from ..service_identity import normalize_service
from .base import BaseTool, ToolContext, ToolOutcome, make_finding
from .registry import register

MAX_OUTPUT = 2_000_000
MAX_PACKAGES = 400
MAX_OSV_QUERIES = 40
MAX_FINDINGS = 60
MAX_EOL_FINDINGS = 10
CONNECT_TIMEOUT = 12
BANNER_TIMEOUT = 12
AUTH_TIMEOUT = 15
COMMAND_TIMEOUT = 30

COMMANDS: dict[str, str] = {
    "uname": "uname -a",
    "os_release": "cat /etc/os-release",
    "hostname": "hostname",
    "id": "id",
    "listeners": "ss -lnt",
    "listeners_fallback": "netstat -lnt",
    # Raw strings: the backslash escapes are interpreted by dpkg-query/rpm on
    # the remote side, and must not become real newlines in the command line.
    "packages_dpkg": r"dpkg-query -W -f='${Package}\t${Version}\n'",
    "packages_rpm": r"rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n'",
    "packages_apk": "apk list --installed 2>/dev/null | awk '{print $1}'",
}

# Server software we always ask OSV about first, in descending risk order.
_PRIORITY_PACKAGES = [
    r"openssh", r"openssl|libssl", r"apache2|^httpd|httpd$", r"nginx",
    r"php", r"mysql|mariadb", r"postgresql|postgres", r"redis", r"tomcat",
    r"libc6|^glibc|libc-|^musl", r"linux-image|^kernel|linux-server",
    r"bind9|^bind", r"exim|postfix", r"sudo", r"policykit|polkit",
]

_DEBIAN_OS = {"ubuntu", "debian", "linuxmint", "pop", "kali"}
_RHEL_OS = {"rhel", "centos", "rocky", "almalinux", "fedora", "oracle", "ol"}
_ALPINE_OS = {"alpine"}

_PACKAGE_MANAGER = {
    **{name: "dpkg" for name in _DEBIAN_OS},
    **{name: "rpm" for name in _RHEL_OS},
    **{name: "apk" for name in _ALPINE_OS},
}

_COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http",
    110: "pop3", 111: "rpcbind", 123: "ntp", 139: "netbios-ssn", 143: "imap",
    389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission",
    631: "ipp", 993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle",
    2049: "nfs", 2375: "docker", 2376: "docker", 3000: "http", 3306: "mysql",
    3389: "ms-wbt-server", 5432: "postgresql", 5601: "http", 5672: "amqp",
    5900: "vnc", 6379: "redis", 6443: "https", 8000: "http", 8080: "http",
    8443: "https", 8500: "http", 9000: "http", 9090: "http", 9200: "elasticsearch",
    9300: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _load_paramiko():
    try:
        import paramiko  # noqa: PLC0415 - optional dependency at scan time

        return paramiko
    except Exception:
        return None


# --------------------------------------------------------------------- parsing

def parse_os_release(text: str) -> dict[str, str]:
    """Parse ``/etc/os-release`` (or ``lsb-release``) key=value lines."""
    fields: dict[str, str] = {}
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and value:
            fields[key] = value
    os_id = (fields.get("ID") or "").strip().lower()
    return {
        "id": os_id,
        "name": fields.get("NAME") or fields.get("PRETTY_NAME") or os_id,
        "pretty_name": fields.get("PRETTY_NAME") or fields.get("NAME") or os_id,
        "version": fields.get("VERSION_ID") or fields.get("VERSION") or "",
        "version_codename": fields.get("VERSION_CODENAME") or "",
    }


def parse_uname(text: str) -> dict[str, str]:
    """Return ``{sysname, nodename, release, version, machine}`` from ``uname -a``."""
    parts = str(text or "").split()
    keys = ("sysname", "nodename", "release", "version", "machine")
    return {key: (parts[idx] if idx < len(parts) else "") for idx, key in enumerate(keys)}


def parse_packages(text: str, manager: str = "dpkg") -> list[dict[str, str]]:
    """Parse dpkg/rpm/apk output into ``[{name, version}]`` (bounded, de-duped)."""
    packages: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.lower().startswith(("warning", "error", "dpkg-query")):
            continue
        name = version = ""
        if "\t" in line:
            name, version = line.split("\t", 1)
        elif manager == "apk":
            token = line.split()[0]
            match = re.match(r"^(.+?)-(\d[^\s]*(?:-[^\s]+)*)$", token)
            if match:
                name, version = match.group(1), match.group(2)
        else:
            parts = line.split(None, 1)
            if len(parts) == 2:
                name, version = parts
        name = name.strip()
        version = version.strip().split()[0] if version.strip() else ""
        # dpkg appends the architecture: "libssl3:amd64" -> "libssl3".
        if ":" in name and manager == "dpkg":
            name = name.split(":", 1)[0]
        if not name or not version:
            continue
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        packages.append({"name": name[:200], "version": version[:120]})
        if len(packages) >= MAX_PACKAGES:
            break
    return packages


def parse_listeners(text: str) -> list[dict[str, Any]]:
    """Parse ``ss -lnt``/``netstat -lnt`` into listening socket records."""
    listeners: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for line in str(text or "").splitlines():
        fields = line.split()
        if not fields:
            continue
        lowered = [field.lower() for field in fields]
        if "listen" not in lowered and not line.strip().startswith(("tcp", "udp")):
            continue
        if not line.strip().startswith(("tcp", "udp")) and "listen" in lowered:
            # ss: State Recv-Q Send-Q Local:Port Peer:Port
            local = fields[3] if len(fields) > 3 else ""
        else:
            # netstat: Proto Recv-Q Send-Q Local Foreign State
            local = fields[3] if len(fields) > 3 else ""
        port = _port_from_local(local)
        protocol = "udp" if line.strip().lower().startswith("udp") else "tcp"
        if not port or (port, protocol) in seen:
            continue
        seen.add((port, protocol))
        identity = normalize_service(_COMMON_PORTS.get(port, ""), "", "", [])
        listeners.append({"port": port, "protocol": protocol,
                          "service": identity["service"],
                          "service_raw": identity["service_raw"],
                          "product": "", "product_key": "", "version": "",
                          "identity_confidence": identity["identity_confidence"],
                          "banner": "", "cpe": [], "state": "open"})
        if len(listeners) >= 500:
            break
    return listeners


def _port_from_local(local: str) -> int:
    text = str(local or "").strip()
    if not text:
        return 0
    if text.startswith("["):
        match = re.search(r"\]:(\d+)$", text)
        if match:
            return int(match.group(1))
    if ":" in text:
        text = text.rsplit(":", 1)[1]
    try:
        port = int(text)
    except ValueError:
        return 0
    return port if 0 < port <= 65535 else 0


def select_packages_for_osv(packages: list[dict[str, str]],
                            limit: int = MAX_OSV_QUERIES) -> list[dict[str, str]]:
    """Prioritise server software, then fill with the first remaining packages."""
    chosen: list[dict[str, str]] = []
    seen: set[str] = set()
    for pattern in _PRIORITY_PACKAGES:
        regex = re.compile(pattern, re.I)
        for package in packages:
            name = package["name"]
            if name.lower() in seen or not regex.search(name):
                continue
            seen.add(name.lower())
            chosen.append(package)
            if len(chosen) >= limit:
                return chosen
    for package in packages:
        if package["name"].lower() in seen:
            continue
        seen.add(package["name"].lower())
        chosen.append(package)
        if len(chosen) >= limit:
            break
    return chosen


# ------------------------------------------------------------------ credentials

def _resolve_credential(ctx: ToolContext) -> dict | None:
    """Credential from the pipeline injection, the credentials module or options."""
    from .base import pick_credential

    picked = pick_credential(ctx, "ssh")
    if picked:
        return dict(picked)
    injected = ctx.options.get("_credential")
    if isinstance(injected, dict) and injected.get("username") and injected.get("secret"):
        return dict(injected)
    credential_id = ctx.opt("credential_id") or ctx.opt("ssh_credential_id")
    if credential_id:
        try:
            from .. import credentials as credential_module

            for name in ("load_for_use", "resolve_for_scan", "get_secret", "load"):
                loader = getattr(credential_module, name, None)
                if callable(loader):
                    try:
                        record = loader(credential_id)
                    except TypeError:
                        record = loader(ctx.project_id, credential_id)
                    if isinstance(record, dict) and record.get("username"):
                        return record
        except Exception:
            return None
    username = ctx.opt("ssh_username") or ctx.opt("username")
    secret = ctx.opt("ssh_password") or ctx.opt("ssh_secret") or ctx.opt("ssh_key")
    if username and secret:
        return {"username": username, "secret": secret,
                "auth_type": ctx.opt("ssh_auth_type", "password"),
                "passphrase": ctx.opt("ssh_passphrase", ""),
                "target": ctx.opt("ssh_target", ""), "port": ctx.opt("ssh_port", 22)}
    return None


def _load_private_key(paramiko_module: Any, secret: str, passphrase: str | None):
    last_error: Exception | None = None
    for key_class in ("Ed25519Key", "RSAKey", "ECDSAKey", "DSSKey"):
        key_type = getattr(paramiko_module, key_class, None)
        if key_type is None:
            continue
        try:
            return key_type.from_private_key(io.StringIO(secret), password=passphrase or None)
        except Exception as exc:  # wrong key type or bad passphrase: try next
            last_error = exc
    if last_error is not None:
        raise last_error
    raise ValueError("no usable paramiko key type")


def _redact(text: str, secret: str, passphrase: str = "") -> str:
    out = str(text or "")
    for value in (secret, passphrase):
        if value:
            out = out.replace(value, "***")
    return out


# ---------------------------------------------------------------------- reading

def _read_capped(stream: Any, budget: int) -> str:
    chunks: list[str] = []
    size = 0
    try:
        while size < budget:
            chunk = stream.read(min(65536, budget - size))
            if not chunk:
                break
            if isinstance(chunk, bytes):
                chunk = chunk.decode("utf-8", "replace")
            chunks.append(chunk)
            size += len(chunk)
    except Exception:
        pass
    return "".join(chunks)


def _exec(client: Any, command: str, budget: int = MAX_OUTPUT) -> tuple[int, str]:
    """Run one read-only command; returns ``(exit_status, combined_output)``."""
    stdin, stdout, stderr = client.exec_command(command, timeout=COMMAND_TIMEOUT)
    try:
        stdin.close()
    except Exception:
        pass
    output = _read_capped(stdout, max(0, min(budget, MAX_OUTPUT)))
    errors = _read_capped(stderr, max(0, min(budget // 4, MAX_OUTPUT // 4)))
    status = -1
    channel = getattr(stdout, "channel", None)
    if channel is not None:
        try:
            status = int(channel.recv_exit_status())
        except Exception:
            status = -1
    if errors.strip() and not output.strip():
        output = errors
    return status, output


# ------------------------------------------------------------------- enrichment

def _query_osv(packages: list[dict[str, str]], os_id: str, os_version: str,
               limitations: list[str]) -> tuple[list[dict], int, int]:
    """Return ``(results, queries, failures)`` for the selected packages."""
    ecosystem = osv.ecosystem_for(os_id, os_version)
    if not ecosystem:
        limitations.append(f"OSV ecosystem not mapped for OS '{os_id or 'unknown'}'")
        return [], 0, 0
    selected = select_packages_for_osv(packages)
    results: list[dict] = []
    failures = 0
    reasons: list[str] = []
    for package in selected:
        detail = osv.query_package_detailed(package["name"], package["version"], ecosystem)
        if detail.get("reason"):
            failures += 1
            if len(reasons) < 3 and detail["reason"] not in reasons:
                reasons.append(str(detail["reason"]))
        for vuln in detail.get("vulns") or []:
            results.append({**vuln, "installed_package": package["name"],
                            "installed_version": package["version"]})
    limitations.extend(reasons)
    return results, len(selected), failures


def _severity_of(vuln: dict) -> str:
    score = vuln.get("cvss")
    if score is not None:
        return osv.severity_from_score(float(score))
    label = str(vuln.get("severity") or "").lower()
    return label if label in {"critical", "high", "medium", "low"} else "medium"


def _vuln_refs(vuln: dict) -> list[str]:
    refs: list[str] = []
    osv_id = str(vuln.get("id") or "")
    if osv_id:
        refs.append(f"https://osv.dev/vulnerability/{osv_id}")
    cve = str(vuln.get("cve") or "")
    if cve:
        refs.append(f"https://nvd.nist.gov/vuln/detail/{cve}")
    refs.extend(vuln.get("refs") or [])
    return refs[:10]


# ----------------------------------------------------------------------- adapter

@register
class SshInventoryTool(BaseTool):
    name = "ssh_inventory"
    label = "Credentialed SSH"
    phase = "enumeration"
    description = ("Read-only authenticated package/os inventory over SSH with OSV.dev "
                   "CVE correlation and lifecycle checks. Requires a stored credential.")
    binary = "paramiko"
    intrusive = False
    default_options = {
        "credential_id": "",
        "timeout": 900,
    }

    # ---------------------------------------------------------------- preflight
    def preflight(self, executor: Any = None, options: dict | None = None
                  ) -> tuple[bool, str]:
        paramiko_module = _load_paramiko()
        if paramiko_module is None:
            return False, "paramiko is not installed"
        version = getattr(paramiko_module, "__version__", "")
        detail = f"paramiko {version}".strip()
        if options is not None:
            credential = options.get("_credential")
            configured = (bool(options.get("credential_id"))
                          or (isinstance(credential, dict)
                              and credential.get("username") and credential.get("secret")))
            if not configured:
                return False, "no credential configured"
        return True, detail

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        summary: dict[str, Any] = {
            "authenticated": False, "host": "", "os": {}, "packages": 0,
            "osv_queries": 0, "findings": 0, "missing_patches": 0, "eol": 0,
            "duration_s": 0.0, "limitations": [], "services": 0, "assets": [],
        }
        limitations: list[str] = summary["limitations"]
        credential = _resolve_credential(ctx)
        if not credential:
            summary["skipped"] = "no credential configured"
            limitations.append("no SSH credential configured for this project")
            summary["duration_s"] = round(time.monotonic() - started, 2)
            ctx.log("ssh_inventory: no credential configured; skipping")
            return ToolOutcome(ok=True, summary=summary)

        paramiko_module = _load_paramiko()
        if paramiko_module is None:
            summary["duration_s"] = round(time.monotonic() - started, 2)
            return ToolOutcome(ok=False, error="paramiko is not installed",
                               summary=summary)

        username = str(credential.get("username") or "").strip()
        secret = str(credential.get("secret") or "")
        passphrase = str(credential.get("passphrase") or "")
        auth_type = str(credential.get("auth_type") or "password").strip().lower()
        target = str(credential.get("target") or "").strip()
        if not target or target.lower() not in {t.host.lower() for t in ctx.targets}:
            return ToolOutcome(ok=False, error="SSH credential must match an explicit scan target",
                               summary=summary)
        try:
            port = int(credential.get("port") or 22)
        except (TypeError, ValueError):
            port = 22
        if not username or not secret or not target:
            summary["duration_s"] = round(time.monotonic() - started, 2)
            return ToolOutcome(ok=False, error="credential is incomplete "
                                               "(username, secret and target are required)",
                               summary=summary)
        summary["host"] = target
        summary["port"] = port

        client = None
        try:
            client = paramiko_module.SSHClient()
            client.load_system_host_keys()
            client.set_missing_host_key_policy(paramiko_module.RejectPolicy())
            kwargs: dict[str, Any] = {
                "hostname": target, "port": port, "username": username,
                "timeout": CONNECT_TIMEOUT, "banner_timeout": BANNER_TIMEOUT,
                "auth_timeout": AUTH_TIMEOUT, "allow_agent": False,
                "look_for_keys": False,
            }
            if auth_type == "key":
                kwargs["pkey"] = _load_private_key(paramiko_module, secret, passphrase)
            else:
                kwargs["password"] = secret
            ctx.log(f"ssh_inventory: connecting to {target}:{port} as {username} "
                    f"({auth_type} auth, read-only)")
            client.connect(**kwargs)
            summary["authenticated"] = True

            outputs: dict[str, str] = {}
            budget = MAX_OUTPUT
            for key in ("uname", "os_release", "hostname", "id", "listeners"):
                try:
                    status, output = _exec(client, COMMANDS[key], budget)
                except Exception as exc:
                    limitations.append(f"{key}: {type(exc).__name__}")
                    continue
                budget = max(0, budget - len(output))
                outputs[key] = output
                if key == "os_release" and not output.strip():
                    limitations.append("/etc/os-release is not readable")
                if key == "listeners" and (status != 0 or not output.strip()):
                    try:
                        _status, fallback = _exec(client, COMMANDS["listeners_fallback"],
                                                  budget)
                        if fallback.strip():
                            budget = max(0, budget - len(fallback))
                            outputs[key] = fallback
                    except Exception as exc:
                        limitations.append(f"netstat fallback: {type(exc).__name__}")
            uname = parse_uname(outputs.get("uname", ""))
            os_info = parse_os_release(outputs.get("os_release", ""))
            os_id = os_info["id"]
            os_name = os_info["name"] or uname.get("sysname") or ""
            os_version = os_info["version"]
            hostname = (outputs.get("hostname", "").strip().splitlines() or [""])[0].strip()
            summary["os"] = {"id": os_id, "name": os_name,
                             "version": os_version, "kernel": uname.get("release", ""),
                             "hostname": hostname}
            if not os_id and not os_name:
                limitations.append("could not read /etc/os-release; OS detection limited "
                                   "(Windows credentialed scans are out of scope)")

            manager = _PACKAGE_MANAGER.get(os_id, "")
            packages: list[dict[str, str]] = []
            attempts = [manager] if manager else ["dpkg", "rpm", "apk"]
            for candidate in attempts:
                if candidate not in {"dpkg", "rpm", "apk"}:
                    continue
                try:
                    _status, output = _exec(client, COMMANDS[f"packages_{candidate}"],
                                            budget)
                except Exception as exc:
                    limitations.append(f"{candidate} inventory: {type(exc).__name__}")
                    continue
                budget = max(0, budget - len(output))
                packages = parse_packages(output, candidate)
                if packages:
                    break
            if not packages:
                limitations.append("no package inventory could be collected")
            # Preserve the existing bounded observation without exposing it in step logs.
            if packages and _status == 0:
                ctx.shared.setdefault("software_snapshots", {})[target.lower()] = {
                    "product": os_id or os_name or "unknown", "release": os_version or "unknown",
                    "packages": packages,
                }
            summary["packages"] = len(packages)
            if len(packages) >= MAX_PACKAGES:
                limitations.append("Package inventory reached its collection limit")
            if budget <= 0:
                limitations.append(f"command output capped at {MAX_OUTPUT} bytes")
            ctx.log(f"ssh_inventory: {len(packages)} package(s) inventoried on {target}")

            listeners = parse_listeners(outputs.get("listeners", ""))
            summary["services"] = len(listeners)
            summary["assets"] = [{
                "host": target,
                "ip": target if _is_ip(target) else "",
                "hostname": hostname or "",
                "os_family": os_id, "os_name": os_name, "os_version": os_version,
                "os_accuracy": 100 if os_info else 0,
                "services": listeners,
            }]
            _publish_asset(ctx, summary["assets"][0])
            summary["username"] = username

            findings: list[dict[str, Any]] = []
            results, queries, failures = _query_osv(packages, os_id, os_version,
                                                   limitations)
            summary["osv_queries"] = queries
            summary["osv_failures"] = failures
            findings.extend(self._patch_findings(results, target, username, limitations))
            findings.extend(self._eol_findings(target, os_info, os_id))
            findings = findings[:MAX_FINDINGS]
            summary["missing_patches"] = sum(1 for f in findings
                                             if f.get("patch_status") == "available")
            summary["eol"] = sum(1 for f in findings if f.get("eol"))
            summary["findings"] = len(findings)
            summary["duration_s"] = round(time.monotonic() - started, 2)
            incomplete = (not packages or _status != 0 or len(packages) >= MAX_PACKAGES
                          or budget <= 0 or failures > 0)
            return ToolOutcome(findings=findings, summary=summary,
                               status="partial" if incomplete else "completed")
        except Exception as exc:  # noqa: BLE001 - never leak the secret in errors
            summary["duration_s"] = round(time.monotonic() - started, 2)
            message = _redact(f"{type(exc).__name__}: {exc}", secret, passphrase)[:400]
            ctx.log(f"ssh_inventory: connection failed ({type(exc).__name__})")
            return ToolOutcome(ok=False, error=f"ssh inventory failed: {message}",
                               summary=summary)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

    # ------------------------------------------------------------------ findings
    def _patch_findings(self, results: list[dict], host: str, username: str,
                        limitations: list[str]) -> list[dict]:
        out: list[dict] = []
        seen: set[tuple[str, str]] = set()
        skipped = 0
        patch_cap = MAX_FINDINGS - MAX_EOL_FINDINGS
        for vuln in results:
            if len(out) >= patch_cap:
                skipped += 1
                continue
            identifier = str(vuln.get("cve") or vuln.get("id") or "").strip()
            package = str(vuln.get("installed_package") or "")
            version = str(vuln.get("installed_version") or "")
            if not identifier or not package:
                continue
            key = (identifier.upper(), package.lower())
            if key in seen:
                continue
            seen.add(key)
            fixed = str(vuln.get("fixed_version") or "")
            score = vuln.get("cvss")
            evidence = "\n".join(line for line in [
                f"Host: {host} (authenticated SSH as {username}, read-only inventory)",
                f"Installed package: {package} {version}",
                f"OSV advisory: {vuln.get('id')}"
                + (f" (aliases: {', '.join(vuln.get('aliases') or [])})"
                   if vuln.get("aliases") else ""),
                f"Fixed version: {fixed}" if fixed else "Fixed version: not published",
                f"CVSS: {score}" + (f" ({vuln.get('vector')})" if vuln.get("vector") else "")
                if score is not None else "",
                f"Summary: {vuln.get('summary')}" if vuln.get("summary") else "",
                "Method: authenticated read-only inventory; no sudo and no writes.",
            ] if line)
            out.append(self._finding(
                name=f"Missing patch: {package} {version} ({identifier})"[:300],
                severity=_severity_of(vuln), target=host, host=host,
                cve=str(vuln.get("cve") or ""), cvss=score,
                vector=str(vuln.get("vector") or ""), fixed=fixed,
                evidence=evidence,
                description=(f"{package} {version} on {host} is affected by {identifier}"
                             + (f" and fixed in {fixed}" if fixed else "")
                             + ". Correlation from the installed package version "
                               "reported by the package manager and the OSV.dev advisory "
                               "database; no exploitation was attempted."),
                remediation=(f"Upgrade {package} to {fixed} or later" if fixed
                             else f"Apply the vendor update for {package}"),
                refs=_vuln_refs(vuln),
                fingerprint=f"ssh_inventory:{host}:{package}:{identifier}"[:120],
            ))
        if skipped:
            limitations.append(f"{skipped} additional package CVE(s) not reported "
                               f"(cap {patch_cap})")
        return out

    def _eol_findings(self, host: str, os_info: dict, os_id: str) -> list[dict]:
        record = eol.lookup(os_info.get("name") or os_id, os_info.get("version"),
                            os_family=os_id)
        if not record:
            return []
        if not _past_eol(record.get("eol_date")):
            return []
        version = record.get("version") or os_info.get("version") or ""
        name = f"End-of-life software: {record['product']} {version}".strip()
        evidence = "\n".join([
            f"Host: {host} (authenticated read-only inventory)",
            f"Detected: {os_info.get('name')} {os_info.get('version')} "
            f"(ID={os_id or 'unknown'}, kernel {os_info.get('kernel') or 'n/a'})",
            f"Vendor support ended: {record.get('eol_date')}",
            f"Latest supported release in this branch: {record.get('latest') or 'n/a'}",
            f"Source: {record.get('source')}",
        ])
        return [self._finding(
            name=name[:300], severity="medium", target=host, host=host,
            evidence=evidence,
            description=(f"{record['product']} {version} is past its vendor support "
                         "window; security fixes are no longer published for this "
                         "branch, so new vulnerabilities will remain unpatched."),
            remediation=("Plan an upgrade to a supported release; until then isolate "
                         "the host and apply compensating controls."),
            refs=[record.get("source") or "https://endoflife.date/"],
            fingerprint=f"ssh_inventory:eol:{host}:{record['product']}:{version}"[:120],
            eol=1, confidence="confirmed",
        )]

    @staticmethod
    def _finding(*, name: str, severity: str, target: str, host: str, cve: str = "",
                 cvss: Any = None, vector: str = "", fixed: str = "",
                 evidence: str = "", description: str = "", remediation: str = "",
                 refs: list[str] | None = None, fingerprint: str = "",
                 eol: int = 0, confidence: str = "confirmed") -> dict:
        finding = make_finding(
            name=name, severity=severity, target=target, host=host,
            tool="ssh_inventory", phase="enumeration", cve=cve,
            cvss=_float(cvss), description=description, evidence=evidence[:2000],
            remediation=remediation, refs=refs, fingerprint=fingerprint,
            confidence=confidence,
        )
        finding["cvss_vector"] = vector
        finding["fixed_version"] = fixed[:120]
        finding["eol"] = bool(eol)
        finding["patch_status"] = "available" if fixed else ("eol" if eol else "")
        return finding


def _float(value: Any) -> float | None:
    try:
        return max(0.0, min(10.0, float(value)))
    except (TypeError, ValueError):
        return None


def _is_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def _past_eol(value: Any) -> bool:
    try:
        return date.fromisoformat(str(value)) <= date.today()
    except (TypeError, ValueError):
        return False


def _publish_asset(ctx: ToolContext, asset: dict) -> None:
    assets = ctx.shared.setdefault("assets", [])
    if not isinstance(assets, list):
        ctx.shared["assets"] = assets = []
    if not any(isinstance(item, dict) and item.get("host") == asset.get("host")
               for item in assets):
        assets.append(asset)
