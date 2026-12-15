"""Nmap adapter: host discovery, service/OS fingerprinting and NSE correlation.

The XML report is produced on stdout (``-oX -``); because the executor merges
stderr into stdout, the XML document is sliced out of the combined stream
before parsing. Every open port is recorded in ``ctx.shared["services"]`` and
candidate web URLs are offered to later enumeration tools.

Detection rules (CONTRACT-v3):

* only services that are risky by nature become findings; "a web server answers
  on a non-standard port" is discovery context and stays in the port table;
* ``scripts`` (default ``vulners`` for standard/deep profiles) runs NSE scripts
  and ``<script id="vulners">`` tables parse into ``likely`` CVE findings with
  CVSS, vector and fixed version when the feed provides them;
* any other NSE script that prints a CVE or ``VULNERABLE`` becomes a bounded
  ``likely`` finding unless vulners already covered the same host/port/CVE;
* curated EOL data (``app/core/eol.py``) flags end-of-life OS/service versions;
* ``summary["assets"]`` carries structured inventory for ``app/core/assets.py``.

A nmap crash, timeout, missing NSE script or unparsable host never aborts the
rest of the scan: the adapter degrades to an error/partial summary.
"""
from __future__ import annotations

import ipaddress
import re
import time
import xml.etree.ElementTree as ET
from datetime import date
from typing import Any, Sequence

from ... import config
from .. import eol
from ..executor import ExecResult
from ..service_identity import normalize_service
from .base import BaseTool, ToolContext, ToolOutcome, make_finding, quote, target_hosts
from .registry import register

MAX_FINDINGS = 250
MAX_PORT_ROWS = 2000
# Shared discovery state is read by every later tool in the scan, so it must be
# bounded independently of the per-finding caps (a /16 with open ports otherwise
# grows this without limit).
MAX_SHARED_SERVICES = 5000
MAX_SHARED_URLS = 2000
MAX_SHARED_ASSETS = 500
MAX_VULNERS_FINDINGS = 50
MAX_OTHER_SCRIPT_FINDINGS = 30
MAX_EOL_FINDINGS = 20
MAX_SCRIPT_OUTPUT = 4000
MAX_OTHER_SCRIPT_OUTPUT = 2000
SAFE_NETWORK_SCRIPTS = (
    "vulners,ssl-enum-ciphers,ssh2-enum-algos,smb2-security-mode,"
    "smb-protocols,dns-recursion,ftp-anon,http-methods,snmp-info,"
    "ssl-poodle,ssl-ccs-injection,ssl-dh-params,rdp-enum-encryption,"
    "mongodb-info,redis-info,http-security-headers"
)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_SCORE_RE = re.compile(r"\b(\d{1,2}(?:\.\d)?)\b")
_VECTOR_RE = re.compile(r"CVSS:3\.[01]/[A-Z0-9:/]+", re.I)

try:  # targets.py is owned by the lead; keep working even if its import breaks
    from ..targets import build_urls as _shared_build_urls
except Exception:  # pragma: no cover - defensive
    _shared_build_urls = None


# service name fragment -> (severity, label, why it matters)
_SENSITIVE_SERVICES: list[tuple[str, str, str, str]] = [
    ("telnet", "high", "Telnet service exposed",
     "Telnet transmits credentials and session data in cleartext."),
    ("ftp", "medium", "FTP service exposed",
     "FTP often allows anonymous access and always sends credentials in cleartext."),
    ("smtp", "medium", "SMTP service exposed",
     "An exposed mail service may permit user enumeration or relaying if misconfigured."),
    ("netbios-ssn", "medium", "NetBIOS/SMB service exposed",
     "Legacy SMB/NetBIOS exposure increases the attack surface for relay and host enumeration."),
    ("microsoft-ds", "medium", "SMB service exposed",
     "SMB should not be reachable from untrusted networks; check signing and guest access."),
    ("ms-wbt-server", "medium", "Remote Desktop service exposed",
     "RDP exposed to the network is a common credential-stuffing and ransomware entry point."),
    ("rdp", "medium", "Remote Desktop service exposed",
     "RDP exposed to the network is a common credential-stuffing and ransomware entry point."),
    ("vnc", "high", "VNC service exposed",
     "VNC frequently runs without authentication or with weak shared passwords."),
    ("redis", "high", "Redis service exposed",
     "Redis is commonly unauthenticated and allows arbitrary command execution."),
    ("mongodb", "high", "MongoDB service exposed",
     "MongoDB may be reachable without authentication and expose all data."),
    ("elasticsearch", "high", "Elasticsearch service exposed",
     "Elasticsearch clusters are frequently unauthenticated."),
    ("memcached", "high", "Memcached service exposed",
     "Memcached has no authentication and is abused for data leaks and amplification."),
    ("docker", "high", "Docker API exposed",
     "An exposed Docker API grants full control of the host."),
    ("kubernetes", "high", "Kubernetes API exposed",
     "An exposed Kubernetes API can allow cluster takeover."),
    ("mysql", "medium", "MySQL service exposed",
     "Database services should be reachable only from trusted application networks."),
    ("ms-sql-s", "medium", "Microsoft SQL Server exposed",
     "Database services should be reachable only from trusted application networks."),
    ("postgresql", "medium", "PostgreSQL service exposed",
     "Database services should be reachable only from trusted application networks."),
    ("ldap", "medium", "LDAP service exposed",
     "Directory services leak account metadata and may allow anonymous binds."),
    ("snmp", "medium", "SNMP service exposed",
     "SNMP is often left on default community strings."),
]


def _exec(ctx: ToolContext, args: Sequence[str], timeout: int,
          on_line=None) -> ExecResult:
    """Run nmap through the executor (argv must include the binary)."""
    argv = [ctx.binary or "nmap", *args]
    ctx.log("$ " + " ".join(quote(a) for a in argv))
    return ctx.run(argv, timeout=timeout, on_line=on_line)


def _extract_xml(text: str) -> str:
    """Return the ``<nmaprun>`` document from a possibly polluted stream."""
    start = text.find("<nmaprun")
    end = text.rfind("</nmaprun>")
    if start >= 0 and end > start:
        return text[start:end + len("</nmaprun>")]
    return ""


def _local_build_urls(host: str, ports: list[dict[str, Any]],
                      default_scheme: str | None = None) -> list[str]:
    """Minimal mirror of targets.build_urls used if that module is unavailable."""
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    urls: list[str] = []
    for p in ports:
        port = p.get("port")
        svc = str(p.get("service") or "").lower()
        if not port:
            continue
        if "https" in svc or "ssl/http" in svc or port in {443, 8443}:
            urls.append(f"https://{host_fmt}:{port}/")
        elif "http" in svc or port in {80, 8080, 8000, 8888}:
            urls.append(f"http://{host_fmt}:{port}/")
    if not urls and default_scheme:
        urls.append(f"{default_scheme}://{host_fmt}/")
    return urls


def _build_urls(host: str, ports: list[dict[str, Any]]) -> list[str]:
    """Candidate URLs from nmap port records, including non-standard web ports."""
    urls: list[str] = []
    if _shared_build_urls is not None:
        try:
            urls.extend(_shared_build_urls(host, ports))
        except Exception:
            pass
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    for p in ports:
        port = p.get("port")
        svc = str(p.get("service") or "").lower()
        if not port or "http" not in svc:
            continue
        if "https" in svc or "ssl/http" in svc or port in {443, 8443}:
            urls.append(f"https://{host_fmt}:{port}/")
        else:
            urls.append(f"http://{host_fmt}:{port}/")
    out: list[str] = []
    for url in urls:
        if url not in out:
            out.append(url)
    return out


def _classify_port(port: dict[str, Any]) -> tuple[str, str, str] | None:
    """Return (severity, label, description) for an exposed service, if notable."""
    svc = str(port.get("service") or "").lower()
    product = str(port.get("product") or "").lower()
    version = str(port.get("version") or "")
    if "http" in svc:
        # A web server on any port is discovery context, never a finding: the
        # content has to be assessed (ffuf/nikto/nuclei), not the port number.
        return None
    for fragment, severity, label, why in _SENSITIVE_SERVICES:
        if fragment in svc or fragment in product:
            detail = f"{label} (port {port.get('port')}/{port.get('protocol', 'tcp')}"
            if version:
                detail += f", {product} {version}".rstrip()
            detail += f"). {why}"
            return (severity, label, detail)
    return None


# ------------------------------------------------------------------ XML parsing

def _parse_os(host_element: Any) -> dict[str, Any]:
    """Parse ``<os>`` matches: best accuracy plus every match for inventory."""
    matches: list[dict[str, Any]] = []
    for osmatch in host_element.findall("os/osmatch"):
        name = (osmatch.get("name") or "").strip()
        if not name:
            continue
        try:
            accuracy = int(osmatch.get("accuracy") or 0)
        except (TypeError, ValueError):
            accuracy = 0
        family = version = vendor = ""
        cpes: list[str] = []
        for osclass in osmatch.findall("osclass"):
            family = family or (osclass.get("osfamily") or "")
            version = version or (osclass.get("osgen") or "")
            vendor = vendor or (osclass.get("vendor") or "")
            for cpe in osclass.findall("cpe"):
                if cpe.text:
                    cpes.append(cpe.text.strip())
        matches.append({"name": name, "accuracy": accuracy, "family": family,
                        "version": version, "vendor": vendor, "cpe": cpes})
    if not matches:
        return {}
    best = max(matches, key=lambda item: item["accuracy"])
    return {
        "family": best["family"], "name": best["name"], "version": best["version"],
        "accuracy": best["accuracy"], "vendor": best["vendor"],
        "matches": matches[:10],
    }


def _parse_script_element(script: Any) -> dict[str, Any]:
    tables: list[dict[str, Any]] = []
    for table in script.iter("table"):
        elems = {(elem.get("key") or ""): (elem.text or "").strip()
                 for elem in table.findall("elem")}
        if elems or table.get("key"):
            tables.append({"key": table.get("key", ""), "elems": elems})
    return {
        "id": script.get("id", ""),
        "output": (script.get("output") or "")[:MAX_SCRIPT_OUTPUT],
        "tables": tables,
    }


def _parse_scripts(port_element: Any) -> list[dict[str, Any]]:
    """Flatten NSE ``<script>`` elements (id, output and key/elem tables)."""
    return [_parse_script_element(script) for script in port_element.findall("script")]


def _parse_hosts(xml_text: str, aliases: dict[str, str]) -> list[dict[str, Any]]:
    """Parse nmap XML into host records with OS, ports and NSE results."""
    root = ET.fromstring(xml_text)
    hosts: list[dict[str, Any]] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") not in {None, "up"}:
            continue
        addresses = [a.get("addr", "") for a in host.findall("address")
                     if a.get("addrtype") in {"ipv4", "ipv6"} and a.get("addr")]
        ip = addresses[0] if addresses else ""
        hostnames = [h.get("name", "") for h in host.findall("hostnames/hostname")
                     if h.get("name")]
        display = ""
        for name in hostnames:
            if name.lower() in aliases:
                display = aliases[name.lower()]
                break
        if not display and hostnames:
            display = hostnames[0]
        if not display:
            display = aliases.get(ip.lower(), ip)
        os_info = _parse_os(host)
        host_scripts = [_parse_script_element(script)
                        for script in host.findall("hostscript/script")]
        ports: list[dict[str, Any]] = []
        for p in host.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                port_id = int(p.get("portid", "0") or 0)
            except (TypeError, ValueError):
                continue
            if not 1 <= port_id <= 65535:
                continue
            svc = p.find("service")
            service = (svc.get("name") if svc is not None else "") or "unknown"
            product = (svc.get("product") if svc is not None else "") or ""
            version = (svc.get("version") if svc is not None else "") or ""
            extrainfo = (svc.get("extrainfo") if svc is not None else "") or ""
            cpe = [c.text or "" for c in (svc.findall("cpe") if svc is not None else [])]
            banner = " ".join(part for part in (product, version, extrainfo) if part)
            identity = normalize_service(service, product, version, cpe, banner)
            ports.append({
                "port": port_id,
                "protocol": p.get("protocol", "tcp"),
                "service": identity["service"],
                "service_raw": identity["service_raw"],
                "product": product,
                "product_key": identity["product_key"],
                "version": version,
                "extrainfo": extrainfo,
                "banner": banner[:300],
                "cpe": cpe,
                "identity_confidence": identity["identity_confidence"],
                "scripts": _parse_scripts(p),
            })
        # Preserve the caller/PTR-facing host for compatibility while retaining
        # the scanned IP explicitly for identity and asset correlation.
        hosts.append({"host": display or ip, "display_host": display, "address": ip,
                      "identity": ip or display, "hostnames": hostnames,
                      "os": os_info, "ports": ports, "host_scripts": host_scripts,
                      "status": (status.get("state") if status is not None else "up")})
    return hosts


def _asset_record(record: dict[str, Any]) -> dict[str, Any]:
    """Structured inventory record consumed by ``app/core/assets.py``."""
    os_info = record.get("os") or {}
    services = [{
        "port": int(p["port"]), "protocol": p.get("protocol", "tcp"),
        "service": p.get("service", ""), "product": p.get("product", ""),
        "version": p.get("version", ""), "banner": p.get("banner", ""),
        "cpe": p.get("cpe") or [], "state": "open",
    } for p in record.get("ports") or []]
    return {
        "host": record.get("host") or record.get("address") or "",
        "ip": record.get("address") or "",
        "hostname": (record.get("hostnames") or [""])[0],
        "os_family": os_info.get("family", ""),
        "os_name": os_info.get("name", ""),
        "os_version": os_info.get("version", ""),
        "os_accuracy": int(os_info.get("accuracy") or 0),
        "services": services,
    }


# ------------------------------------------------------------------ CVE / NSE

def _float(value: Any) -> float | None:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return max(0.0, min(10.0, number))


def _severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _script_text(script: dict[str, Any]) -> str:
    tables = script.get("tables") or []
    blob = " ".join(
        [str(script.get("id") or ""), str(script.get("output") or "")]
        + [f"{table.get('key', '')} "
           + " ".join(f"{k}={v}" for k, v in (table.get("elems") or {}).items())
           for table in tables])
    return " ".join(blob.split())


def _vulners_entries(port: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract CVE/CVSS/vector/fixed pairs from ``<script id="vulners">``."""
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(cve: str, score: float | None, line: str, *, vector: str = "",
            fixed: str = "", kind: str = "") -> None:
        cve = cve.upper()
        if not cve or cve in seen:
            return
        seen.add(cve)
        entries.append({"cve": cve, "cvss": score, "line": " ".join(line.split())[:300],
                        "vector": vector[:200], "fixed": fixed[:120], "type": kind})

    for script in port.get("scripts") or []:
        if "vulners" not in str(script.get("id") or "").lower():
            continue
        for table in script.get("tables") or []:
            elems = {str(k).lower(): str(v) for k, v in (table.get("elems") or {}).items()}
            blob = " ".join([str(table.get("key") or ""), *elems.values()])
            match = _CVE_RE.search(blob)
            if not match:
                continue
            score = None
            for name in ("cvss", "cvss3", "cvss2", "score", "cvss-score"):
                score = _float(elems.get(name))
                if score is not None:
                    break
            add(match.group(0), score, blob,
                vector=elems.get("cvss-vector") or elems.get("vector") or "",
                fixed=(elems.get("fixed") or elems.get("fixed_version")
                       or elems.get("fixedin") or ""),
                kind=elems.get("type") or "")
        for line in str(script.get("output") or "").splitlines():
            match = _CVE_RE.search(line)
            if not match:
                continue
            score_match = _SCORE_RE.search(line[match.end():])
            vector_match = _VECTOR_RE.search(line)
            add(match.group(0), _float(score_match.group(1)) if score_match else None,
                line, vector=vector_match.group(0) if vector_match else "")
    return entries


def _other_script_entries(record: dict[str, Any]) -> list[dict[str, Any]]:
    """CVE/VULNERABLE markers from NSE scripts other than vulners."""
    entries: list[dict[str, Any]] = []
    sources: list[tuple[int | None, dict[str, Any]]] = []
    for port in record.get("ports") or []:
        for script in port.get("scripts") or []:
            sources.append((int(port.get("port") or 0) or None, script))
    for script in record.get("host_scripts") or []:
        sources.append((None, script))
    for port, script in sources:
        script_id = str(script.get("id") or "")
        if not script_id or "vulners" in script_id.lower():
            continue
        text = _script_text(script)
        cves = sorted({match.upper() for match in _CVE_RE.findall(text)})
        vulnerable = "VULNERABLE" in text.upper()
        if not cves and not vulnerable:
            continue
        entries.append({
            "script_id": script_id, "port": port, "cves": cves[:10],
            "vulnerable": vulnerable,
            "output": str(script.get("output") or "")[:MAX_OTHER_SCRIPT_OUTPUT],
        })
        if len(entries) >= MAX_OTHER_SCRIPT_FINDINGS:
            break
    return entries


def _configuration_entries(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Conservative safe-script configuration findings.

    These rules only report explicit script evidence. They never send exploit
    payloads and do not treat service exposure alone as a vulnerability.
    """
    rules = (
        ("smb2-security-mode", ("message signing enabled but not required",
                                 "signing is not required"), "medium",
         "SMB message signing is not required"),
        ("smb-protocols", ("smbv1", "smb 1.0", "dialect: 1.0"), "high",
         "Legacy SMBv1 protocol is enabled"),
        ("dns-recursion", ("recursion appears to be enabled", "recursion enabled"),
         "medium", "DNS recursion is enabled"),
        ("ftp-anon", ("anonymous ftp login allowed", "anonymous access allowed"),
         "medium", "Anonymous FTP access is enabled"),
        ("ssl-enum-ciphers", ("null", "anonymous", "rc4", "3des", "export"),
         "medium", "Weak TLS cipher or unauthenticated cipher was reported"),
        ("ssh2-enum-algos", ("diffie-hellman-group1-sha1", "ssh-dss", "3des-cbc"),
         "medium", "Weak SSH algorithm was reported"),
        ("http-methods", ("potentially risky methods", "trace"), "low",
         "Potentially risky HTTP method is enabled"),
    )
    findings: list[dict[str, Any]] = []
    for port in record.get("ports") or []:
        for script in port.get("scripts") or []:
            script_id = str(script.get("id") or "").lower()
            text = _script_text(script).lower()
            for expected_id, markers, severity, label in rules:
                if expected_id not in script_id or not any(marker in text for marker in markers):
                    continue
                findings.append({
                    "host": str(record.get("host") or record.get("address") or ""),
                    "port": int(port.get("port") or 0) or None,
                    "protocol": port.get("protocol", "tcp"),
                    "service": port.get("service", ""), "script": script_id,
                    "severity": severity, "label": label,
                    "evidence": str(script.get("output") or text)[:MAX_OTHER_SCRIPT_OUTPUT],
                })
                break
    return findings


def _host_is_exposed(record: dict[str, Any]) -> bool:
    """Public IP => internet-exposed. Private/loopback => internal lab asset."""
    candidate = str(record.get("address") or record.get("host") or "").strip()
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        name = candidate.lower()
        return not (name in {"localhost", "localhost.localdomain"}
                    or name.endswith((".local", ".internal", ".lan", ".test")))
    return not (address.is_private or address.is_loopback or address.is_link_local
                or address.is_multicast or address.is_reserved)


def _eol_entries(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Curated EOL matches for detected OS and service versions."""
    entries: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for record in records:
        host = str(record.get("host") or record.get("address") or "")
        os_info = record.get("os") or {}
        candidates: list[tuple[str, str, str | None]] = []
        if os_info:
            candidates.append((os_info.get("name") or "", os_info.get("version") or "",
                               os_info.get("family") or None))
            # Generic kernel guesses ("Linux 4.15 - 5.8") carry no lifecycle
            # data, but a lower-accuracy distro guess ("Ubuntu 18.04") does.
            for match in os_info.get("matches") or []:
                candidates.append((match.get("name") or "", match.get("version") or "",
                                   match.get("family") or None))
        for port in record.get("ports") or []:
            candidates.append((port.get("product") or "", port.get("version") or "", None))
        for product, version, family in candidates:
            if not product:
                continue
            found = eol.lookup(product, version, os_family=family)
            if not found:
                continue
            try:
                eol_date = date.fromisoformat(str(found.get("eol_date")))
            except (TypeError, ValueError):
                continue
            if eol_date > date.today():
                continue
            key = (host, found["product"], found.get("version") or version)
            if key in seen:
                continue
            seen.add(key)
            entries.append({
                "host": host, "record": found, "requested_version": version,
                "product": product, "port": _port_for(record, product, version),
                "exposed": _host_is_exposed(record),
                "protocol": _protocol_for(record, product, version),
                "banner": _banner_for(record, product, version),
            })
            if len(entries) >= MAX_EOL_FINDINGS:
                return entries
    return entries


def _port_for(record: dict[str, Any], product: str, version: str) -> int | None:
    for port in record.get("ports") or []:
        if (port.get("product") or "") == product and (port.get("version") or "") == version:
            return int(port.get("port") or 0) or None
    os_info = record.get("os") or {}
    if os_info.get("name") == product:
        return None
    return None


def _protocol_for(record: dict[str, Any], product: str, version: str) -> str:
    for port in record.get("ports") or []:
        if (port.get("product") or "") == product and (port.get("version") or "") == version:
            return str(port.get("protocol") or "tcp")
    return ""


def _banner_for(record: dict[str, Any], product: str, version: str) -> str:
    for port in record.get("ports") or []:
        if (port.get("product") or "") == product and (port.get("version") or "") == version:
            return str(port.get("banner") or "")
    return " ".join(part for part in (product, version) if part)


def _truthy(value: Any) -> bool:
    """Accept booleans and the string forms a JSON UI may send."""
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _timing_value(value: Any) -> str:
    """Normalise ``-T`` timing: accepts 4, "4" or "T4" and clamps to 0-5."""
    text = str(value if value is not None else "4").strip()
    match = re.fullmatch(r"[Tt]?\s*([0-5])", text)
    if match:
        return match.group(1)
    try:
        number = int(float(text))
    except (TypeError, ValueError):
        return "4"
    return str(max(0, min(5, number)))


@register
class NmapTool(BaseTool):
    name = "nmap"
    label = "Nmap"
    phase = "discovery"
    description = ("Port, service and OS discovery. Maps exposed services, runs safe NSE "
                   "vulnerability scripts and feeds candidate web URLs to later tools.")
    binary = "nmap"
    intrusive = False
    default_options = {
        "ports": config.DEFAULT_PORTS,
        "udp_ports": "53,67,68,69,123,137,138,161,162,500,514,623,1434,1900,4500",
        "transport": "tcp",
        "top_ports": None,
        "pn": False,
        "timing": 4,
        "scripts": None,
        "os_detection": False,
        "script_timeout": 120,
        "max_hosts": config.MAX_HOSTS,
        "timeout": 600,
        "discovery": True,
        "discovery_timeout": 90,
        "discovery_probes": "pe,ps,pa,pu",
        "discovery_fallback": True,
        "min_rate": 0,
        "max_retries": 1,
        "version_intensity": 5,
        "host_timeout": 0,
    }

    # ------------------------------------------------------------------ command
    def _script_spec(self, ctx: ToolContext) -> tuple[str, bool]:
        """Resolve the NSE script list; returns ``(scripts, used_profile_default)``."""
        raw = ctx.tool_opt("scripts", None)
        if raw is None:
            raw = ctx.opt("nmap_script", None)
        if not _truthy(ctx.tool_opt("allow_vuln_scripts", False)):
            # Discovery is intentionally scan-only. NSE vulnerability scripts
            # run in the separate nmap_vuln step after enumeration.
            return "", True
        if raw is None:
            return "vulners", True
        if isinstance(raw, (list, tuple, set)):
            raw = ",".join(str(item).strip() for item in raw if str(item).strip())
        return str(raw).strip(), False

    def _discovery_argv(self, ctx: ToolContext, hosts: list[str]) -> list[str]:
        """Live-host discovery with several probes for ICMP-filtered estates."""
        raw = str(ctx.tool_opt("discovery_probes", "pe,ps,pa,pu") or "").lower()
        probes = {part.strip() for part in raw.replace(" ", ",").split(",") if part.strip()}
        timing = _timing_value(ctx.tool_opt("timing", 4))
        argv = ["-oX", "-", "-sn", f"-T{timing}", "--reason"]
        if "pe" in probes:
            argv.append("-PE")
        if "pp" in probes:
            argv.append("-PP")
        if "pm" in probes:
            argv.append("-PM")
        if "ps" in probes:
            argv += ["-PS22,80,443,445,3389"]
        if "pa" in probes:
            argv += ["-PA80,443"]
        if "pu" in probes:
            argv += ["-PU53,161"]
        if "py" in probes:
            argv.append("-PY")
        if "arp" in probes:
            argv.append("-PR")
        return argv + list(hosts)

    def _argv(self, ctx: ToolContext, hosts: list[str], scripts: str,
              *, force_pn: bool = False) -> list[str]:
        ports = str(ctx.tool_opt("ports", config.DEFAULT_PORTS) or "").strip()
        udp_ports = str(ctx.tool_opt("udp_ports", "53,67,68,69,123,137,138,161,162") or "").strip()
        transport = str(ctx.tool_opt("transport", ctx.opt("scan_transport", "tcp")) or "tcp").lower()
        top_ports = ctx.tool_opt("top_ports")
        port_profile = str(ctx.tool_opt("port_profile", ctx.opt("port_profile", "standard")) or "standard").lower()
        if port_profile == "quick":
            top_ports = 100
        elif port_profile in {"top1000", "top-1000"}:
            top_ports = 1000
        elif port_profile == "full" and transport != "udp":
            ports = "1-65535"
            top_ports = None
        if transport not in {"tcp", "udp", "both"}:
            transport = "tcp"
        timing = _timing_value(ctx.tool_opt("timing", 4))
        try:
            intensity = max(0, min(9, int(ctx.tool_opt("version_intensity", 5))))
        except (TypeError, ValueError):
            intensity = 5
        argv = ["-oX", "-", "-sV", "--version-intensity", str(intensity), f"-T{timing}"]
        if transport == "udp":
            argv.append("-sU")
        elif transport == "both":
            argv += ["-sS", "-sU"]
        try:
            retries = max(1, min(5, int(ctx.tool_opt("max_retries", 1))))
        except (TypeError, ValueError):
            retries = 1
        argv += ["--max-retries", str(retries)]
        try:
            min_rate = max(0, min(10000, int(ctx.tool_opt("min_rate", 0) or 0)))
        except (TypeError, ValueError):
            min_rate = 0
        if min_rate:
            argv += ["--min-rate", str(min_rate)]
        try:
            host_timeout = max(0, min(3600, int(ctx.tool_opt("host_timeout", 0) or 0)))
        except (TypeError, ValueError):
            host_timeout = 0
        if host_timeout:
            argv += ["--host-timeout", f"{host_timeout}s"]
        if top_ports and transport == "tcp":
            argv += ["--top-ports", str(int(top_ports))]
        elif transport == "udp" and udp_ports:
            argv += ["-p", f"U:{udp_ports}"]
        elif transport == "both" and ports and udp_ports:
            argv += ["-p", f"T:{ports},U:{udp_ports}"]
        elif ports:
            argv += ["-p", ports]
        if force_pn or _truthy(ctx.tool_opt("pn", False)):
            argv.append("-Pn")
        if _truthy(ctx.tool_opt("os_detection", False)):
            argv += ["-O", "--osscan-guess"]
        if scripts:
            argv += ["--script", scripts]
            try:
                script_timeout = max(5, min(3600, int(ctx.tool_opt("script_timeout", 120))))
            except (TypeError, ValueError):
                script_timeout = 120
            argv += ["--script-timeout", f"{script_timeout}s"]
        return argv + list(hosts)

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        findings: list[dict[str, Any]] = []
        port_table: list[dict[str, Any]] = []
        errors: list[str] = []

        def duration() -> float:
            return round(time.monotonic() - started, 2)

        try:
            hosts = target_hosts(ctx)
            if not hosts:
                return ToolOutcome(ok=True, summary={
                    "hosts": 0, "open_ports": 0, "findings": 0, "os_matches": 0,
                    "scripts_run": 0, "cve_findings": 0, "eol_findings": 0,
                    "assets": [], "duration_s": 0.0, "ports": [], "errors": [],
                    "note": "no targets supplied"})

            aliases: dict[str, str] = {}
            mapped_hosts: list[str] = []
            for host in hosts:
                try:
                    mapped = ctx.map_host(host) or host
                except Exception:
                    mapped = host
                if mapped != host:
                    aliases[mapped.lower()] = host
                if mapped not in mapped_hosts:
                    mapped_hosts.append(mapped)

            try:
                max_hosts = max(1, int(ctx.tool_opt("max_hosts", config.MAX_HOSTS)))
            except (TypeError, ValueError):
                max_hosts = config.MAX_HOSTS
            if len(mapped_hosts) > max_hosts:
                ctx.log(f"nmap: limiting scan to {max_hosts} of {len(mapped_hosts)} host(s)")
                errors.append(f"host cap reached ({max_hosts})")
                mapped_hosts = mapped_hosts[:max_hosts]

            timeout = ctx.timeout(600)
            scripts, auto_scripts = self._script_spec(ctx)

            # Stage 1: multi-probe live-host discovery. ICMP is often filtered;
            # TCP/UDP probes find hosts that do not answer echo requests.
            service_hosts = list(mapped_hosts)
            fallback_hosts: list[str] = []
            discovered_hosts = 0
            discovery_xml = ""
            if _truthy(ctx.tool_opt("discovery", True)) and not _truthy(ctx.tool_opt("pn", False)):
                try:
                    discovery_timeout = max(15, min(timeout, int(ctx.tool_opt("discovery_timeout", 90))))
                except (TypeError, ValueError):
                    discovery_timeout = min(90, timeout)
                d_argv = self._discovery_argv(ctx, mapped_hosts)
                ctx.log(f"nmap: discovering live hosts with probes ({', '.join(d_argv[4:-len(mapped_hosts)])})")
                d_result = _exec(ctx, d_argv, discovery_timeout, on_line=ctx.on_line())
                discovery_xml = _extract_xml(d_result.output or "")
                discovered: list[dict[str, Any]] = []
                if discovery_xml:
                    try:
                        discovered = _parse_hosts(discovery_xml, aliases)
                    except ET.ParseError:
                        discovered = []
                discovered_hosts = len(discovered)
                up_keys = {
                    str(record.get("address") or record.get("host") or "").lower()
                    for record in discovered
                }
                for record in discovered:
                    for name in record.get("hostnames") or []:
                        up_keys.add(str(name).lower())
                up_keys.discard("")
                if up_keys:
                    matched = [host for host in mapped_hosts if host.lower() in up_keys]
                    missing = [host for host in mapped_hosts if host.lower() not in up_keys]
                    if matched:
                        service_hosts = matched
                    if _truthy(ctx.tool_opt("discovery_fallback", True)):
                        fallback_hosts = missing
                ctx.log(f"nmap: discovery found {discovered_hosts} live host(s); "
                        f"{len(service_hosts)} will receive a service scan")
                if not discovery_xml:
                    errors.append("host discovery produced no XML; service scan will use -Pn")

            def run_service(target_hosts: list[str]) -> tuple[list[str], ExecResult]:
                nonlocal scripts, auto_scripts
                argv = self._argv(ctx, target_hosts, scripts, force_pn=True)
                result = _exec(ctx, argv, timeout, on_line=ctx.on_line())
                xml = _extract_xml(result.output or "")
                if (not xml and auto_scripts and scripts and not result.timed_out
                        and not ctx.cancel()
                        and "script" in f"{result.output or ''} {result.error or ''}".lower()):
                    ctx.log("nmap: NSE script init failed, retrying without --script")
                    errors.append("NSE script initialization failed; retried without scripts")
                    scripts = ""
                    auto_scripts = False
                    result = _exec(ctx, self._argv(ctx, target_hosts, scripts, force_pn=True),
                                   timeout, on_line=ctx.on_line())
                    xml = _extract_xml(result.output or "")
                return ([xml] if xml else []), result

            xml_parts: list[str] = []
            last_result: ExecResult | None = None
            if service_hosts:
                parts, result = run_service(service_hosts)
                xml_parts.extend(parts)
                last_result = result
            if fallback_hosts and not ctx.cancel():
                ctx.log(f"nmap: -Pn fallback service scan for {len(fallback_hosts)} host(s) "
                        "that did not answer discovery")
                parts, result = run_service(fallback_hosts)
                xml_parts.extend(parts)
                last_result = result

            if not xml_parts:
                result = last_result or ExecResult(1, "", "no service scan executed")
                if self._is_missing(result):
                    return ToolOutcome(ok=False, error=f"nmap is not available: {self._tail(result)}")
                if result.timed_out:
                    return ToolOutcome(ok=False, summary={"hosts": 0, "duration_s": duration(),
                                                          "errors": errors},
                                       error=f"nmap timed out after {timeout}s")
                return ToolOutcome(ok=True, summary={
                    "hosts": 0, "open_ports": 0, "findings": 0, "os_matches": 0,
                    "scripts_run": 0, "cve_findings": 0, "eol_findings": 0,
                    "assets": [], "duration_s": duration(), "ports": [],
                    "errors": errors, "note": "no XML report produced",
                    "discovered_hosts": discovered_hosts,
                    "detail": self._tail(result)[:500]})

            try:
                parsed = []
                seen_records: set[str] = set()
                for part in xml_parts:
                    for record in _parse_hosts(part, aliases):
                        key = str(record.get("address") or record.get("host") or "").lower()
                        if key and key in seen_records:
                            continue
                        seen_records.add(key)
                        parsed.append(record)
            except ET.ParseError as exc:
                return ToolOutcome(ok=False, error=f"could not parse nmap XML: {exc}",
                                   summary={"duration_s": duration(), "errors": errors})

            seen: set[tuple[str, int, str]] = set()
            shared_services = ctx.shared.setdefault("services", [])
            if not isinstance(shared_services, list):
                shared_services = []
                ctx.shared["services"] = shared_services
            known_services = {(str(s.get("host")), int(s.get("port") or 0),
                               str(s.get("protocol") or "tcp"))
                              for s in shared_services if isinstance(s, dict)}
            shared_urls = ctx.shared.setdefault("urls", [])
            if not isinstance(shared_urls, list):
                shared_urls = []
                ctx.shared["urls"] = shared_urls

            assets: list[dict[str, Any]] = []
            os_matches = 0
            hosts_up = len(parsed)
            for record in parsed:
                host = str(record.get("host") or record.get("address") or "")
                if record.get("os"):
                    os_matches += 1
                try:
                    assets.append(_asset_record(record))
                except Exception as exc:  # noqa: BLE001 - inventory is best effort
                    errors.append(f"asset parse: {type(exc).__name__}")
                for p in record.get("ports") or []:
                    if len(port_table) < MAX_PORT_ROWS:
                        # NSE script output stays out of the (bounded) port table.
                        row = {k: v for k, v in p.items() if k != "scripts"}
                        row["host"] = host
                        port_table.append(row)
                    protocol = str(p.get("protocol") or "tcp")
                    key = (host, int(p["port"]), protocol)
                    if key in known_services:
                        continue
                    known_services.add(key)
                    if len(shared_services) >= MAX_SHARED_SERVICES:
                        continue
                    shared_services.append({
                        "host": host, "port": int(p["port"]),
                        "protocol": protocol,
                        "service": p.get("service", ""),
                        "product": p.get("product", ""),
                        "version": p.get("version", ""),
                        "banner": p.get("banner", ""),
                        "cpe": p.get("cpe") or [],
                    })
                for url in _build_urls(host, record.get("ports") or []):
                    if url not in shared_urls and len(shared_urls) < MAX_SHARED_URLS:
                        shared_urls.append(url)
                for p in record.get("ports") or []:
                    key = (host, int(p["port"]), str(p.get("protocol") or "tcp"))
                    if key in seen:
                        continue
                    classified = _classify_port(p)
                    if not classified:
                        continue
                    seen.add(key)
                    severity, label, detail = classified
                    product = " ".join(x for x in (p.get("product"), p.get("version")) if x)
                    findings.append(make_finding(
                        name=f"{label} on port {p['port']}",
                        severity=severity,
                        target=host,
                        host=host,
                        port=int(p["port"]),
                        service=p.get("service", ""),
                        tool=self.name,
                        phase=self.phase,
                        description=detail + (f" Banner: {product}." if product else ""),
                        evidence=(f"{host}:{p['port']}/{p.get('protocol', 'tcp')} open "
                                  f"{p.get('service') or 'unknown'}"
                                  + (f" ({product})" if product else "")),
                        remediation=("Restrict the service to trusted networks with firewall "
                                     "rules, require strong authentication, disable unused "
                                     "services and keep them patched."),
                        refs=["https://nmap.org/book/man-port-scanning-basics.html"],
                        fingerprint=f"nmap:{host}:{p['port']}:{p.get('service', '')}",
                        confidence="likely",
                    ))

            # Structured inventory for app/core/assets.py.
            if assets:
                shared_assets = ctx.shared.setdefault("assets", [])
                if not isinstance(shared_assets, list):
                    shared_assets = []
                    ctx.shared["assets"] = shared_assets
                room = max(0, MAX_SHARED_ASSETS - len(shared_assets))
                shared_assets.extend(assets[:room])

            scripts_run = 0
            script_ids: set[str] = set()
            for record in parsed:
                for script in record.get("host_scripts") or []:
                    if script.get("id"):
                        script_ids.add(str(script["id"]))
                for p in record.get("ports") or []:
                    for script in p.get("scripts") or []:
                        if script.get("id"):
                            script_ids.add(str(script["id"]))
            scripts_run = len(script_ids)

            # ---------------------------------------------------------- vulners
            shared_cves = ctx.shared.setdefault("cves", [])
            if not isinstance(shared_cves, list):
                shared_cves = []
                ctx.shared["cves"] = shared_cves
            vulners_seen: set[tuple[str, int, str]] = set()
            vulners_count = 0
            for record in parsed:
                if ctx.cancel() or vulners_count >= MAX_VULNERS_FINDINGS:
                    break
                host = str(record.get("host") or record.get("address") or "")
                for p in record.get("ports") or []:
                    for entry in _vulners_entries(p):
                        key = (host, int(p["port"]), entry["cve"])
                        if key in vulners_seen:
                            continue
                        vulners_seen.add(key)
                        if vulners_count >= MAX_VULNERS_FINDINGS:
                            break
                        vulners_count += 1
                        score = entry["cvss"]
                        product = " ".join(x for x in (p.get("product"), p.get("version")) if x)
                        banner = p.get("banner") or product or p.get("service") or ""
                        name = (f"Unpatched {product or p.get('service') or 'service'}"
                                f" — {entry['cve']}")[:300]
                        evidence = "\n".join(line for line in [
                            f"{host}:{p['port']}/{p.get('protocol', 'tcp')} open "
                            f"{p.get('service') or 'unknown'}"
                            + (f" · banner: {banner}" if banner else ""),
                            f"NSE script: vulners ({p.get('service') or 'unknown'} service)",
                            f"{entry['cve']} · CVSS "
                            f"{score if score is not None else 'n/a'}"
                            + (f" · {entry['vector']}" if entry.get("vector") else ""),
                            f"Fixed version: {entry['fixed']}" if entry.get("fixed") else "",
                            f"Matched line: {entry['line']}" if entry.get("line") else "",
                        ] if line)
                        if len(shared_cves) < 200:
                            shared_cves.append({
                                "cve": entry["cve"], "host": host,
                                "port": int(p["port"]), "product": product,
                                "cvss": score,
                            })
                        finding = make_finding(
                            name=name,
                            severity=_severity_from_cvss(score),
                            target=host,
                            host=host,
                            port=int(p["port"]),
                            service=p.get("service", ""),
                            tool=self.name,
                            phase=self.phase,
                            template_id=entry["cve"],
                            cve=entry["cve"],
                            cvss=score,
                            description=(f"The nmap 'vulners' NSE script matched {entry['cve']} "
                                         f"for {host}:{p['port']}/{p.get('protocol', 'tcp')} "
                                         f"({p.get('service') or 'unknown'}"
                                         f"{', ' + product if product else ''})"
                                         + (f" with CVSS {score:.1f}." if score is not None
                                            else ".")
                                         + " This is version-based correlation from the NSE "
                                           "script, not exploitation proof."),
                            evidence=evidence,
                            remediation=("Confirm the installed version, apply the vendor "
                                         "update for this CVE and verify the fix; correlation "
                                         "alone does not prove exploitability."),
                            refs=[f"https://nvd.nist.gov/vuln/detail/{entry['cve']}",
                                  "https://nmap.org/nsedoc/scripts/vulners.html"],
                            fingerprint=f"nmap:vulners:{host}:{p['port']}:{entry['cve']}",
                            confidence="likely",
                        )
                        if entry.get("vector"):
                            finding["cvss_vector"] = entry["vector"]
                        if entry.get("fixed"):
                            finding["fixed_version"] = entry["fixed"]
                        finding["eol"] = False
                        finding["patch_status"] = "available" if entry.get("fixed") else ""
                        findings.append(finding)
            if vulners_count:
                ctx.log(f"nmap: vulners reported {vulners_count} CVE correlation(s)")

            # ------------------------------------------------- other NSE scripts
            other_count = 0
            emitted_scripts: set[tuple[str, str]] = set()
            for record in parsed:
                if ctx.cancel() or other_count >= MAX_OTHER_SCRIPT_FINDINGS:
                    break
                host = str(record.get("host") or record.get("address") or "")
                for entry in _other_script_entries(record):
                    if other_count >= MAX_OTHER_SCRIPT_FINDINGS:
                        break
                    port = int(entry["port"] or 0)
                    cves = entry["cves"]
                    uncovered = [cve for cve in cves
                                 if (host, port, cve) not in vulners_seen]
                    if cves and not uncovered:
                        continue  # fully covered by the vulners output
                    reported = uncovered or cves
                    fingerprint_key = (host, f"{entry['script_id']}:{port}")
                    if fingerprint_key in emitted_scripts:
                        continue
                    emitted_scripts.add(fingerprint_key)
                    other_count += 1
                    cve = reported[0] if reported else ""
                    label = entry["script_id"]
                    service = ""
                    protocol = "tcp"
                    if port:
                        for p in record.get("ports") or []:
                            if int(p.get("port") or 0) == port:
                                service = p.get("service", "")
                                protocol = p.get("protocol", "tcp")
                                break
                    target = f"{host}:{port}" if port else host
                    cve_text = (", ".join(reported[:5]) if reported
                                else "a vulnerable condition")
                    findings.append(make_finding(
                        name=(f"{label} reported {cve_text} on "
                              f"{host}{':' + str(port) if port else ''}")[:300],
                        severity="medium",
                        target=target,
                        host=host,
                        port=port or None,
                        service=service,
                        tool=self.name,
                        phase=self.phase,
                        template_id=label[:160],
                        cve=cve,
                        description=(f"The NSE script '{label}' reported "
                                     f"{'VULNERABLE' if entry['vulnerable'] else 'a match'} "
                                     f"on {host}{':' + str(port) if port else ''}. NSE "
                                     "output is a script-level observation and requires "
                                     "manual confirmation."),
                        evidence=(f"Script: {label}\n"
                                  f"Target: {host}:{port}/{protocol}\n"
                                  f"CVEs: {', '.join(reported) if reported else 'none in output'}\n"
                                  f"Output excerpt:\n{entry['output'][:MAX_OTHER_SCRIPT_OUTPUT]}"),
                        remediation=("Review the script output, confirm the affected "
                                     "version/service and apply the vendor patch or "
                                     "mitigation."),
                        refs=["https://nmap.org/nsedoc/"],
                        fingerprint=f"nmap:nse:{host}:{port}:{label}"[:120],
                        confidence="likely",
                    ))
                    findings[-1]["eol"] = False
                    findings[-1]["patch_status"] = ""
            if other_count:
                ctx.log(f"nmap: {other_count} additional NSE observation(s)")

            # --------------------------------------------- safe configuration checks
            configuration_count = 0
            for record in parsed:
                for entry in _configuration_entries(record):
                    host = entry["host"]
                    port = entry.get("port")
                    target = f"{host}:{port}" if port else host
                    finding = make_finding(
                        name=f"{entry['label']} on {target}", severity=entry["severity"],
                        target=target, host=host, port=port,
                        service=entry.get("service", ""), tool=self.name,
                        phase=self.phase, template_id=entry["script"],
                        description=(f"A safe Nmap NSE check reported: {entry['label']}. "
                                     "This is a configuration weakness indication, not an exploit."),
                        evidence=(f"Script: {entry['script']}\nTarget: {target}/"
                                  f"{entry.get('protocol', 'tcp')}\n{entry['evidence']}"),
                        remediation=("Restrict the service to trusted networks and apply the "
                                     "vendor-recommended secure configuration."),
                        refs=["https://nmap.org/nsedoc/"],
                        fingerprint=f"nmap:config:{host}:{port}:{entry['script']}",
                        confidence="likely", validation_status="validated",
                        validation_method="safe Nmap NSE configuration check",
                    )
                    findings.append(finding)
                    configuration_count += 1

            # ----------------------------------------------------------------- EOL
            eol_count = 0
            try:
                for item in _eol_entries(parsed):
                    if eol_count >= MAX_EOL_FINDINGS:
                        break
                    record = item["record"]
                    version = record.get("version") or item.get("requested_version") or ""
                    severity = "high" if item["exposed"] else "medium"
                    port = item.get("port")
                    evidence = "\n".join(line for line in [
                        f"Detected: {item['product']} "
                        f"{item.get('requested_version') or version} on {item['host']}"
                        + (f" (port {port}/{item.get('protocol') or 'tcp'})" if port else ""),
                        f"Banner: {item['banner']}" if item.get("banner") else "",
                        f"Vendor support ended: {record.get('eol_date')}",
                        f"Latest supported release in this branch: "
                        f"{record.get('latest') or 'n/a'}",
                        f"Source: {record.get('source')}",
                        "Detection: nmap version fingerprint (not exploitation proof).",
                    ] if line)
                    finding = make_finding(
                        name=f"End-of-life software: {record['product']} {version}".strip()[:300],
                        severity=severity,
                        target=item["host"],
                        host=item["host"],
                        port=port or None,
                        service="",
                        tool=self.name,
                        phase=self.phase,
                        description=(f"{record['product']} {version} is past its vendor "
                                     "support window; security fixes are no longer "
                                     "published for this branch, so new vulnerabilities "
                                     "remain unpatched."),
                        evidence=evidence,
                        remediation=("Upgrade to a supported release; if that is not "
                                     "immediately possible, isolate the service and apply "
                                     "compensating controls."),
                        refs=[record.get("source") or "https://endoflife.date/"],
                        fingerprint=(f"nmap:eol:{item['host']}:{record['product']}:"
                                     f"{version}")[:120],
                        confidence="likely",
                    )
                    finding["eol"] = True
                    finding["fixed_version"] = ""
                    finding["patch_status"] = "eol"
                    findings.append(finding)
                    eol_count += 1
            except Exception as exc:  # noqa: BLE001 - EOL is additive
                errors.append(f"eol: {type(exc).__name__}")
                ctx.log(f"nmap: EOL lookup failed: {exc}")

            cve_count = sum(1 for finding in findings if finding.get("cve"))
            truncated = max(0, len(findings) - MAX_FINDINGS)
            findings = findings[:MAX_FINDINGS]
            summary = {
                "hosts": hosts_up,
                "open_ports": len(port_table),
                "urls": len(shared_urls),
                "os_matches": os_matches,
                "scripts_run": scripts_run,
                "scripts": sorted(script_ids)[:20],
                "cve_findings": cve_count,
                "eol_findings": eol_count,
                "assets": assets,
                "findings": len(findings),
                "vulners": vulners_count,
                "nse_observations": other_count,
                "configuration_checks": configuration_count,
                "duration_s": duration(),
                "errors": errors,
                "ports": port_table,
                "discovered_hosts": max(discovered_hosts, hosts_up),
                "discovery_probe_hosts": discovered_hosts,
            }
            if truncated:
                summary["findings_truncated"] = truncated
            if errors:
                summary["note"] = "; ".join(errors[:3])
            return ToolOutcome(findings=findings, summary=summary)
        except Exception as exc:  # noqa: BLE001 - adapters must never raise
            ctx.log(f"nmap adapter error: {exc}")
            return ToolOutcome(ok=False, error=f"nmap adapter failed: {exc}",
                               summary={"duration_s": duration(), "errors": errors})

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _tail(result: ExecResult) -> str:
        text = (result.output or result.error or "").strip()
        return text[-800:]

    @staticmethod
    def _is_missing(result: ExecResult) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        return result.exit_code == 127 or "not installed" in text or "binary not found" in text


@register
class NmapVulnTool(BaseTool):
    """NSE vulnerability correlation over services discovered earlier."""
    name = "nmap_vuln"
    label = "Nmap vulnerability"
    phase = "vulnerability-analysis"
    description = ("Runs safe NSE vulnerability correlation (vulners and curated scripts) "
                   "against services already discovered by the discovery stage. This is "
                   "separate from host/service discovery.")
    binary = "nmap"
    intrusive = False
    default_options = {"scripts": SAFE_NETWORK_SCRIPTS, "script_timeout": 120,
                       "version_intensity": 5, "timeout": 600}

    def run(self, ctx: ToolContext) -> ToolOutcome:
        if not target_hosts(ctx):
            return ToolOutcome(ok=True, summary={"hosts": 0, "findings": 0,
                                                 "duration_s": 0.0})
        options = dict(ctx.options)
        scripts = ctx.tool_opt("scripts", None)
        if scripts is None:
            scripts = ctx.opt("nmap_scripts") or "vulners"
        if isinstance(scripts, (list, tuple, set)):
            scripts = ",".join(str(item) for item in scripts if str(item).strip())
        options.update({
            "discovery": False, "pn": True,
            "scripts": str(scripts or "vulners"),
            "version_intensity": ctx.tool_opt("version_intensity", 5),
            "script_timeout": ctx.tool_opt("script_timeout", 120),
            "max_hosts": ctx.tool_opt("max_hosts", config.MAX_HOSTS),
            "allow_vuln_scripts": True,
        })
        child = ToolContext(
            scan_id=ctx.scan_id, project_id=ctx.project_id, tool="nmap",
            binary="nmap", executor=ctx.executor, targets=ctx.targets,
            workdir=ctx.workdir, remote_dir=ctx.remote_dir, options=options,
            profile=ctx.profile, shared=ctx.shared, _log=ctx._log,
            _cancel=ctx._cancel,
        )
        outcome = NmapTool().run(child)
        if child.command_log:
            ctx.command_log.extend(child.command_log)
        findings = []
        for finding in outcome.findings or []:
            if not (finding.get("cve") or finding.get("template_id") or
                    "vulnerab" in str(finding.get("name") or "").lower()):
                continue
            finding = dict(finding)
            finding["phase"] = self.phase
            findings.append(finding)
        summary = dict(outcome.summary or {})
        summary.update({"findings": len(findings), "assets": [],
                        "mode": "vulnerability-only",
                        "duration_s": summary.get("duration_s", 0.0)})
        return ToolOutcome(ok=outcome.ok, status=outcome.status, findings=findings,
                           summary=summary, error=outcome.error,
                           artifacts=outcome.artifacts)
