"""Target parsing, validation and expansion.

Supported specifications:
  domain   example.com, sub.example.org
  ip       192.168.1.10, 2001:db8::1
  cidr     10.0.0.0/24
  range    10.0.0.10-10.0.0.50  |  10.0.0.10-50
  url      https://app.example.com:8443/login
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .. import config

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9_-]{1,63}(?<!-))*\.?$"
)
_HOST_ONLY = re.compile(r"^[A-Za-z0-9._:-]+$")
BLOCKED_IPS = {
    "0.0.0.0", "255.255.255.255", "169.254.169.254", "metadata.google.internal",
    "169.254.170.2", "fd00:ec2::254",
}


@dataclass
class ParsedTarget:
    input: str
    kind: str
    value: str                  # canonical stored value
    host: str                   # host used for scanning
    port: int | None = None
    scheme: str | None = None
    url: str | None = None
    error: str | None = None
    hosts: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return self.error is None

    @property
    def hosts_count(self) -> int:
        return len(self.hosts)

    def as_preview(self, limit: int = 8) -> list[str]:
        if len(self.hosts) <= limit:
            return list(self.hosts)
        return self.hosts[:limit] + [f"… +{len(self.hosts) - limit} more"]

    def to_dict(self) -> dict:
        return {
            "input": self.input, "kind": self.kind, "value": self.value,
            "host": self.host, "port": self.port, "scheme": self.scheme,
            "valid": self.valid, "error": self.error,
            "hosts_count": self.hosts_count, "preview": self.as_preview(),
        }


def _norm_host(value: str) -> str:
    return value.strip().lower().rstrip(".")


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in {"localhost", "localhost.localdomain"}


def _ip_error(ip: ipaddress._BaseAddress) -> str | None:
    if str(ip) in BLOCKED_IPS:
        return "target is a blocked metadata/reserved address"
    if ip.is_multicast:
        return "multicast addresses cannot be scanned"
    if ip.is_link_local:
        return "link-local addresses cannot be scanned"
    if ip.is_unspecified:
        return "unspecified address cannot be scanned"
    if ip.is_loopback and not config.ALLOW_LOCAL_TARGETS:
        return "loopback targets are disabled on this instance"
    return None


def _parse_range(value: str) -> tuple[str, str] | None:
    """Return (start_ip, end_ip) for 'a-b' style ranges, else None."""
    if "-" not in value:
        return None
    left, right = value.split("-", 1)
    left, right = left.strip(), right.strip()
    if not right or not left:
        return None
    try:
        start = ipaddress.ip_address(left)
    except ValueError:
        return None
    end = None
    try:
        end = ipaddress.ip_address(right)
    except ValueError:
        # IPv4 shorthand: 10.0.0.10-50 or 10.0.0.10-0.50
        if start.version == 4 and "." not in right and ":" not in right:
            pass
        try:
            parts = str(start).split(".")
            suffix = right.lstrip(".").split(".")
            if not 1 <= len(suffix) <= 3:
                return None
            octets = parts[: 4 - len(suffix)] + suffix
            if any(not o.isdigit() or int(o) > 255 for o in octets):
                return None
            end = ipaddress.ip_address(".".join(str(int(o)) for o in octets))
        except (ValueError, IndexError):
            return None
    if end is None or start.version != end.version or int(end) < int(start):
        return None
    return str(start), str(end)


def _expand_cidr(network: ipaddress._BaseNetwork, max_hosts: int) -> list[str]:
    hosts = []
    for idx, ip in enumerate(network.hosts()):
        if idx >= max_hosts:
            break
        hosts.append(str(ip))
    if not hosts:  # /32, /128
        hosts = [str(network.network_address)]
    return hosts


def _expand_range(start: str, end: str, max_hosts: int) -> list[str]:
    a, b = ipaddress.ip_address(start), ipaddress.ip_address(end)
    hosts: list[str] = []
    cur = int(a)
    while cur <= int(b) and len(hosts) < max_hosts:
        hosts.append(str(ipaddress.ip_address(cur)))
        cur += 1
    return hosts


def parse_target(raw: str, max_hosts: int | None = None) -> ParsedTarget:
    max_hosts = max_hosts or config.MAX_HOSTS
    original = (raw or "").strip()
    if not original:
        return ParsedTarget(original, "unknown", "", "", error="empty value")

    # URL ------------------------------------------------------------------
    if re.match(r"^https?://", original, re.I):
        try:
            parts = urlsplit(original)
        except ValueError:
            return ParsedTarget(original, "url", original, "", error="invalid URL")
        if parts.username is not None or parts.password is not None:
            return ParsedTarget(original, "url", original, "",
                                error="URL credentials are not allowed in scan targets")
        host = (parts.hostname or "").lower()
        if not host:
            return ParsedTarget(original, "url", original, "", error="URL has no hostname")
        try:
            port = parts.port
        except ValueError:
            return ParsedTarget(original, "url", original, host, error="invalid port")
        url = original if original.endswith("/") else original
        err = None
        if _HOST_ONLY.match(host):
            try:
                ip = ipaddress.ip_address(host)
                err = _ip_error(ip)
            except ValueError:
                if not DOMAIN_RE.match(host):
                    err = "invalid hostname in URL"
        return ParsedTarget(original, "url", url, host, port=port,
                            scheme=parts.scheme.lower(), url=url, error=err,
                            hosts=[host] if err is None else [])

    value = original
    # CIDR -----------------------------------------------------------------
    if "/" in value:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return ParsedTarget(original, "cidr", value, "", error="invalid CIDR notation")
        # ``network.hosts()`` excludes network/broadcast addresses for the
        # ordinary IPv4 case, but includes both members of /31 and the single
        # member of /32. Calculate the actual expansion size before applying
        # the cap; otherwise _expand_cidr would return a truncated list and the
        # operator could unknowingly scan only part of the requested scope.
        if net.version == 4 and net.prefixlen < 31:
            expansion_size = max(0, net.num_addresses - 2)
        else:
            expansion_size = net.num_addresses
        if expansion_size > max_hosts:
            return ParsedTarget(original, "cidr", str(net), str(net.network_address),
                                error=f"CIDR too large for host limit of {max_hosts} "
                                      f"({expansion_size} usable addresses)")
        hosts = _expand_cidr(net, max_hosts)
        if len(hosts) > max_hosts:
            return ParsedTarget(original, "cidr", str(net), str(net.network_address),
                                error=f"CIDR exceeds host limit of {max_hosts}")
        for host in hosts:
            err = _ip_error(ipaddress.ip_address(host))
            if err:
                return ParsedTarget(original, "cidr", str(net), host, error=err)
        return ParsedTarget(original, "cidr", str(net), str(net.network_address),
                            hosts=hosts)

    # Range ----------------------------------------------------------------
    rng = _parse_range(value)
    if rng:
        start, end = rng
        hosts = _expand_range(start, end, max_hosts + 1)
        if len(hosts) > max_hosts:
            return ParsedTarget(original, "range", value, start,
                                error=f"range exceeds host limit of {max_hosts}")
        for host in hosts:
            err = _ip_error(ipaddress.ip_address(host))
            if err:
                return ParsedTarget(original, "range", value, host, error=err)
        return ParsedTarget(original, "range", f"{start}-{end}", start, hosts=hosts)

    # IP -------------------------------------------------------------------
    try:
        ip = ipaddress.ip_address(value)
        err = _ip_error(ip)
        return ParsedTarget(original, "ip", str(ip), str(ip), error=err,
                            hosts=[str(ip)] if err is None else [])
    except ValueError:
        pass

    # Domain ---------------------------------------------------------------
    host = _norm_host(value)
    if host in {"localhost", "localhost.localdomain"}:
        if not config.ALLOW_LOCAL_TARGETS:
            return ParsedTarget(original, "domain", value, host,
                                error="loopback targets are disabled on this instance")
        return ParsedTarget(original, "domain", value, host, hosts=[host])
    if host.startswith("www."):
        host = host  # keep as given
    if not DOMAIN_RE.match(host) or "." not in host:
        return ParsedTarget(original, "domain", value, host,
                            error="not a valid domain, IP, CIDR, range or URL")
    if host.split(".")[-1].isdigit():
        return ParsedTarget(original, "domain", value, host, error="invalid domain")
    return ParsedTarget(original, "domain", value, host, hosts=[host])


def parse_many(values: list[str], max_hosts: int | None = None) -> list[ParsedTarget]:
    out: list[ParsedTarget] = []
    seen: set[str] = set()
    for raw in values:
        for line in re.split(r"[\r\n,;]+", raw or ""):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parsed = parse_target(line, max_hosts)
            key = parsed.value.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(parsed)
    return out


def detect_kind(value: str) -> str:
    return parse_target(value).kind


def build_urls(host: str, ports: list[dict], default_scheme: str | None = None) -> list[str]:
    """Build candidate web URLs for a host from nmap-style port records."""
    urls: list[str] = []
    if ":" in host and not host.startswith("["):
        host_fmt = f"[{host}]"
    else:
        host_fmt = host
    for p in ports:
        port, service = p.get("port"), (p.get("service") or "").lower()
        if service in {"http", "http-proxy", "http-alt"} or port in {80, 8080, 8000, 8888}:
            urls.append(f"http://{host_fmt}:{port}/")
        elif service in {"https", "https-alt", "ssl/http"} or port in {443, 8443}:
            urls.append(f"https://{host_fmt}:{port}/")
    if not urls and default_scheme:
        urls.append(f"{default_scheme}://{host_fmt}/")
    return urls
