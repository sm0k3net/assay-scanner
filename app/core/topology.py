"""Network topology for projects and scans: graph JSON plus Mermaid export.

Read-only aggregation over ``assets``, ``asset_services``, ``targets`` and
``findings``. The output is deterministic (sorted nodes and edges, hashed
Mermaid aliases) so the UI graph and the exported diagram stay stable between
requests. Credentials, evidence and secrets are never read here.
"""
from __future__ import annotations

import hashlib
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

from .. import config, db

MAX_NODES = 300
MAX_SERVICES_PER_ASSET = 12
MAX_NETWORK_NODES = 64
SEVERITIES = list(config.SEVERITIES)

_ALIAS_PREFIX = {"project": "project", "network": "network",
                 "asset": "asset", "service": "svc"}

# Mermaid classDefs: one base class per node type, severity tint for assets and
# outline overrides for KEV/EOL findings.
_CLASS_DEFS: tuple[tuple[str, str], ...] = (
    ("project", "fill:#e0f2fe,stroke:#0369a1,color:#0f172a"),
    ("network", "fill:#f1f5f9,stroke:#64748b,color:#0f172a"),
    ("asset", "fill:#eff6ff,stroke:#2563eb,color:#0f172a"),
    ("service", "fill:#f8fafc,stroke:#94a3b8,color:#0f172a"),
    ("domain", "fill:#ecfeff,stroke:#0891b2,color:#164e63"),
    ("dns", "fill:#f0fdfa,stroke:#0d9488,color:#134e4a"),
    ("ip", "fill:#f8fafc,stroke:#64748b,color:#0f172a"),
    ("sev_critical", "fill:#fee2e2,stroke:#dc2626,color:#7f1d1d"),
    ("sev_high", "fill:#ffedd5,stroke:#ea580c,color:#7c2d12"),
    ("sev_medium", "fill:#fef9c3,stroke:#ca8a04,color:#713f12"),
    ("sev_low", "fill:#dbeafe,stroke:#0284c7,color:#0c4a6e"),
    ("kev", "stroke:#b91c1c,stroke-width:3px"),
    ("eol", "stroke:#7c3aed,stroke-width:3px,stroke-dasharray:4 2"),
)

_EMPTY_MERMAID = 'graph LR\n  empty["No assets observed"]'


# ----------------------------------------------------------------- data helpers


def _severity_template() -> dict[str, int]:
    return {sev: 0 for sev in SEVERITIES}


def _finding_buckets(where_sql: str, params: list) -> tuple[dict, dict]:
    """(by asset_id, by (project_id, lower(host))) finding counts, FP excluded.

    Findings carrying ``asset_id`` are counted there; only unlinked findings
    fall back to host matching, so no finding is counted twice.
    """
    rows = db.query(
        f"""SELECT project_id, asset_id, lower(host) AS host, severity, COUNT(*) AS c,
                   SUM(kev) AS kev, SUM(eol) AS eol
            FROM findings WHERE {where_sql} AND status != 'false_positive'
            GROUP BY project_id, asset_id, lower(host), severity""", params)
    by_asset: dict[str, dict] = {}
    by_host: dict[tuple, dict] = {}

    def _bucket(store: dict, key) -> dict:
        return store.setdefault(key, {"findings": 0, "severity": _severity_template(),
                                      "kev": 0, "eol": 0})

    for row in rows:
        count = int(row["c"] or 0)
        sev = row["severity"] if row["severity"] in SEVERITIES else "info"
        if row.get("asset_id"):
            entry = _bucket(by_asset, row["asset_id"])
        else:
            entry = _bucket(by_host, (row["project_id"], row.get("host") or ""))
        entry["findings"] += count
        entry["severity"][sev] += count
        entry["kev"] += int(row.get("kev") or 0)
        entry["eol"] += int(row.get("eol") or 0)
    return by_asset, by_host


def _asset_counts(asset: dict, by_asset: dict, by_host: dict) -> tuple[int, dict, dict]:
    """(finding count, severity counts, {kev, eol}) for one asset row."""
    entry = by_asset.get(asset["id"]) or {}
    host_entry = by_host.get((asset["project_id"],
                              (asset.get("host") or "").lower())) or {}
    severity = _severity_template()
    flags = {"kev": 0, "eol": 0}
    findings = 0
    for source in (entry, host_entry):
        findings += int(source.get("findings") or 0)
        for sev, count in (source.get("severity") or {}).items():
            if sev in severity:
                severity[sev] += int(count)
        for flag in flags:
            flags[flag] += int(source.get(flag) or 0)
    return findings, severity, flags


def _scope_stats(where_sql: str, params: list, asset_count: int,
                 service_count: int) -> dict:
    row = db.query_one(
        f"""SELECT COUNT(*) AS findings,
                   SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical,
                   SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) AS high
            FROM findings WHERE {where_sql} AND status != 'false_positive'""",
        params) or {}
    return {"assets": int(asset_count), "services": int(service_count),
            "findings": int(row.get("findings") or 0),
            "critical": int(row.get("critical") or 0),
            "high": int(row.get("high") or 0)}


def _services_by_asset(asset_ids: list[str]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    if not asset_ids:
        return grouped
    marks = ",".join("?" for _ in asset_ids)
    rows = db.query(f"SELECT * FROM asset_services WHERE asset_id IN ({marks}) "
                    f"ORDER BY asset_id, port, protocol, id", sorted(asset_ids))
    for row in rows:
        grouped.setdefault(row["asset_id"], []).append(row)
    return grouped


def _declared_networks(project_id: str, scan_id: str | None) -> list:
    """CIDR targets linked to the scope, as sorted ``ipaddress`` networks."""
    if scan_id:
        rows = db.query(
            """SELECT t.kind, t.value FROM targets t
               JOIN scan_targets st ON st.target_id = t.id
               WHERE st.scan_id = ?""", (scan_id,))
    else:
        rows = db.query("SELECT kind, value FROM targets WHERE project_id = ?",
                        (project_id,))
    networks = set()
    for row in rows:
        if str(row.get("kind") or "") != "cidr":
            continue
        try:
            networks.add(ipaddress.ip_network(str(row.get("value") or ""), strict=False))
        except ValueError:
            continue
    return sorted(networks, key=_network_sort_key)


def _network_sort_key(network) -> tuple:
    return (network.version, int(network.network_address), network.prefixlen, str(network))


def _asset_ip(asset: dict) -> Any:
    for value in (asset.get("ip"), asset.get("host")):
        text = str(value or "").strip()
        if not text:
            continue
        try:
            return ipaddress.ip_address(text)
        except ValueError:
            continue
    return None


def _network_for(address, declared: list):
    """Most specific declared CIDR containing the address, else its /24 or /64."""
    matches = [net for net in declared if address in net]
    if matches:
        return max(matches, key=lambda net: net.prefixlen)
    prefix = 24 if address.version == 4 else 64
    return ipaddress.ip_network(f"{address}/{prefix}", strict=False)


def _scan_asset_rows(scan: dict) -> list[dict]:
    """Assets observed in one scan (linked findings, step summaries, ingest source)."""
    project_id = scan["project_id"]
    scan_id = scan["id"]
    rows = db.query("SELECT DISTINCT asset_id, lower(host) AS host FROM findings "
                    "WHERE scan_id = ?", (scan_id,))
    asset_ids = {str(row["asset_id"]) for row in rows if row.get("asset_id")}
    hosts = {str(row["host"]) for row in rows if row.get("host")}
    for record in _summary_asset_records(scan_id):
        host = str(record.get("host") or "").strip().lower()
        if host:
            hosts.add(host)
        if record.get("asset_id"):
            asset_ids.add(str(record["asset_id"]))
    source = f"scan:{scan_id}"
    conditions: list[str] = []
    params: list = []
    if asset_ids:
        conditions.append(f"a.id IN ({','.join('?' for _ in asset_ids)})")
        params.extend(sorted(asset_ids))
    if hosts:
        conditions.append(f"lower(a.host) IN ({','.join('?' for _ in hosts)})")
        params.extend(sorted(hosts))
    if not conditions:
        return db.query(
            """SELECT * FROM assets a WHERE a.project_id = ? AND a.source = ?
               ORDER BY a.host COLLATE NOCASE, a.id""", (project_id, source))
    return db.query(
        f"""SELECT * FROM assets a WHERE a.project_id = ?
            AND (a.source = ? OR {' OR '.join(conditions)})
            ORDER BY a.host COLLATE NOCASE, a.id""", (project_id, source, *params))


def _summary_asset_records(scan_id: str) -> list[dict]:
    found: list[dict] = []
    for step in db.query("SELECT summary FROM scan_steps WHERE scan_id = ?", (scan_id,)):
        summary = db.loads(step.get("summary"), {})
        records = summary.get("assets") if isinstance(summary, dict) else None
        for record in records or []:
            if isinstance(record, dict) and str(record.get("host") or "").strip():
                found.append(record)
    return found


# ----------------------------------------------------------------- node shaping


def _os_label(asset: dict) -> str:
    base = str(asset.get("os_name") or "").strip() or str(asset.get("os_family") or "").strip()
    version = str(asset.get("os_version") or "").strip()
    if base and version and version.lower() not in base.lower():
        return f"{base} {version}"
    return base


def _service_label(service: dict) -> str:
    port = service.get("port")
    protocol = str(service.get("protocol") or "tcp").lower()
    label = f"{port}/{protocol}"
    name = str(service.get("service") or "").strip()
    if name:
        label += f" {name.upper()}"
    return label


def _service_sublabel(service: dict) -> str:
    parts = [str(service.get("product") or "").strip(),
             str(service.get("version") or "").strip()]
    return " ".join(part for part in parts if part)


def _asset_node(asset: dict, severity: dict, flags: dict) -> dict:
    return {
        "id": f"asset:{asset['id']}", "label": asset.get("host") or asset["id"],
        "type": "asset", "sublabel": _os_label(asset),
        "host": asset.get("host") or "", "ip": asset.get("ip") or "",
        "os": _os_label(asset),
        "criticality": asset.get("criticality") or "medium",
        "exposure": asset.get("exposure") or "unknown",
        "severity": severity, "kev": int(flags["kev"]), "eol": int(flags["eol"]),
    }


def _service_node(asset: dict, service: dict) -> dict:
    service_id = service.get("id") or (
        f"{asset['id']}-{service.get('port')}-{service.get('protocol') or 'tcp'}")
    return {
        "id": f"service:{service_id}", "label": _service_label(service),
        "type": "service", "sublabel": _service_sublabel(service),
        "source": service.get("source") or "Asset record",
        "host": asset.get("host") or "", "port": service.get("port"),
        "protocol": service.get("protocol") or "tcp",
        "service": service.get("service") or "",
        "product": service.get("product") or "",
        "version": service.get("version") or "",
    }


def _project_node(project_id: str, name: str, sublabel: str) -> dict:
    return {"id": f"project:{project_id}", "label": name or project_id,
            "type": "project", "sublabel": sublabel or config.APP_NAME}


def _domain_targets(project_id: str, scan_id: str | None) -> list[str]:
    if scan_id:
        rows = db.query(
            """SELECT DISTINCT t.kind, t.value FROM targets t
               JOIN scan_targets st ON st.target_id = t.id
               WHERE st.scan_id = ?""", (scan_id,))
    else:
        rows = db.query("SELECT kind, value FROM targets WHERE project_id = ?",
                        (project_id,))
    names: set[str] = set()
    for row in rows:
        value = str(row.get("value") or "").strip()
        kind = str(row.get("kind") or "").lower()
        if not value or kind not in {"domain", "url"}:
            continue
        if kind == "url" or "://" in value:
            try:
                host = urlsplit(value if "://" in value else f"//{value}").hostname or ""
            except ValueError:
                host = ""
        else:
            host = value
        host = host.lower().rstrip(".")
        if host and not host.replace(".", "").isdigit() and ":" not in host:
            names.add(host)
    return sorted(names)


def _discovered_subdomains(project_id: str, scan_id: str | None) -> list[str]:
    where = "scan_id = ?" if scan_id else "project_id = ?"
    params = (scan_id,) if scan_id else (project_id,)
    rows = db.query(
        f"""SELECT DISTINCT host FROM findings
            WHERE {where} AND tool = 'subfinder'
              AND name LIKE 'Subdomain discovered:%' AND host != ''""", params)
    return sorted({str(row.get("host") or "").strip().lower().rstrip(".")
                   for row in rows if row.get("host")})


def _dns_graph(project_node: dict, project_id: str, scan_id: str | None,
               assets: list[dict]) -> tuple[list[dict], list[dict]]:
    """Resolve DNS relationships for domain targets and discovered subdomains."""
    roots = _domain_targets(project_id, scan_id)
    if not roots:
        return [], []
    try:
        from . import dns_records
    except Exception:
        return [], []
    nodes: list[dict] = []
    edges: list[dict] = []
    present = {project_node["id"]}

    def add(node: dict) -> bool:
        if node["id"] in present or len(nodes) >= 100:
            return False
        present.add(node["id"]); nodes.append(node); return True

    def link(source: str, target: str, label: str, kind: str) -> None:
        if source in present and target in present:
            edge = {"source": source, "target": target, "label": label, "kind": kind}
            if edge not in edges:
                edges.append(edge)

    asset_by_ip: dict[str, str] = {}
    asset_by_host: dict[str, str] = {}
    for asset in assets:
        if asset.get("ip"):
            asset_by_ip[str(asset["ip"]).lower()] = f"asset:{asset['id']}"
        if asset.get("host"):
            asset_by_host[str(asset["host"]).lower()] = f"asset:{asset['id']}"

    subdomains = _discovered_subdomains(project_id, scan_id)
    # Resolve only roots synchronously. Resolving every passive subdomain made
    # the first topology request slow enough to hit the API timeout; subdomains
    # are still represented as nodes and can be resolved in a later pass.
    names: list[tuple[str, str]] = [(root, "in-scope domain") for root in roots]
    resolved: dict[str, dict[str, list[str]]] = {}
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(names)))) as pool:
        for name, records in zip([item[0] for item in names],
                                 pool.map(dns_records.resolve, [item[0] for item in names])):
            resolved[name] = records
    for name, sublabel in names:
        records = resolved.get(name) or {}
        node = {"id": f"domain:{name}", "label": name, "type": "domain",
                "sublabel": sublabel, "host": name}
        if add(node):
            link(project_node["id"], node["id"],
                 "scope domain" if sublabel == "in-scope domain" else "subdomain",
                 "scope" if sublabel == "in-scope domain" else "dns")
        for record_type in ("A", "AAAA", "CNAME", "NS", "MX", "TXT"):
            for value in (records.get(record_type) or [])[:4]:
                if record_type in {"A", "AAAA"}:
                    ip = value.strip()
                    ip_node = {"id": f"ip:{ip}", "label": ip, "type": "ip",
                               "sublabel": f"{record_type} record", "ip": ip}
                    if add(ip_node):
                        link(node["id"], ip_node["id"], record_type, "dns")
                    linked = asset_by_ip.get(ip.lower())
                    if linked:
                        link(ip_node["id"], linked, "hosts", "host")
                elif record_type == "CNAME":
                    target = value.strip().lower().rstrip(".")
                    target_id = f"domain:{target}"
                    target_node = {"id": target_id, "label": target, "type": "domain",
                                   "sublabel": "CNAME target", "host": target}
                    if add(target_node):
                        link(node["id"], target_id, "CNAME", "dns")
                else:
                    label = f"{record_type} {value}"
                    record_id = f"dns:{name}:{record_type}:{value[:100]}"
                    if add({"id": record_id, "label": label[:120], "type": "dns",
                            "sublabel": record_type}):
                        link(node["id"], record_id, record_type, "dns")
        # A discovered subdomain may already have been scanned as an asset.
        for asset_host, asset_id in asset_by_host.items():
            if asset_host == name:
                link(node["id"], asset_id, "hosts", "host")
    for sub in subdomains:
        if len(nodes) >= 100:
            break
        node_id = f"domain:{sub}"
        if node_id in present:
            continue
        if add({"id": node_id, "label": sub, "type": "domain",
                "sublabel": "discovered subdomain", "host": sub}):
            link(project_node["id"], node_id, "subdomain", "dns")
    return nodes, edges


# ------------------------------------------------------------------- assembly


def _assemble(project_node: dict, assets: list[dict], declared: list,
              by_asset: dict, by_host: dict, services: dict[str, list[dict]]
              ) -> tuple[list[dict], list[dict]]:
    nodes: list[dict] = []
    edges: list[dict] = []
    present: set[str] = set()

    if not assets:
        return nodes, edges

    def add(node: dict) -> bool:
        if node["id"] in present or len(nodes) >= MAX_NODES:
            return False
        present.add(node["id"])
        nodes.append(node)
        return True

    def link(source: str, target: str, label: str, kind: str) -> None:
        if source in present and target in present:
            edge = {"source": source, "target": target, "label": label, "kind": kind}
            if edge not in edges:
                edges.append(edge)

    add(project_node)

    networks: dict[str, list[dict]] = {str(net): [] for net in declared}
    for asset in assets:
        address = _asset_ip(asset)
        if address is None:
            continue
        networks.setdefault(str(_network_for(address, declared)), []).append(asset)

    ordered_networks = sorted(networks, key=lambda cidr: _network_sort_key(
        ipaddress.ip_network(cidr)))
    included_networks: set[str] = set()
    for cidr in ordered_networks[:MAX_NETWORK_NODES]:
        node = {"id": f"network:{cidr}", "label": cidr, "type": "network",
                "sublabel": "scope", "cidr": cidr}
        if add(node):
            included_networks.add(cidr)
            link(project_node["id"], node["id"], "scope", "scope")

    asset_network = {asset["id"]: cidr for cidr, members in networks.items()
                     for asset in members}

    for asset in sorted(assets, key=lambda item: ((item.get("host") or "").lower(),
                                                  item.get("id") or "")):
        _, severity, flags = _asset_counts(asset, by_asset, by_host)
        node = _asset_node(asset, severity, flags)
        if not add(node):
            break
        link(project_node["id"], node["id"], "assessed", "scope")
        cidr = asset_network.get(asset["id"])
        if cidr in included_networks:
            link(f"network:{cidr}", node["id"], "member", "network")
        for service in (services.get(asset["id"]) or [])[:MAX_SERVICES_PER_ASSET]:
            service_node = _service_node(asset, service)
            if not add(service_node):
                break
            link(node["id"], service_node["id"],
                 f"{service.get('port')}/{service.get('protocol') or 'tcp'}", "service")
    return nodes, edges


# ------------------------------------------------------------------- mermaid


def _clean_inline(value: Any) -> str:
    text = str(value or "")
    for char in "\r\n\t":
        text = text.replace(char, " ")
    text = text.replace('"', "'")
    for char in "[]{}()<>|`":
        text = text.replace(char, " ")
    return " ".join(text.split())[:120]


def _alias(node_id: str, used: set[str]) -> str:
    prefix = _ALIAS_PREFIX.get(node_id.split(":", 1)[0], "node")
    digest = hashlib.sha1(node_id.encode("utf-8")).hexdigest()[:8]
    candidate = f"{prefix}_{digest}"
    suffix = 1
    while candidate in used:
        candidate = f"{prefix}_{digest}{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate


def _severity_class(severity: dict) -> str:
    for sev in ("critical", "high", "medium", "low"):
        if int(severity.get(sev) or 0) > 0:
            return f"sev_{sev}"
    return ""


def _mermaid_label(node: dict) -> str:
    parts = [node.get("label")]
    if node.get("type") in {"asset", "service", "domain", "dns", "ip"}:
        parts.append(node.get("sublabel"))
    cleaned = [text for text in (_clean_inline(part) for part in parts) if text]
    return "<br/>".join(cleaned)


def render_mermaid(nodes: list[dict], edges: list[dict]) -> str:
    """Render a valid ``graph LR`` diagram with unique safe aliases."""
    if not nodes:
        return _EMPTY_MERMAID
    lines = ["graph LR"]
    aliases: dict[str, str] = {}
    used: set[str] = set()
    for node in nodes:
        aliases[node["id"]] = _alias(node["id"], used)
    for node in nodes:
        lines.append(f'  {aliases[node["id"]]}["{_mermaid_label(node)}"]')
    for name, style in _CLASS_DEFS:
        lines.append(f"  classDef {name} {style};")
    for node in nodes:
        alias = aliases[node["id"]]
        lines.append(f"  class {alias} {node['type']};")
        if node.get("type") != "asset":
            continue
        severity_class = _severity_class(node.get("severity") or {})
        if severity_class:
            lines.append(f"  class {alias} {severity_class};")
        if int(node.get("kev") or 0) > 0:
            lines.append(f"  class {alias} kev;")
        if int(node.get("eol") or 0) > 0:
            lines.append(f"  class {alias} eol;")
    for edge in edges:
        source = aliases.get(edge["source"])
        target = aliases.get(edge["target"])
        if not source or not target:
            continue
        label = _clean_inline(edge.get("label"))
        lines.append(f"  {source} -->|{label}| {target}" if label
                     else f"  {source} --> {target}")
    return "\n".join(lines)


# ---------------------------------------------------------------------- scopes


def _payload(scope: dict, stats: dict, nodes: list[dict], edges: list[dict]) -> dict:
    return {"scope": scope, "generated_at": db.now(), "stats": stats,
            "nodes": nodes, "edges": edges,
            "mermaid": render_mermaid(nodes, edges)}


def build_project_topology(project_id: str) -> dict:
    project = db.query_one("SELECT * FROM projects WHERE id = ?", (project_id,))
    if not project:
        raise LookupError("project not found")
    assets = db.query(
        """SELECT * FROM assets WHERE project_id = ?
           ORDER BY host COLLATE NOCASE, id""", (project_id,))
    asset_ids = [asset["id"] for asset in assets]
    services = _services_by_asset(asset_ids)
    from .monitoring import feed_services, merge_services
    for aid, extra in feed_services(project_id).items():
        if aid in asset_ids:
            merge_services(services.setdefault(aid, []), extra)
    by_asset, by_host = _finding_buckets("project_id = ?", [project_id])
    stats = _scope_stats("project_id = ?", [project_id], len(assets),
                         sum(len(items) for items in services.values()))
    project_node = _project_node(project_id, project.get("name") or "",
                                 project.get("client") or "")
    nodes, edges = _assemble(project_node, assets,
                             _declared_networks(project_id, None),
                             by_asset, by_host, services)
    dns_nodes, dns_edges = _dns_graph(project_node, project_id, None, assets)
    if dns_nodes:
        if project_node["id"] not in {node["id"] for node in nodes}:
            nodes.insert(0, project_node)
        known = {node["id"] for node in nodes}
        nodes.extend(node for node in dns_nodes if node["id"] not in known)
        edges.extend(edge for edge in dns_edges if edge not in edges)
    return _payload({
        "type": "project", "id": project_id,
        "name": project.get("name") or project_id, "project_id": project_id,
    }, stats, nodes, edges)


def build_scan_topology(scan_id: str) -> dict:
    scan = db.query_one(
        """SELECT s.*, p.name AS project_name, p.client AS project_client
           FROM scans s LEFT JOIN projects p ON p.id = s.project_id
           WHERE s.id = ?""", (scan_id,))
    if not scan:
        raise LookupError("scan not found")
    project_id = scan["project_id"]
    assets = _scan_asset_rows(scan)
    services = _services_by_asset([asset["id"] for asset in assets])
    by_asset, by_host = _finding_buckets("scan_id = ?", [scan_id])
    stats = _scope_stats("scan_id = ?", [scan_id], len(assets),
                         sum(len(items) for items in services.values()))
    project_node = _project_node(project_id, scan.get("project_name") or "",
                                 scan.get("project_client") or "")
    nodes, edges = _assemble(project_node, assets,
                             _declared_networks(project_id, scan_id),
                             by_asset, by_host, services)
    dns_nodes, dns_edges = _dns_graph(project_node, project_id, scan_id, assets)
    if dns_nodes:
        if project_node["id"] not in {node["id"] for node in nodes}:
            nodes.insert(0, project_node)
        known = {node["id"] for node in nodes}
        nodes.extend(node for node in dns_nodes if node["id"] not in known)
        edges.extend(edge for edge in dns_edges if edge not in edges)
    return _payload({
        "type": "scan", "id": scan_id,
        "name": scan.get("name") or scan_id, "project_id": project_id,
    }, stats, nodes, edges)
