"""Asset inventory API (v3): filters, facets, detail and scan asset view."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Body
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader

from ..core import inventory, monitoring

from .. import config, db
from ..models import AssetUpdate
from ..core.scanning import serialize_finding

router = APIRouter(tags=["assets"])

ASSET_CRITICALITIES = ["critical", "high", "medium", "low"]
ASSET_EXPOSURES = ["external", "internal", "dmz", "partner", "unknown"]
SEVERITIES = list(config.SEVERITIES)

_ASSET_SELECT = """SELECT a.*, p.name AS project_name,
       (SELECT COUNT(*) FROM asset_services sv WHERE sv.asset_id = a.id) AS service_count
    FROM assets a LEFT JOIN projects p ON p.id = a.project_id"""


# Use management observations only to fill missing identity. Keep scan views separate.
_CURRENT = """assets a LEFT JOIN inventory_history i ON i.id=(
    SELECT h.id FROM inventory_history h WHERE h.asset_id=a.id AND h.source='management'
    ORDER BY h.observed DESC,h.id DESC LIMIT 1)"""
_OS = """coalesce(nullif(a.os_name,''),json_extract(i.payload,'$.product'),'')"""
# Distro names that mean "Linux" for filtering and icons. The stored os_family is
# often a distro ("debian", "ubuntu") rather than a family, so a naive equality
# filter on "linux" hid exactly those assets.
_LINUX_DISTROS = (
    "linux", "debian", "ubuntu", "fedora", "centos", "rhel", "red hat", "redhat",
    "rocky", "almalinux", "alma", "alpine", "kali", "arch", "suse", "sles",
    "opensuse", "oracle", "amazon", "gentoo", "slackware", "mageia", "void",
)
_LINUX_IN = ",".join(f"'{name}'" for name in _LINUX_DISTROS)
_LINUX_OS = " OR ".join(f"lower({_OS}) LIKE '{name}%'" for name in _LINUX_DISTROS)

_FAMILY = f"""CASE
    WHEN lower(a.os_family) IN ({_LINUX_IN}) THEN 'linux'
    WHEN lower(a.os_family) LIKE '%windows%' THEN 'windows'
    WHEN lower(a.os_family) LIKE '%mac%' OR lower(a.os_family) LIKE '%os x%' THEN 'macos'
    WHEN lower(a.os_family) NOT IN ('','unknown','other') THEN lower(a.os_family)
    WHEN lower({_OS}) LIKE '%windows%' THEN 'windows'
    WHEN {_LINUX_OS} THEN 'linux'
    WHEN lower({_OS}) LIKE 'macos%' OR lower({_OS}) LIKE 'mac os%' THEN 'macos'
    WHEN coalesce(a.os_name,'')='' THEN coalesce(json_extract(i.payload,'$.platform'),'unknown')
    ELSE 'unknown' END"""

# The specific distribution stays visible separately from the family bucket.
_DISTRO = f"""CASE
    WHEN lower(a.os_family) NOT IN ('','unknown','other') THEN lower(a.os_family)
    WHEN {_LINUX_OS} OR lower({_OS}) LIKE '%windows%' OR lower({_OS}) LIKE 'mac%'
      THEN lower({_OS})
    ELSE '' END"""
_CURRENT_SELECT = f"""SELECT a.*, p.name AS project_name, {_FAMILY} AS family_hint,
    {_DISTRO} AS distro_hint,
    {_OS} AS system_name, CASE WHEN coalesce(a.os_name,'')=''
    THEN json_extract(i.payload,'$.release') ELSE a.os_version END AS system_version,
    CASE WHEN coalesce(a.os_name,'')='' AND i.id IS NOT NULL THEN 'management'
         ELSE a.source END AS system_source
    FROM {_CURRENT} LEFT JOIN projects p ON p.id=a.project_id"""


def _asset_row(asset_id: str) -> dict:
    row = db.query_one(f"{_CURRENT_SELECT} WHERE a.id = ?", (asset_id,))
    if not row:
        raise HTTPException(404, "asset not found")
    return row


def serialize_service(row: dict) -> dict:
    return {
        "id": row["id"], "asset_id": row["asset_id"], "port": row.get("port"),
        "protocol": row.get("protocol") or "tcp", "service": row.get("service") or "",
        "product": row.get("product") or "", "version": row.get("version") or "",
        "banner": row.get("banner") or "", "cpe": db.loads(row.get("cpe"), []),
        "state": row.get("state") or "open",
        "first_seen": row.get("first_seen"), "last_seen": row.get("last_seen"),
    }


def _severity_template() -> dict:
    return {sev: 0 for sev in SEVERITIES}


def _finding_buckets(project_ids: list[str]) -> tuple[dict, dict]:
    """(by asset_id, by (project_id, host)) finding/severity counts, FP excluded.

    Findings linked to an asset via ``asset_id`` are counted there; only
    unlinked findings fall back to host matching, so nothing is double counted.
    """
    if not project_ids:
        return {}, {}
    marks = ",".join("?" for _ in project_ids)
    rows = db.query(
        f"""SELECT project_id, asset_id, lower(host) AS host, severity, COUNT(*) AS c,
                   SUM(eol) AS eol, SUM(kev) AS kev,
                   SUM(CASE WHEN patch_status != '' THEN 1 ELSE 0 END) AS patchable
            FROM findings WHERE project_id IN ({marks}) AND status != 'false_positive'
            GROUP BY project_id, asset_id, lower(host), severity""", project_ids)
    by_asset: dict[str, dict] = {}
    by_host: dict[tuple, dict] = {}

    def _bucket(store: dict, key) -> dict:
        entry = store.setdefault(key, {"findings": 0, "severity": _severity_template(),
                                       "eol": 0, "kev": 0, "patchable": 0})
        return entry

    for row in rows:
        count = int(row["c"])
        sev = row["severity"] if row["severity"] in SEVERITIES else "info"
        if row.get("asset_id"):
            entry = _bucket(by_asset, row["asset_id"])
        else:
            entry = _bucket(by_host, (row["project_id"], row.get("host") or ""))
        entry["findings"] += count
        entry["severity"][sev] += count
        entry["eol"] += int(row.get("eol") or 0)
        entry["kev"] += int(row.get("kev") or 0)
        entry["patchable"] += int(row.get("patchable") or 0)
    return by_asset, by_host


def _counts_for(row: dict, by_asset: dict, by_host: dict) -> tuple[int, dict]:
    entry = by_asset.get(row["id"])
    host_entry = by_host.get((row["project_id"], (row.get("host") or "").lower()))
    findings = int((entry or {}).get("findings") or 0) + int((host_entry or {}).get("findings") or 0)
    severity = _severity_template()
    flags = {"eol": 0, "kev": 0, "patchable": 0}
    for source in (entry, host_entry):
        for sev, count in ((source or {}).get("severity") or {}).items():
            severity[sev] = severity.get(sev, 0) + int(count)
        for flag in flags:
            flags[flag] += int((source or {}).get(flag) or 0)
    return findings, severity, flags


def serialize_asset(row: dict, by_asset: dict | None = None,
                    by_host: dict | None = None) -> dict:
    findings, severity, flags = _counts_for(row, by_asset or {}, by_host or {})
    return {
        "id": row["id"], "project_id": row["project_id"],
        "project_name": row.get("project_name") or "",
        "host": row.get("host") or "", "ip": row.get("ip") or "",
        "hostname": row.get("hostname") or "",
        "os_family": row.get("family_hint") or row.get("os_family") or "",
        "os_distro": row.get("distro_hint") or row.get("os_family") or "",
        "os_name": row.get("system_name", row.get("os_name")) or "",
        "os_source": row.get("system_source") or "",
        "os_version": row.get("system_version", row.get("os_version")) or "",
        "os_accuracy": int(row.get("os_accuracy") or 0),
        "owner": row.get("owner") or "",
        "criticality": row.get("criticality") or "medium",
        "exposure": row.get("exposure") or "external",
        "source": row.get("source") or "",
        "tags": db.loads(row.get("tags"), []),
        "service_count": int(row.get("service_count") or 0),
        "finding_count": findings, "severity": severity,
        "eol": int(flags["eol"]), "kev": int(flags["kev"]),
        "patchable": int(flags["patchable"]),
        "first_seen": row.get("first_seen"), "last_seen": row.get("last_seen"),
        "created_at": row.get("created_at"), "updated_at": row.get("updated_at"),
    }


# ------------------------------------------------------------------ filters


def _conditions(project_id: str | None, q: str | None, os_family: str | None,
                criticality: str | None, exposure: str | None) -> list[tuple[str, str, list]]:
    conditions: list[tuple[str, str, list]] = []
    if project_id:
        conditions.append(("project", "a.project_id = ?", [project_id]))
    if q:
        like = f"%{q}%"
        conditions.append(("q", "(a.host LIKE ? OR a.ip LIKE ? OR a.hostname LIKE ? "
                                f"OR a.owner LIKE ? OR {_OS} LIKE ?)", [like] * 5))
    families = [value.lower() for value in db.parse_csv(os_family)]
    if families:
        conditions.append(("os_family", f"({_FAMILY}) IN "
                                        f"({','.join('?' for _ in families)})", families))
    levels = [value.lower() for value in db.parse_csv(criticality)]
    if levels:
        conditions.append(("criticality", f"lower(a.criticality) IN "
                                          f"({','.join('?' for _ in levels)})", levels))
    exposures = [value.lower() for value in db.parse_csv(exposure)]
    if exposures:
        conditions.append(("exposure", f"lower(a.exposure) IN "
                                       f"({','.join('?' for _ in exposures)})", exposures))
    return conditions


def _facet_counts(conditions: list[tuple[str, str, list]], column: str,
                  exclude: str, template: dict | None = None) -> dict:
    facet = dict(template or {})
    clause, params = db.build_where(conditions, exclude=exclude)
    field = _FAMILY if column == "os_family" else f"lower(a.{column})"
    rows = db.query(f"SELECT {field} AS k, COUNT(*) AS c FROM {_CURRENT} {clause} GROUP BY k", params)
    for row in rows:
        key = row["k"] or "unknown"
        facet[key] = facet.get(key, 0) + int(row["c"])
    return facet


def _project_facet(conditions: list[tuple[str, str, list]]) -> dict:
    clause, params = db.build_where(conditions, exclude="project")
    rows = db.query(f"SELECT a.project_id AS id, p.name AS name, COUNT(*) AS c "
                    f"FROM {_CURRENT} LEFT JOIN projects p ON p.id = a.project_id "
                    f"{clause} GROUP BY a.project_id, p.name ORDER BY c DESC", params)
    return {row["id"]: {"id": row["id"], "name": row["name"] or "",
                        "count": int(row["c"])} for row in rows}


def facets(conditions: list[tuple[str, str, list]]) -> dict:
    return {
        "os_family": _facet_counts(conditions, "os_family", "os_family"),
        "criticality": _facet_counts(conditions, "criticality", "criticality",
                                     {key: 0 for key in ASSET_CRITICALITIES}),
        "exposure": _facet_counts(conditions, "exposure", "exposure",
                                  {key: 0 for key in ASSET_EXPOSURES}),
        "project": _project_facet(conditions),
    }


# --------------------------------------------------------------------- API


@router.get("/assets")
def list_assets(project_id: str | None = None, q: str | None = None,
                os_family: str | None = None, criticality: str | None = None,
                exposure: str | None = None, limit: int = 100, offset: int = 0):
    limit = max(1, min(500, int(limit or 100)))
    offset = max(0, int(offset or 0))
    conditions = _conditions(project_id, q, os_family, criticality, exposure)
    clause, params = db.build_where(conditions)
    total_row = db.query_one(f"""SELECT COUNT(*) AS c,
        COUNT(CASE WHEN lower(a.exposure)='external' THEN 1 END) AS external,
        COUNT(CASE WHEN trim(coalesce(a.owner,''))='' THEN 1 END) AS unassigned,
        COUNT(CASE WHEN ({_FAMILY}) IN ('unknown','') THEN 1 END) AS unknown_os
        FROM {_CURRENT} {clause}""", params)
    total = int(total_row["c"]) if total_row else 0
    rows = db.query(f"{_CURRENT_SELECT} {clause} "
                    f"ORDER BY a.last_seen DESC, a.host COLLATE NOCASE, a.id "
                    f"LIMIT ? OFFSET ?", (*params, limit, offset))
    by_asset, by_host = _finding_buckets(sorted({row["project_id"] for row in rows}))
    items = [serialize_asset(row, by_asset, by_host) for row in rows]
    by_id = {a["id"]: [] for a in items}
    if by_id:
        marks = ",".join("?" for _ in by_id)
        for service in db.query(f"""SELECT asset_id,port,protocol,service,product,version,state
                FROM asset_services WHERE asset_id IN ({marks})""", list(by_id)):
            by_id[service["asset_id"]].append(service)
    for pid in {a["project_id"] for a in items}:
        extra = monitoring.feed_services(pid)
        for asset in items:
            if asset["project_id"] != pid:
                continue
            services = by_id[asset["id"]]
            monitoring.merge_services(services, extra.get(asset["id"], {}))
            asset.update(service_count=len(services), service_preview=services[:4])
    return {"items": items, "total": total, "limit": limit, "offset": offset,
            "facets": facets(conditions), "summary": {k: v for k, v in total_row.items() if k != "c"}}


@router.get("/assets/{asset_id}")
def get_asset(asset_id: str):
    row = _asset_row(asset_id)
    services = [serialize_service(item) for item in db.query(
        "SELECT * FROM asset_services WHERE asset_id = ? ORDER BY port, protocol", (asset_id,))]
    findings_rows = db.query(
        """SELECT * FROM findings
           WHERE project_id = ? AND status != 'false_positive'
             AND (asset_id = ? OR (COALESCE(asset_id, '') = '' AND lower(host) = lower(?)))
           ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC,
                COALESCE(risk_score, 0) DESC, created_at DESC""",
        (row["project_id"], asset_id, row["host"]))
    by_asset, by_host = _finding_buckets([row["project_id"]])
    asset = serialize_asset(row, by_asset, by_host)
    from ..core.policies import Review
    review = Review(row["project_id"])
    asset["os_support"] = review.lookup("os",asset["os_name"],asset["os_version"])
    monitoring.merge_services(services, monitoring.feed_services(row["project_id"]).get(asset_id, {}))
    asset["service_count"] = len(services)
    for service in services:
        service["support"] = review.lookup("service",service["product"],service["version"])
    asset["services"] = services
    asset["findings"] = [serialize_finding(item) for item in findings_rows]
    return asset


@router.patch("/assets/{asset_id}")
def update_asset(asset_id: str, payload: AssetUpdate):
    row = _asset_row(asset_id)
    data = payload.model_dump(exclude_unset=True)
    update: dict = {}
    if data.get("owner") is not None:
        update["owner"] = str(data["owner"]).strip()[:120]
    if data.get("criticality") is not None:
        update["criticality"] = str(data["criticality"]).lower()
    if data.get("exposure") is not None:
        update["exposure"] = str(data["exposure"]).lower()
    if data.get("tags") is not None:
        update["tags"] = db.dumps([str(tag)[:40] for tag in data["tags"]][:20])
    if not update:
        raise HTTPException(400, "nothing to update")
    update["updated_at"] = db.now()
    db.update("assets", asset_id, update)
    db.audit("asset.updated", f"{asset_id} {row.get('host') or ''} "
             f"fields={','.join(k for k in update if k != 'updated_at')}"[:300],
             project_id=row["project_id"])
    return get_asset(asset_id)


# ------------------------------------------------------- scan asset view


def _summary_assets(scan_id: str) -> list[dict]:
    found: list[dict] = []
    for step in db.query("SELECT summary FROM scan_steps WHERE scan_id = ?", (scan_id,)):
        summary = db.loads(step.get("summary"), {})
        records = summary.get("assets") if isinstance(summary, dict) else None
        for record in records or []:
            if isinstance(record, dict) and str(record.get("host") or "").strip():
                found.append(record)
    return found


def scan_assets(scan_id: str) -> dict:
    scan = db.query_one("SELECT * FROM scans WHERE id = ?", (scan_id,))
    if not scan:
        raise HTTPException(404, "scan not found")
    project_id = scan["project_id"]
    finding_rows = db.query(
        "SELECT DISTINCT asset_id, lower(host) AS host FROM findings WHERE scan_id = ?",
        (scan_id,))
    hosts = {row["host"] for row in finding_rows if row["host"]}
    asset_ids = {row["asset_id"] for row in finding_rows if row["asset_id"]}
    for record in _summary_assets(scan_id):
        hosts.add(str(record["host"]).lower())
        if record.get("asset_id"):
            asset_ids.add(str(record["asset_id"]))

    # Assets ingested by this scan carry `source = scan:<id>`; findings and
    # step summaries cover scans ingested by older versions.
    clauses, params = ["a.source = ?"], [scan_id]
    if asset_ids:
        clauses.append(f"a.id IN ({','.join('?' for _ in asset_ids)})")
        params.extend(sorted(asset_ids))
    if hosts:
        clauses.append(f"lower(a.host) IN ({','.join('?' for _ in hosts)})")
        params.extend(sorted(hosts))
    rows = db.query(f"{_ASSET_SELECT} WHERE a.project_id = ? AND ({' OR '.join(clauses)}) "
                    f"ORDER BY a.host COLLATE NOCASE", (project_id, *params))
    known = {row["host"].lower() for row in rows}
    for record in _summary_assets(scan_id):
        host = str(record.get("host") or "").strip()
        if not host or host.lower() in known:
            continue
        # Asset ingest may not have run yet: expose the observed record.
        rows.append({
            "id": record.get("asset_id") or "", "project_id": project_id,
            "project_name": "", "host": host, "ip": record.get("ip") or "",
            "hostname": record.get("hostname") or "",
            "os_family": record.get("os_family") or "",
            "os_name": record.get("os_name") or "",
            "os_version": record.get("os_version") or "",
            "os_accuracy": record.get("os_accuracy") or 0, "owner": "",
            "criticality": record.get("criticality") or "medium",
            "exposure": record.get("exposure") or "external", "source": scan_id,
            "tags": db.dumps([]), "service_count": len(record.get("services") or []),
            "first_seen": scan.get("started_at"), "last_seen": scan.get("finished_at"),
            "created_at": None, "updated_at": None,
        })
        known.add(host.lower())
    by_asset, by_host = _finding_buckets([project_id])
    items = [serialize_asset(row, by_asset, by_host) for row in rows]
    return {"scan_id": scan_id, "project_id": project_id, "items": items, "total": len(items)}


@router.post("/assets/{asset_id}/inventory")
def add_inventory(asset_id: str, snapshot: inventory.Snapshot):
    """Import normalized management evidence. The API key identifies the operator only."""
    asset = _asset_row(asset_id)
    try:
        return {"id": inventory.save(asset, snapshot)}
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/assets/{asset_id}/inventory")
def get_inventory(asset_id: str, source: Literal["management", "ssh", "xccdf", "oval"] = "management",
                  q: str = Query("", max_length=200), limit: int = Query(100, ge=1, le=500),
                  offset: int = Query(0, ge=0),
                  view: Literal["all", "updates", "advisories", "expired", "changes", "unmapped", "mismatch"] = "all"):
    """Read the latest source-specific snapshot, its baseline and software changes."""
    _asset_row(asset_id)
    data = inventory.current(asset_id, source)
    if not data:
        return {"snapshot": None, "items": [], "total": 0}
    items = data.pop("packages")
    removed = data.pop("removed")
    data["totals"]["removed"] = len(removed)
    if view == "changes":
        items = [p for p in items if p["change"] in {"added", "changed"}]
        items.extend(dict(p, change="removed") for p in removed)
    elif view in {"unmapped","mismatch"}:
        wanted = "unmapped" if view=="unmapped" else "version mismatch"
        items=[p for p in items if p.get("policy","unmapped")==wanted]
    elif view != "all":
        field = {"updates": "update_version", "advisories": "advisories", "expired": "past_support"}[view]
        items = [p for p in items if p[field]]
    if q:
        items = [p for p in items if q.casefold() in (p["name"] + " " + p["version"] +
                                                      " " + " ".join(p["advisories"])).casefold()]
    return {"snapshot": data, "items": items[offset:offset + limit], "total": len(items)}


@router.get("/projects/{project_id}/inventory")
def monitor(project_id: str, stale_days: int = Query(7, ge=1, le=3650)):
    """Freshness of the last package observation, including assets with no history."""
    if not db.query_one("SELECT id FROM projects WHERE id=?", (project_id,)):
        raise HTTPException(404, "project not found")
    rows = db.query("""SELECT a.id,a.host,a.owner,a.last_seen,
             (SELECT MAX(observed) FROM inventory_history h WHERE h.asset_id=a.id
              AND json_array_length(h.payload,'$.packages')>0) AS collected
             FROM assets a WHERE project_id=? ORDER BY collected,a.host""", (project_id,))
    now = datetime.now(timezone.utc)
    counts = {"missing": 0, "stale": 0, "recent": 0}
    for row in rows:
        stamp = row["collected"]
        age = (now - datetime.fromisoformat(stamp)).days if stamp else None
        state = "missing" if age is None else "stale" if age >= stale_days else "recent"
        row.update(state=state, age_days=age)
        counts[state] += 1
    return {"items": rows, "counts": counts, "stale_days": stale_days}


@router.get("/assets/{asset_id}/inventory/report", response_class=HTMLResponse)
def inventory_report(asset_id: str, source: Literal["management", "ssh", "xccdf", "oval"] = "management"):
    """Download a self-contained, printable inventory review."""
    asset = _asset_row(asset_id)
    data = inventory.current(asset_id, source)
    if not data:
        raise HTTPException(404, "No inventory for this source")
    env = Environment(loader=FileSystemLoader(config.BASE_DIR / "app" / "templates"), autoescape=True)
    html = env.get_template("inventory.html").render(asset=asset, s=data, generated=db.now())
    return HTMLResponse(html, headers={
        "Content-Disposition": f'attachment; filename="inventory-{data["id"]}.html"',
        "Cache-Control": "no-store",
    })


@router.post("/assets/{asset_id}/inventory/xccdf")
def add_audit(asset_id: str, xml: str = Body(embed=True, max_length=4_194_304)):
    """Import a single offline XCCDF result for a registered project profile."""
    from ..core.audit_import import ingest
    asset = _asset_row(asset_id)
    try:
        return ingest(asset, xml)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/assets/{asset_id}/inventory/oval")
def add_oval(asset_id: str, xml: str = Body(embed=True, max_length=4_194_304)):
    from ..core.audit_import import ingest_oval
    try:
        return ingest_oval(_asset_row(asset_id), xml)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/assets/{asset_id}/inventory/scap")
def add_scap(asset_id: str, xml: str = Body(embed=True, max_length=4_194_304)):
    """Import a single-host XML result or combined ARF in one transaction."""
    from ..core.audit_import import ingest_scap
    try:
        return ingest_scap(_asset_row(asset_id), xml)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
