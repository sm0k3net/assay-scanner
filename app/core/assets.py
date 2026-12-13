"""Asset inventory ingestion.

Turns the per-tool ``summary["assets"]`` records (nmap, credentialed SSH, ...)
into de-duplicated rows in ``assets``/``asset_services`` and links findings to
the asset they were observed on.

Identity rules from CONTRACT-v3: an asset is unique per ``(project_id, host)``
and a service is unique per ``(asset_id, port, protocol)``. Operator-owned
columns (``owner``, ``criticality``, ``tags``) are never overwritten by a scan,
and re-running ingestion for the same scan is idempotent.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Iterable
from urllib.parse import urlsplit

from .. import db
from .service_identity import normalize_service


def ingest_scan_assets(project_id: str, scan_id: str, shared: dict | None = None,
                       step_summaries: Any = None) -> int:
    """Upsert every asset observed by a scan and return the number touched.

    ``shared`` is the pipeline's shared context, ``step_summaries`` the list of
    ``scan_steps`` rows (or a ``{key: summary}`` mapping). Never raises for a
    single malformed record; the caller treats this as best-effort finalization.
    """
    try:
        db.init_db()
    except Exception:
        pass
    records = collect_asset_records(shared, step_summaries)
    if not records:
        return 0
    project = _project(project_id)
    now = db.now()
    service_index = _flat_services(shared)
    touched: dict[str, dict] = {}

    for record in records:
        host = canonical_host(record.get("host") or record.get("ip") or "")
        if not host:
            continue
        try:
            asset = _upsert_asset(project_id, scan_id, record, host, project, now)
        except Exception:
            continue
        if not asset:
            continue
        asset_id = asset["id"]
        touched[host] = {**record, "host": host, "id": asset_id}
        software = (shared or {}).get("software_snapshots", {}).get(host)
        if software and not db.query_one(
                "SELECT id FROM inventory_history WHERE scan_id=? AND asset_id=?", (scan_id, asset_id)):
            from .inventory import Snapshot, save
            # The SSH adapter caps output and coalesces package architectures.
            # Never use an absence here to infer a removal.
            try:
                snapshot = Snapshot(host=host, platform="linux", observed_at=now,
                                    complete=False, **software)
            except (TypeError, ValueError):
                db.audit("inventory.rejected", f"Invalid software snapshot for {asset_id}",
                         scan_id=scan_id, project_id=project_id)
            else:
                save(asset, snapshot, scan_id=scan_id)
        services = list(record.get("services") or [])
        services.extend(service_index.get(host) or [])
        seen: set[tuple[int, str]] = set()
        for service in services:
            try:
                key = (int(service.get("port") or 0), str(service.get("protocol") or "tcp"))
            except (TypeError, ValueError):
                continue
            if key[0] <= 0 or key in seen:
                continue
            seen.add(key)
            try:
                _upsert_service(asset_id, service, now)
            except Exception:
                continue

    _attach_findings(scan_id, touched)
    return len(touched)


# ------------------------------------------------------------------- collection

def canonical_host(value: Any) -> str:
    """Canonical host key: lower-case, no scheme/port/brackets, no trailing dot."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            text = urlsplit(text).hostname or ""
        except ValueError:
            text = ""
    text = text.strip().strip("[]").rstrip(".").lower()
    # Defensive: drop a stray :port from "host:8080" (never IPv6 here).
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text


def collect_asset_records(shared: dict | None, step_summaries: Any) -> list[dict]:
    """Merge ``shared["assets"]`` and every tool's ``summary["assets"]``."""
    merged: dict[str, dict] = {}

    def add(record: Any) -> None:
        if not isinstance(record, dict):
            return
        host = canonical_host(record.get("host") or record.get("ip") or "")
        if not host:
            return
        clean = {key: value for key, value in record.items() if value not in (None, "")}
        clean["host"] = host
        existing = merged.get(host)
        if not existing:
            merged[host] = {**clean, "services": list(record.get("services") or [])}
            return
        for key, value in clean.items():
            if key == "services":
                existing.setdefault("services", []).extend(value or [])
            elif not existing.get(key):
                existing[key] = value
        accuracy = _int_value(clean.get("os_accuracy"))
        if accuracy > _int_value(existing.get("os_accuracy")):
            for key in ("os_family", "os_name", "os_version"):
                existing[key] = clean.get(key, "")
            existing["os_accuracy"] = accuracy

    if isinstance(shared, dict):
        for record in shared.get("assets") or []:
            add(record)
    for summary in _iter_summaries(step_summaries):
        for record in summary.get("assets") or []:
            add(record)
    # De-duplicate service entries inside each merged record.
    for record in merged.values():
        seen: set[tuple[int, str]] = set()
        unique: list[dict] = []
        for service in record.get("services") or []:
            try:
                key = (int(service.get("port") or 0), str(service.get("protocol") or "tcp"))
            except (TypeError, ValueError, AttributeError):
                continue
            if key[0] <= 0 or key in seen:
                continue
            seen.add(key)
            unique.append(service)
        record["services"] = unique
    return list(merged.values())


def _int_value(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _iter_summaries(step_summaries: Any) -> Iterable[dict]:
    if not step_summaries:
        return []
    items: list[Any]
    if isinstance(step_summaries, dict):
        items = list(step_summaries.values())
    elif isinstance(step_summaries, (list, tuple)):
        items = list(step_summaries)
    else:
        return []
    out: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        summary = item.get("summary", item)
        if isinstance(summary, str):
            summary = db.loads(summary, {})
        if isinstance(summary, dict):
            out.append(summary)
    return out


def _flat_services(shared: dict | None) -> dict[str, list[dict]]:
    """Index ``shared["services"]`` rows (host, port, service, product, version)."""
    index: dict[str, list[dict]] = {}
    if not isinstance(shared, dict):
        return index
    for row in shared.get("services") or []:
        if not isinstance(row, dict):
            continue
        host = canonical_host(row.get("host"))
        if not host or not row.get("port"):
            continue
        index.setdefault(host, []).append({
            "port": row.get("port"), "protocol": row.get("protocol") or "tcp",
            "service": row.get("service") or "", "service_raw": row.get("service_raw") or "",
            "product": row.get("product") or "", "product_key": row.get("product_key") or "",
            "version": row.get("version") or "", "banner": row.get("banner") or "",
            "cpe": row.get("cpe") or [],
            "identity_confidence": row.get("identity_confidence") or "",
        })
    return index


# --------------------------------------------------------------------- upserts

def _project(project_id: str) -> dict:
    try:
        return db.query_one("SELECT * FROM projects WHERE id = ?", (project_id,)) or {}
    except Exception:
        return {}


def _upsert_asset(project_id: str, scan_id: str, record: dict, host: str,
                  project: dict, now: str) -> dict | None:
    existing = db.query_one(
        "SELECT * FROM assets WHERE project_id = ? AND host = ?", (project_id, host))
    ip = str(record.get("ip") or "").strip()
    hostname = str(record.get("hostname") or "").strip()
    os_family = str(record.get("os_family") or "").strip()[:80]
    os_name = str(record.get("os_name") or "").strip()[:160]
    os_version = str(record.get("os_version") or "").strip()[:120]
    try:
        os_accuracy = int(record.get("os_accuracy") or 0)
    except (TypeError, ValueError):
        os_accuracy = 0
    if existing:
        updates: dict[str, Any] = {"last_seen": now, "updated_at": now}
        if ip and ip != existing.get("ip"):
            updates["ip"] = ip[:120]
        if hostname and hostname != existing.get("hostname"):
            updates["hostname"] = hostname[:300]
        if os_family and not existing.get("os_family"):
            updates["os_family"] = os_family
        if os_name and not existing.get("os_name"):
            updates["os_name"] = os_name
        if os_version and not existing.get("os_version"):
            updates["os_version"] = os_version
        if os_accuracy > int(existing.get("os_accuracy") or 0):
            updates.update(os_accuracy=os_accuracy, os_family=os_family,
                           os_name=os_name, os_version=os_version)
        db.update("assets", existing["id"], updates)
        return {**existing, **updates}

    asset = {
        "id": db.uid("ast_"), "project_id": project_id, "host": host[:300],
        "ip": ip[:120], "hostname": hostname[:300],
        "os_family": os_family, "os_name": os_name, "os_version": os_version,
        "os_accuracy": os_accuracy, "owner": "",
        "criticality": str(project.get("criticality") or "medium")[:40],
        "exposure": exposure_for(host, ip, project),
        "source": f"scan:{scan_id}"[:200], "tags": "[]",
        "first_seen": now, "last_seen": now, "created_at": now, "updated_at": now,
    }
    db.insert("assets", asset)
    return asset


def _upsert_service(asset_id: str, service: dict, now: str) -> None:
    protocol = str(service.get("protocol") or "tcp").strip()[:20] or "tcp"
    port = int(service.get("port") or 0)
    identity = normalize_service(service.get("service") or service.get("service_raw"),
                                 service.get("product"), service.get("version"),
                                 service.get("cpe"), service.get("banner"))
    cpe = identity["cpe"]
    if isinstance(cpe, str):
        cpe = [cpe]
    cpe_json = db.dumps([str(item)[:200] for item in cpe if item][:20])
    banner = str(service.get("banner") or "")[:500]
    product = identity["product_raw"][:200]
    version = identity["version"][:120]
    name = identity["service"][:120]
    service_raw = identity["service_raw"][:120]
    product_key = identity["product_key"][:120]
    identity_confidence = identity["identity_confidence"][:20]
    row = db.query_one(
        "SELECT * FROM asset_services WHERE asset_id = ? AND port = ? AND protocol = ?",
        (asset_id, port, protocol))
    if row:
        updates: dict[str, Any] = {"last_seen": now}
        for column, value in (("service", name), ("service_raw", service_raw),
                              ("product", product), ("product_key", product_key),
                              ("version", version), ("identity_confidence", identity_confidence),
                              ("banner", banner)):
            if value and value != row.get(column):
                updates[column] = value
        if cpe_json != "[]" and cpe_json != (row.get("cpe") or "[]"):
            updates["cpe"] = cpe_json
        if service.get("state"):
            updates["state"] = str(service["state"])[:20]
        db.update("asset_services", row["id"], updates)
        return
    db.insert("asset_services", {
        "id": db.uid("svc_"), "asset_id": asset_id, "port": port,
        "protocol": protocol, "service": name, "service_raw": service_raw,
        "product": product, "product_key": product_key, "version": version,
        "identity_confidence": identity_confidence, "banner": banner, "cpe": cpe_json,
        "state": str(service.get("state") or "open")[:20],
        "first_seen": now, "last_seen": now,
    })


# ------------------------------------------------------------------ findings

def _attach_findings(scan_id: str, touched: dict[str, dict]) -> None:
    if not touched:
        return
    for host, record in touched.items():
        keys = {host}
        for field in ("hostname", "ip"):
            value = canonical_host(record.get(field))
            if value:
                keys.add(value)
        values = sorted(keys)
        placeholders = ", ".join("?" for _ in values)
        try:
            db.execute(
                "UPDATE findings SET asset_id = ? WHERE scan_id = ? "
                f"AND (LOWER(host) IN ({placeholders}) OR LOWER(target) IN ({placeholders}))",
                (record["id"], scan_id, *values, *values))
        except Exception:
            continue


# ------------------------------------------------------------------- exposure

def exposure_for(host: str, ip: str = "", project: dict | None = None) -> str:
    """Project exposure wins; otherwise a private/loopback address is internal."""
    project_exposure = str((project or {}).get("exposure") or "").strip().lower()
    if project_exposure in {"internal", "external"}:
        return project_exposure
    candidate = str(ip or host or "").strip()
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        # A hostname without an address: assume internet-routable.
        return "external"
    if address.is_private or address.is_loopback or address.is_link_local:
        return "internal"
    return "external"
