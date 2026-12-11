"""Scan deltas: new / recurring / resolved / untested findings (v3).

A finding is identified across scans by ``fingerprint``. The baseline is the
most recent *completed* scan of the same project created before the scan being
inspected. A baseline finding missing from the current scan is only marked
``resolved`` when the current scan completed, its tool coverage includes the
finding's tool and the asset is still in project scope; otherwise it is
``untested`` (absence of evidence is not evidence of absence).
"""
from __future__ import annotations

from typing import Any

from .. import db
from .scanning import serialize_finding


def scan_row(scan_id: str) -> dict | None:
    return db.query_one("SELECT * FROM scans WHERE id = ?", (scan_id,))


def previous_completed_scan(project_id: str, scan_id: str) -> dict | None:
    """Latest completed scan of the project created before ``scan_id``."""
    current = scan_row(scan_id)
    if not current:
        return None
    return db.query_one(
        """SELECT * FROM scans
           WHERE project_id = ? AND id != ? AND status = 'completed'
             AND (created_at < ? OR (created_at = ? AND id < ?))
           ORDER BY created_at DESC, id DESC LIMIT 1""",
        (project_id, scan_id, current["created_at"], current["created_at"], scan_id),
    )


def scan_tools(scan: dict) -> set[str]:
    """Tools that actually ran (completed steps), falling back to enabled_tools."""
    tools: set[str] = set()
    for row in db.query(
            "SELECT tool, summary FROM scan_steps WHERE scan_id = ? AND status = 'completed' "
            "AND tool IS NOT NULL AND tool != ''", (scan["id"],)):
        # A completed credential step that could not authenticate did not cover
        # the credential-only findings: absence must stay "untested", not resolved.
        if row["tool"] == "ssh_inventory":
            if not (db.loads(row.get("summary"), {}) or {}).get("authenticated"):
                continue
        tools.add(row["tool"])
    if not tools:
        tools = {str(t) for t in db.loads(scan.get("enabled_tools"), []) if t}
    return tools


def host_in_scope(project_id: str, host: str) -> bool:
    """An asset is in scope when the inventory or a project target covers it."""
    host = (host or "").strip().lower()
    if not host:
        return False
    if db.query_one("SELECT 1 AS x FROM assets WHERE project_id = ? AND lower(host) = ?",
                    (project_id, host)):
        return True
    for row in db.query("SELECT value FROM targets WHERE project_id = ?", (project_id,)):
        value = str(row.get("value") or "").strip().lower()
        if not value:
            continue
        if host == value or host.endswith("." + value):
            return True
        if value.startswith(("http://", "https://")):
            from urllib.parse import urlsplit

            try:
                netloc_host = (urlsplit(value).hostname or "").lower()
            except ValueError:
                netloc_host = ""
            if netloc_host and (host == netloc_host or host.endswith("." + netloc_host)):
                return True
    return False


def finding_history(project_id: str, scan_id: str) -> dict[str, dict]:
    """Fingerprint history from the previous completed scan (empty if none)."""
    baseline = previous_completed_scan(project_id, scan_id)
    if not baseline:
        return {}
    rows = db.query(
        "SELECT fingerprint, first_seen, scan_count FROM findings "
        "WHERE scan_id = ? AND fingerprint != ''", (baseline["id"],))
    history: dict[str, dict] = {}
    for row in rows:
        fp = row["fingerprint"]
        entry = history.setdefault(fp, {"first_seen": row.get("first_seen"),
                                       "scan_count": int(row.get("scan_count") or 1)})
        entry["scan_count"] = max(entry["scan_count"], int(row.get("scan_count") or 1))
        if row.get("first_seen") and (
                not entry.get("first_seen") or row["first_seen"] < entry["first_seen"]):
            entry["first_seen"] = row["first_seen"]
    return history


def persist_history(project_id: str, scan_id: str) -> dict:
    """Context for ``pipeline._persist_findings`` (baseline fingerprint map)."""
    return {"baseline_scan_id": (previous_completed_scan(project_id, scan_id) or {}).get("id"),
            "fingerprints": finding_history(project_id, scan_id)}


def _rows(scan_id: str) -> dict[str, dict]:
    items: dict[str, dict] = {}
    for row in db.query("SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)):
        items[row["fingerprint"] or row["id"]] = row
    return items


def compare(scan_id: str) -> dict:
    """Delta of the current scan vs. the previous completed scan in its project."""
    scan = scan_row(scan_id)
    if not scan:
        raise ValueError("scan not found")
    project_id = scan["project_id"]
    baseline = previous_completed_scan(project_id, scan_id)
    current = _rows(scan_id)
    baseline_items = _rows(baseline["id"]) if baseline else {}

    new_keys = [key for key in current if key not in baseline_items]
    recurring_keys = [key for key in current if key in baseline_items]
    missing_keys = [key for key in baseline_items if key not in current]

    coverage = scan_tools(scan) if baseline else set()
    can_resolve = bool(baseline) and scan.get("status") == "completed"
    resolved: list[dict] = []
    untested: list[dict] = []
    for key in missing_keys:
        row = baseline_items[key]
        tool = (row.get("tool") or "").lower()
        covered = tool in {t.lower() for t in coverage}
        in_scope = host_in_scope(project_id, row.get("host") or "")
        if can_resolve and covered and in_scope:
            resolved.append(row)
        else:
            untested.append(row)

    def _items(keys: list[str], source: dict[str, dict], status: str) -> list[dict]:
        out: list[dict] = []
        for key in sorted(keys, key=lambda k: source[k].get("id") or ""):
            item = serialize_finding(source[key])
            item["delta"] = status
            out.append(item)
        return out

    new_items = _items(new_keys, current, "new")
    recurring_items = _items(recurring_keys, current, "recurring")
    resolved_items = [dict(serialize_finding(row), delta="resolved") for row in resolved]
    untested_items = [dict(serialize_finding(row), delta="untested") for row in untested]
    counts = {"new": len(new_items), "recurring": len(recurring_items),
              "resolved": len(resolved_items), "untested": len(untested_items)}
    counts["total"] = counts["new"] + counts["recurring"] + counts["resolved"] + counts["untested"]
    return {
        "scan_id": scan_id, "project_id": project_id,
        "baseline_scan_id": baseline["id"] if baseline else None,
        "baseline_status": baseline["status"] if baseline else None,
        "counts": counts,
        "new": new_items, "recurring": recurring_items,
        "resolved": resolved_items, "untested": untested_items,
    }


def counts(scan_id: str) -> dict:
    """Compact counts used by scan summary stats."""
    return compare(scan_id)["counts"]


def summary(scan_id: str, limit: int = 50) -> dict[str, Any]:
    """Delta payload with bounded item lists (API friendly)."""
    payload = compare(scan_id)
    for key in ("new", "recurring", "resolved", "untested"):
        payload[key] = payload[key][:max(1, min(1000, limit))]
    return payload
