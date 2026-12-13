"""System status, dashboard, settings and audit API."""
from __future__ import annotations

import shutil
from datetime import datetime, time, timedelta, timezone

from fastapi import APIRouter, HTTPException

from .. import config, db
from ..models import SettingsUpdate
from ..core import runtime, scanning, scheduler
from ..core.tools.registry import ERRORS as TOOL_ERRORS, tool_names

router = APIRouter(tags=["system"])


@router.get("/health")
def health():
    return {"status": "ok", "version": config.VERSION,
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds")}


@router.get("/system/meta")
def meta():
    return {
        "version": config.VERSION, "name": config.APP_NAME,
        "tagline": config.APP_TAGLINE,
        "phases": [{"key": k, "label": v} for k, v in config.PHASES],
        "profiles": {k: {"label": v["label"], "description": v["description"],
                         "tools": v["tools"]} for k, v in config.PROFILES.items()},
        "severities": config.SEVERITIES,
        "default_options": scanning.public_options(scanning.default_options()),
        "require_authorization": config.REQUIRE_AUTHORIZATION,
    }


@router.get("/system/status")
def status(refresh: bool = False):
    executor = runtime.get_executor()
    if refresh:
        runtime.invalidate_catalog()
    tools = runtime.tool_catalog(executor)
    counts = {
        "projects": _count("projects"),
        "targets": _count("targets"),
        "scans": _count("scans"),
        "findings": _count("findings"),
        "open_findings": int((db.query_one(
            "SELECT COUNT(*) AS c FROM findings WHERE status != 'false_positive'") or {}).get("c") or 0),
    }
    docker = executor.docker_status()
    return {
        "version": config.VERSION,
        "executor": {"mode": executor.mode, "container": executor.container,
                     "docker": docker,
                     "host_tools": _host_summary(tools)},
        "tools": tools,
        "tool_errors": TOOL_ERRORS,
        "active_scans": scanning.manager.active_count(),
        "queued_scans": scanning.manager.queued_count(),
        "counts": counts,
        "chrome": bool(config.CHROME_PATH),
        "reports_dir": str(config.REPORTS_DIR),
    }


def _count(table: str) -> int:
    row = db.query_one(f"SELECT COUNT(*) AS c FROM {table}")
    return int(row["c"]) if row else 0


def _host_summary(tools: list[dict]) -> dict:
    return {"available": sum(1 for t in tools if t.get("available")),
            "total": len(tools),
            "missing": [t["name"] for t in tools if not t.get("available")]}


DASHBOARD_RANGES = (7, 30, 90, 365)
TOP_ASSET_LIMIT = 8
TOOL_ACTIVITY_LIMIT = 10


def _pct(current: int, baseline: int) -> float | None:
    """Percent change vs. the preceding window; `null` when the baseline is 0."""
    if not baseline:
        return None
    return round((current - baseline) / baseline * 100, 1)


@router.get("/dashboard")
def dashboard(days: int = 30, project_id: str | None = None):
    days = days if days in DASHBOARD_RANGES else 30
    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=days - 1)
    start = datetime.combine(start_date, time.min, tzinfo=timezone.utc)
    end = start + timedelta(days=days)
    base_start = start - timedelta(days=days)
    start_iso, end_iso, base_iso = start.isoformat(), end.isoformat(), base_start.isoformat()

    scope = " AND project_id = ?" if project_id else ""
    window_params = (start_iso, end_iso, *((project_id,) if project_id else ()))
    base_params = (base_iso, start_iso, *((project_id,) if project_id else ()))

    totals = {"findings": 0, "open": 0, "critical": 0, "high": 0, "medium": 0,
              "low": 0, "info": 0, "scans": 0, "confirmed": 0, "likely": 0,
              "informational": 0, "kev": 0, "eol": 0, "patchable": 0,
              "verified_fixed": 0, "assets": 0}
    severity = {sev: 0 for sev in config.SEVERITIES}
    statuses = db.status_template()
    confidence = {conf: 0 for conf in ("confirmed", "likely", "informational")}

    # Actionable totals/severity/confidence/trends exclude false positives.
    actionable = " AND COALESCE(status, '') != 'false_positive'"
    for row in db.query(
            f"SELECT severity, status, confidence, COUNT(*) AS c, "
            f"SUM(COALESCE(kev, 0)) AS kevs, SUM(COALESCE(eol, 0)) AS eols, "
            f"SUM(CASE WHEN COALESCE(fixed_version, '') != '' "
            f"         OR COALESCE(patch_status, '') != '' THEN 1 ELSE 0 END) AS patchable, "
            f"SUM(CASE WHEN status = 'verified_fixed' THEN 1 ELSE 0 END) AS fixed "
            f"FROM findings WHERE created_at >= ? AND created_at < ?{scope}{actionable} "
            f"GROUP BY severity, status, confidence", window_params):
        count = int(row["c"])
        sev = row["severity"] if row["severity"] in severity else "info"
        conf = row["confidence"] if row["confidence"] in confidence else "likely"
        totals["findings"] += count
        severity[sev] += count
        confidence[conf] += count
        totals[sev] += count
        totals[conf] += count
        totals["kev"] += int(row["kevs"] or 0)
        totals["eol"] += int(row["eols"] or 0)
        totals["patchable"] += int(row["patchable"] or 0)
        totals["verified_fixed"] += int(row["fixed"] or 0)
    # Status counts intentionally include false positives (triage visibility).
    for row in db.query(
            f"SELECT status, COUNT(*) AS c FROM findings "
            f"WHERE created_at >= ? AND created_at < ?{scope} GROUP BY status",
            window_params):
        statuses[db.normalize_status(row["status"])] += int(row["c"])
    totals["open"] = statuses["open"]

    baseline = db.query_one(
        f"SELECT COUNT(*) AS c, SUM(severity = 'critical') AS crit FROM findings "
        f"WHERE created_at >= ? AND created_at < ?{scope}{actionable}", base_params)
    baseline_findings = int((baseline or {}).get("c") or 0)
    baseline_critical = int((baseline or {}).get("crit") or 0)

    scan_status = {status: 0 for status in scanning.SCAN_STATUSES}
    scan_profiles: dict[str, int] = {}
    for row in db.query(
            f"SELECT status, profile, COUNT(*) AS c FROM scans "
            f"WHERE created_at >= ? AND created_at < ?{scope} GROUP BY status, profile",
            window_params):
        count = int(row["c"])
        totals["scans"] += count
        status = row["status"] if row["status"] in scan_status else (row["status"] or "unknown")
        scan_status[status] = scan_status.get(status, 0) + count
        profile = row["profile"] or "custom"
        scan_profiles[profile] = scan_profiles.get(profile, 0) + count

    baseline_scans = db.query_one(
        f"SELECT COUNT(*) AS c FROM scans WHERE created_at >= ? AND created_at < ?{scope}",
        base_params)
    baseline_scan_count = int((baseline_scans or {}).get("c") or 0)

    days_list = [(start_date + timedelta(days=index)).isoformat() for index in range(days)]
    trend = {day: {"date": day, "critical": 0, "high": 0, "medium": 0, "low": 0,
                   "info": 0, "total": 0} for day in days_list}
    for row in db.query(
            f"SELECT substr(created_at, 1, 10) AS day, severity, COUNT(*) AS c FROM findings "
            f"WHERE created_at >= ? AND created_at < ?{scope}{actionable} "
            f"GROUP BY day, severity",
            window_params):
        bucket = trend.get(row["day"])
        if not bucket:
            continue
        sev = row["severity"] if row["severity"] in severity else "info"
        count = int(row["c"])
        bucket[sev] += count
        bucket["total"] += count

    scan_trend = {day: {"date": day, **dict.fromkeys(scanning.SCAN_STATUSES, 0), "total": 0}
                  for day in days_list}
    for row in db.query(
            f"SELECT substr(created_at, 1, 10) AS day, status, COUNT(*) AS c FROM scans "
            f"WHERE created_at >= ? AND created_at < ?{scope} GROUP BY day, status",
            window_params):
        bucket = scan_trend.get(row["day"])
        if not bucket:
            continue
        count = int(row["c"])
        bucket["total"] += count
        if row["status"] in scanning.SCAN_STATUSES:
            bucket[row["status"]] += count

    assets: list[dict] = []
    for row in db.query(
            f"SELECT host, COUNT(*) AS c, SUM(severity = 'critical') AS critical, "
            f"SUM(severity = 'high') AS high, SUM(severity = 'medium') AS medium, "
            f"SUM(severity = 'low') AS low FROM findings "
            f"WHERE created_at >= ? AND created_at < ? AND host != ''{scope}{actionable} "
            f"GROUP BY host",
            window_params):
        critical = int(row["critical"] or 0)
        high = int(row["high"] or 0)
        medium = int(row["medium"] or 0)
        low = int(row["low"] or 0)
        assets.append({
            "host": row["host"], "findings": int(row["c"]), "critical": critical,
            "high": high, "medium": medium, "low": low,
            "risk_score": critical * 10 + high * 5 + medium * 2 + low * 1,
        })
    assets.sort(key=lambda item: (-item["risk_score"], -item["findings"], item["host"]))

    activity: dict[str, dict] = {}
    for row in db.query(
            f"SELECT tool, COUNT(*) AS c, COUNT(DISTINCT scan_id) AS scans, "
            f"MAX(created_at) AS last FROM findings "
            f"WHERE created_at >= ? AND created_at < ? AND tool != ''{scope}{actionable} "
            f"GROUP BY tool",
            window_params):
        activity[row["tool"]] = {"tool": row["tool"], "findings": int(row["c"]),
                                 "scans": int(row["scans"] or 0),
                                 "last_run": row["last"]}
    step_scope = " AND s.project_id = ?" if project_id else ""
    for row in db.query(
            f"SELECT st.tool AS tool, COUNT(DISTINCT st.scan_id) AS scans, "
            f"MAX(st.started_at) AS last FROM scan_steps st "
            f"JOIN scans s ON s.id = st.scan_id WHERE st.started_at >= ? "
            f"AND st.started_at < ? AND st.tool != '' AND st.tool != 'aegis'"
            f"{step_scope} GROUP BY st.tool", window_params):
        entry = activity.setdefault(row["tool"], {"tool": row["tool"], "findings": 0,
                                                  "scans": 0, "last_run": None})
        entry["scans"] = max(entry["scans"], int(row["scans"] or 0))
        if row["last"] and (not entry["last_run"] or row["last"] > entry["last_run"]):
            entry["last_run"] = row["last"]
    tool_activity = sorted(activity.values(),
                           key=lambda item: (-item["findings"], -item["scans"], item["tool"]))

    # --------------------------------------------------- v3 asset/risk blocks
    # Daily unique assets observed in the window (actionable findings only).
    asset_trend = {day: {"date": day, "count": 0, "assets": 0} for day in days_list}
    for row in db.query(
            f"SELECT substr(created_at, 1, 10) AS day, COUNT(DISTINCT host) AS c "
            f"FROM findings WHERE created_at >= ? AND created_at < ? AND host != ''"
            f"{scope}{actionable} GROUP BY day", window_params):
        bucket = asset_trend.get(row["day"])
        if bucket:
            bucket["count"] = int(row["c"])
            bucket["assets"] = bucket["count"]

    asset_scope = "WHERE project_id = ?" if project_id else ""
    asset_params = (project_id,) if project_id else ()
    asset_row = db.query_one(f"SELECT COUNT(*) AS c FROM assets {asset_scope}", asset_params)
    totals["assets"] = int((asset_row or {}).get("c") or 0)

    risk_conditions = ("f.created_at >= ? AND f.created_at < ? "
                       "AND f.status != 'false_positive' "
                       "AND f.severity != 'info' "
                       "AND COALESCE(f.confidence, 'likely') != 'informational'")
    risk_params: list = [start_iso, end_iso]
    if project_id:
        risk_conditions += " AND f.project_id = ?"
        risk_params.append(project_id)
    risk_rows = db.query(
        f"""SELECT f.*, p.name AS project_name, s.name AS scan_name
            FROM findings f LEFT JOIN projects p ON p.id = f.project_id
            LEFT JOIN scans s ON s.id = f.scan_id
            WHERE {risk_conditions}
            ORDER BY COALESCE(f.risk_score, 0) DESC,
                CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                    WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC,
                f.created_at DESC LIMIT 24""", risk_params)
    top_risks = []
    seen_risks: set[tuple] = set()
    for row in risk_rows:
        key = (str(row.get("cve") or row.get("name") or "").lower(),
               str(row.get("host") or "").lower(), int(row.get("port") or 0))
        if key in seen_risks:
            continue
        seen_risks.add(key)
        item = scanning.serialize_finding(row)
        item["project_name"] = row.get("project_name")
        item["scan_name"] = row.get("scan_name")
        top_risks.append(item)
        if len(top_risks) >= 5:
            break

    eol_scope = " AND f.project_id = ?" if project_id else ""
    eol_params: list = [project_id] if project_id else []
    eol_rows = db.query(
        f"""SELECT f.project_id, f.host, COUNT(*) AS c,
                   MAX(COALESCE(f.risk_score, 0)) AS risk,
                   MAX(CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                        WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END) AS rank
            FROM findings f WHERE COALESCE(f.eol, 0) = 1
              AND f.status != 'false_positive' AND f.host != ''{eol_scope}
            GROUP BY f.project_id, f.host
            ORDER BY c DESC, risk DESC, f.host COLLATE NOCASE LIMIT 8""", eol_params)
    eol_assets: list[dict] = []
    if eol_rows:
        conditions, values = [], []
        for row in eol_rows:
            conditions.append("(project_id = ? AND lower(host) = lower(?))")
            values.extend([row["project_id"], row["host"]])
        known = {}
        for asset in db.query(f"SELECT * FROM assets WHERE {' OR '.join(conditions)}", values):
            known[(asset["project_id"], (asset["host"] or "").lower())] = asset
        rank_sev = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}
        for row in eol_rows:
            asset = known.get((row["project_id"], (row["host"] or "").lower()), {})
            eol_assets.append({
                "asset_id": asset.get("id") or "", "project_id": row["project_id"],
                "host": row["host"], "os_family": asset.get("os_family") or "",
                "os_name": asset.get("os_name") or "",
                "os_version": asset.get("os_version") or "",
                "criticality": asset.get("criticality") or "medium",
                "eol_findings": int(row["c"]),
                "risk_score": round(float(row["risk"] or 0), 1),
                "severity": rank_sev.get(int(row["rank"] or 0), "info"),
            })

    backlog_conditions = ("status NOT IN ('false_positive', 'verified_fixed', 'mitigated') "
                          "AND (COALESCE(fixed_version, '') != '' "
                          "OR COALESCE(patch_status, '') != '')")
    backlog_scope = " AND project_id = ?" if project_id else ""
    backlog_row = db.query_one(
        f"SELECT COUNT(*) AS c FROM findings WHERE {backlog_conditions}{backlog_scope}",
        (project_id,) if project_id else ())
    patch_backlog = int((backlog_row or {}).get("c") or 0)

    sched = scheduler.status()
    soon = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(timespec="seconds")
    due_soon_row = db.query_one(
        "SELECT COUNT(*) AS c FROM schedules WHERE enabled = 1 "
        "AND next_run_at IS NOT NULL AND next_run_at <= ?", (soon,))
    schedule_counts = {"enabled": sched.get("enabled_count", 0),
                       "due_soon": int((due_soon_row or {}).get("c") or 0),
                       "due": sched.get("due", 0), "total": sched.get("total", 0)}

    if project_id:
        project_exists = db.query_one("SELECT 1 AS x FROM projects WHERE id = ?", (project_id,))
        project_total = 1 if project_exists else 0
        target_total = int((db.query_one(
            "SELECT COUNT(*) AS c FROM targets WHERE project_id = ?", (project_id,)) or {}).get("c") or 0)
    else:
        project_total = _count("projects")
        target_total = _count("targets")

    open_findings = db.query_one(
        "SELECT COUNT(*) AS c FROM findings WHERE status != 'false_positive'")
    recent_scans = scanning.list_scans(project_id=project_id, limit=6)
    recent_where = ("WHERE f.project_id = ? AND f.status != 'false_positive'"
                    if project_id else "WHERE f.status != 'false_positive'")
    rows = db.query(
        f"""SELECT f.*, p.name AS project_name, s.name AS scan_name
           FROM findings f LEFT JOIN projects p ON p.id = f.project_id
           LEFT JOIN scans s ON s.id = f.scan_id {recent_where}
           ORDER BY CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC,
                f.created_at DESC LIMIT 8""",
        (project_id,) if project_id else ())
    recent_findings = []
    for row in rows:
        item = scanning.serialize_finding(row)
        item["project_name"] = row.get("project_name")
        item["scan_name"] = row.get("scan_name")
        recent_findings.append(item)
    top_tools = [{"tool": row["tool"], "count": int(row["c"])}
                 for row in db.query("SELECT tool, COUNT(*) AS c FROM findings "
                                     "WHERE tool != '' AND status != 'false_positive' "
                                     "GROUP BY tool ORDER BY c DESC LIMIT 8")]
    active = db.query_one("SELECT COUNT(*) AS c FROM scans WHERE status IN ('queued','running')" + scope,
                          (project_id,) if project_id else ())
    return {
        "range_days": days, "project_id": project_id,
        "totals": {**totals, "projects": project_total, "targets": target_total},
        "deltas": {
            "findings_pct": _pct(totals["findings"], baseline_findings),
            "scans_pct": _pct(totals["scans"], baseline_scan_count),
            "critical_pct": _pct(totals["critical"], baseline_critical),
        },
        "severity": severity, "confidence": confidence, "statuses": statuses,
        "trend": list(trend.values()), "scan_trend": list(scan_trend.values()),
        "top_assets": assets[:TOP_ASSET_LIMIT],
        "tool_activity": tool_activity[:TOOL_ACTIVITY_LIMIT],
        "scan_status": scan_status,
        "scan_profiles": [{"profile": key, "count": value} for key, value in
                          sorted(scan_profiles.items(), key=lambda item: (-item[1], item[0]))],
        "asset_trend": list(asset_trend.values()),
        "top_risks": top_risks,
        "eol_assets": eol_assets,
        "patch_backlog": patch_backlog,
        "schedules": schedule_counts,
        "projects": project_total, "scans": _count("scans"), "targets": target_total,
        "findings": int(open_findings["c"]) if open_findings else 0,
        "all_findings": _count("findings"),
        "recent_scans": recent_scans, "recent_findings": recent_findings,
        "top_tools": top_tools,
        "active_scans": int(active["c"]) if active else 0,
        "tools_available": sum(bool(tool.get("available")) for tool in runtime.tool_catalog()),
        "tools_registered": len(tool_names()),
        "version": config.VERSION,
        "disk_free": shutil.disk_usage(config.DATA_DIR).free,
    }


@router.get("/audit")
def audit(limit: int = 100):
    rows = db.query("SELECT * FROM audit ORDER BY ts DESC LIMIT ?",
                    (max(1, min(500, limit)),))
    return {"items": rows}


@router.get("/settings")
def get_settings():
    return {"executor_mode": runtime.executor_mode(),
            "docker_container": runtime.docker_container(),
            "modes": ["auto", "docker", "host"]}


@router.patch("/settings")
def update_settings(payload: SettingsUpdate):
    if payload.executor_mode:
        runtime.set_setting("executor_mode", payload.executor_mode)
    if payload.docker_container is not None:
        container = payload.docker_container.strip()
        if not container:
            raise HTTPException(400, "container name cannot be empty")
        runtime.set_setting("docker_container", container[:120])
    runtime.invalidate_catalog()
    db.audit("settings.updated", str(payload.model_dump(exclude_none=True)))
    return get_settings()
