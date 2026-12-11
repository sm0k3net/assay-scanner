"""System status and intel refresh API (v3)."""
from __future__ import annotations

import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException

from .. import config, db
from ..core import credentials, runtime, scheduler, scanning

router = APIRouter(tags=["status"])

_STARTED = time.monotonic()
_COUNT_TABLES = ("projects", "targets", "scans", "findings", "assets",
                 "credentials", "schedules", "reports")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size if path.exists() else 0
    except OSError:
        return 0


def _counts() -> dict:
    counts: dict[str, int] = {}
    for table in _COUNT_TABLES:
        try:
            row = db.query_one(f"SELECT COUNT(*) AS c FROM {table}")
            counts[table] = int(row["c"]) if row else 0
        except Exception:
            counts[table] = 0
    return counts


def _db_status() -> dict:
    ok = True
    error = ""
    try:
        db.query_one("SELECT 1 AS ok")
    except Exception as exc:  # pragma: no cover - defensive
        ok, error = False, str(exc)[:300]
    path = Path(config.DB_PATH)
    payload = {
        "ok": ok, "error": error, "path": str(path),
        "size_bytes": _file_size(path),
        "wal_bytes": _file_size(Path(f"{path}-wal")),
        "shm_bytes": _file_size(Path(f"{path}-shm")),
        "counts": _counts() if ok else {},
    }
    return payload


def _executor_status() -> dict:
    executor = runtime.get_executor()
    docker = executor.docker_status()
    try:
        tools = runtime.tool_catalog(executor)
    except Exception:  # pragma: no cover - defensive
        tools = []
    ready = sum(1 for tool in tools if tool.get("available"))
    return {
        "mode": executor.mode, "container": executor.container,
        "docker": bool(docker.get("available")),
        "tools_ready": ready, "tools_total": len(tools),
        "tools_missing": [tool["name"] for tool in tools if not tool.get("available")],
    }


def _default_feeds() -> dict:
    kev_path = config.DATA_DIR / "intel" / "kev.json"
    present = kev_path.exists()
    updated = None
    if present:
        try:
            updated = datetime.fromtimestamp(kev_path.stat().st_mtime,
                                             tz=timezone.utc).isoformat(timespec="seconds")
        except OSError:
            updated = None
    return {"kev": {"present": present, "updated": updated, "cves": 0},
            "epss": {"mode": "disabled", "cache": 0}}


def feeds_status() -> dict:
    """KEV/EPSS feed state, guarded so a missing intel module is not fatal."""
    fallback = _default_feeds()
    try:
        from ..core import intel
    except ImportError:
        return fallback
    try:
        payload = intel.status()
    except Exception as exc:  # pragma: no cover - defensive
        fallback["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return fallback
    if not isinstance(payload, dict):
        return fallback
    merged = dict(payload)
    kev = dict(fallback["kev"])
    epss = dict(fallback["epss"])
    if isinstance(payload.get("kev"), dict):
        kev.update(payload["kev"])
    if isinstance(payload.get("epss"), dict):
        epss.update(payload["epss"])
    merged["kev"], merged["epss"] = kev, epss
    return merged


def _intel_module():
    try:
        from ..core import intel
    except ImportError as exc:
        raise HTTPException(
            503, "intel module is not available in this build") from exc
    return intel


@router.get("/status")
def status(refresh: bool = False):
    if refresh:
        runtime.invalidate_catalog()
    db_status = _db_status()
    return {
        "version": config.VERSION, "app": config.APP_NAME,
        "time": _now(),
        "uptime_s": round(time.monotonic() - _STARTED, 1),
        "db": db_status,
        "executor": _executor_status(),
        "scheduler": scheduler.status(),
        "feeds": feeds_status(),
        "credentials": credentials.status(),
        "active_scans": scanning.manager.active_count(),
        "queued_scans": scanning.manager.queued_count(),
        "disk": {
            "free": shutil.disk_usage(config.DATA_DIR).free,
            "total": shutil.disk_usage(config.DATA_DIR).total,
            "used": shutil.disk_usage(config.DATA_DIR).used,
        },
        "docs": "/api/docs",
    }


@router.post("/intel/refresh")
def refresh_intel():
    """Refresh CISA KEV and re-score open findings (KEV/EPSS/risk)."""
    intel = _intel_module()
    refresh_kev = getattr(intel, "refresh_kev", None)
    enrich = getattr(intel, "enrich_findings", None)
    if refresh_kev is None and enrich is None:
        raise HTTPException(503, "intel module does not expose refresh functions")
    result: dict = {"ok": True, "time": _now()}
    if refresh_kev is not None:
        try:
            result["kev"] = refresh_kev()
        except Exception as exc:  # feed download must not break the endpoint
            result["ok"] = False
            result["kev"] = {"error": f"{type(exc).__name__}: {exc}"[:300]}
    if enrich is not None:
        # enrich_findings(rows) mutates dicts; persist the enrichment for every
        # open finding so the dashboard/API risk columns stay current.
        try:
            rows = db.query("SELECT id, cve, cvss, kev, epss, risk_score FROM findings "
                            "WHERE status = 'open'")
            enriched = enrich([dict(row) for row in rows]) or []
            updated = 0
            for row in enriched:
                if not isinstance(row, dict) or not row.get("id"):
                    continue
                updates = {key: row[key] for key in ("kev", "epss", "risk_score")
                           if row.get(key) is not None}
                if updates:
                    db.update("findings", row["id"], updates)
                    updated += 1
            result["enriched"] = {"rows": len(enriched), "updated": updated}
        except Exception as exc:
            result["ok"] = False
            result["enrich_error"] = f"{type(exc).__name__}: {exc}"[:300]
    result["feeds"] = feeds_status()
    return result
