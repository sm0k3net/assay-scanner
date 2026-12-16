"""Scans, steps, logs and progress API."""
from __future__ import annotations

import re
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, Body

from .. import config, db
from ..models import ScanCreate
from ..core import delta as delta_core
from ..core import scanning
from .assets import scan_assets

router = APIRouter(tags=["scans"])

SEVERITY_SQL = ("CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 "
                "WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END")


def _scan(scan_id: str) -> dict:
    scan = scanning.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    return scan


def _finding_filters(scan_id: str, severity: str | None, tool: str | None,
                     status: str | None, q: str | None) -> tuple[str, list]:
    where = ["scan_id = ?"]
    params: list = [scan_id]
    if severity:
        sevs = [s for s in re.split(r"[,\s]+", severity) if s]
        if sevs:
            where.append(f"severity IN ({','.join('?' for _ in sevs)})")
            params.extend(sevs)
    if tool:
        where.append("tool = ?")
        params.append(tool)
    if status:
        where.append("status = ?")
        params.append(status)
    if q:
        where.append("(name LIKE ? OR host LIKE ? OR description LIKE ? OR cve LIKE ? "
                     "OR template_id LIKE ?)")
        like = f"%{q}%"
        params.extend([like] * 5)
    return " AND ".join(where), params


@router.get("/scans")
def list_scans(project_id: str | None = None, status: str | None = None,
               profile: str | None = None, q: str | None = None,
               date_from: str | None = None, date_to: str | None = None,
               limit: int = 100, offset: int = 0, activity: bool = False, day: str | None = None):
    return scanning.query_scans(project_id=project_id, status=status, profile=profile,
                                q=q, date_from=date_from, date_to=date_to,
                                limit=limit, offset=offset, activity=activity, day=day)


@router.post("/scans", status_code=201)
def create_scan(payload: ScanCreate):
    try:
        return scanning.create_scan(payload)
    except scanning.PolicyError as exc:
        raise HTTPException(422, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/scans/{scan_id}/approve")
def approve_scan(scan_id: str, request: Request, digest: str = Body(embed=True)):
    if not request.scope.get("assay.session") or not request.headers.get("origin"):
        raise HTTPException(403, "Approval requires a same-origin console session")
    try:
        return scanning.approve_scan(scan_id, digest)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    return _scan(scan_id)


@router.get("/scans/{scan_id}/discovered")
def get_discovered(scan_id: str):
    _scan(scan_id)
    items = scanning.discovered_paths(scan_id)
    return {"items": items, "total": len(items)}


@router.get("/scans/{scan_id}/steps")
def get_steps(scan_id: str):
    _scan(scan_id)
    rows = db.query("SELECT * FROM scan_steps WHERE scan_id = ? ORDER BY ord", (scan_id,))
    return {"items": [scanning.serialize_step(r) for r in rows]}


@router.get("/scans/{scan_id}/findings")
def get_scan_findings(scan_id: str, severity: str | None = None, tool: str | None = None,
                      status: str | None = None, q: str | None = None, limit: int = 1000):
    _scan(scan_id)
    where, params = _finding_filters(scan_id, severity, tool, status, q)
    rows = db.query(f"SELECT * FROM findings WHERE {where} ORDER BY {SEVERITY_SQL} DESC, "
                    f"created_at LIMIT ?", (*params, max(1, min(5000, limit))))
    return {"items": [scanning.serialize_finding(r) for r in rows]}


@router.get("/scans/{scan_id}/assets")
def get_scan_assets(scan_id: str):
    _scan(scan_id)
    return scan_assets(scan_id)


@router.get("/scans/{scan_id}/delta")
def get_scan_delta(scan_id: str, limit: int = 200):
    _scan(scan_id)
    try:
        return delta_core.summary(scan_id, limit=max(1, min(1000, int(limit or 200))))
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@router.post("/scans/{scan_id}/enrich")
def enrich_scan(scan_id: str):
    """Run KEV/EPSS/risk enrichment for one scan on demand."""
    _scan(scan_id)
    try:
        from ..core import intel
    except ImportError as exc:
        raise HTTPException(503, "intel module is not available in this build") from exc
    enrich = getattr(intel, "enrich_scan", None) or getattr(intel, "enrich_findings", None)
    if enrich is None:
        raise HTTPException(503, "intel module does not expose enrich_scan")
    try:
        result = enrich(scan_id)
    except Exception as exc:  # feed failures must not crash the API
        raise HTTPException(502, f"enrichment failed: {exc}") from exc
    db.audit("scan.enriched", f"scan={scan_id}", scan_id=scan_id)
    return {"ok": True, "scan_id": scan_id, "result": result}


@router.get("/scans/{scan_id}/log/{step_id}")
def get_log(scan_id: str, step_id: str):
    _scan(scan_id)
    step = db.query_one("SELECT * FROM scan_steps WHERE id = ? AND scan_id = ?",
                        (step_id, scan_id))
    if not step:
        raise HTTPException(404, "step not found")
    # The path comes from the database, so treat it as untrusted: logs may only
    # be read from this instance's scan directory (resolve() also refuses a
    # symlink that escapes it), and only regular files are opened.
    base = config.SCANS_DIR.resolve()
    try:
        resolved = Path(step.get("output_file") or "").resolve()
    except OSError:
        raise HTTPException(404, "log not available") from None
    if resolved != base and base not in resolved.parents:
        raise HTTPException(404, "log not available")
    if not resolved.is_file():
        return {"content": [], "truncated": False, "step": step["key"]}
    try:
        with resolved.open("r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        raise HTTPException(500, "log cannot be read") from None
    limit = 800
    truncated = len(lines) > limit
    return {"content": [line.rstrip("\n") for line in lines[-limit:]],
            "truncated": truncated, "step": step["key"]}


@router.get("/scans/{scan_id}/progress")
def get_progress(scan_id: str):
    payload = scanning.progress_payload(scan_id)
    if not payload:
        raise HTTPException(404, "scan not found")
    return payload


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str):
    if not db.query_one("SELECT id FROM scans WHERE id = ?", (scan_id,)):
        raise HTTPException(404, "scan not found")
    ok = scanning.request_cancel(scan_id)
    if not ok:
        raise HTTPException(400, "scan is not running")
    return {"ok": True, "message": "cancellation requested"}


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: str):
    row = db.query_one("SELECT id, status FROM scans WHERE id = ?", (scan_id,))
    if not row:
        raise HTTPException(404, "scan not found")
    if row["status"] in {"queued", "running"}:
        raise HTTPException(409, "cancel the scan and wait for termination before deleting it")
    db.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
    db.execute("DELETE FROM scan_steps WHERE scan_id = ?", (scan_id,))
    db.execute("DELETE FROM scan_targets WHERE scan_id = ?", (scan_id,))
    db.execute("DELETE FROM reports WHERE scan_id = ?", (scan_id,))
    db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    for base in (config.SCANS_DIR, config.REPORTS_DIR):
        target = (base / scan_id).resolve()
        try:
            if base.resolve() in target.parents and target.exists():
                import shutil
                shutil.rmtree(target)
        except OSError:
            pass
    db.audit("scan.deleted", scan_id)
    return {"ok": True}
