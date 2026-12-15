"""Report generation and download API."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

from .. import config, db
from ..models import ReportRequest

router = APIRouter(tags=["reports"])


def _report_row(report_id: str) -> dict:
    row = db.query_one("SELECT * FROM reports WHERE id = ?", (report_id,))
    if not row:
        raise HTTPException(404, "report not found")
    return row


def _safe_path(path: str) -> Path:
    resolved = Path(path).resolve()
    base = config.REPORTS_DIR.resolve()
    if base not in resolved.parents and resolved != base:
        raise HTTPException(400, "invalid report path")
    if not resolved.exists():
        raise HTTPException(404, "report file is missing")
    return resolved


def serialize_report(row: dict) -> dict:
    return {
        "id": row["id"], "scan_id": row["scan_id"], "format": row["format"],
        "path": row["path"], "size": int(row.get("size") or 0),
        "created_at": row["created_at"], "url": f"/api/reports/{row['id']}/download",
    }


@router.get("/reports")
def list_all_reports(project_id: str | None = None, format: str | None = None,
                     q: str | None = None, limit: int = 200, offset: int = 0):
    limit = max(1, min(1000, int(limit or 200)))
    offset = max(0, int(offset or 0))
    conditions, params = [], []
    if project_id:
        conditions.append("s.project_id = ?")
        params.append(project_id)
    if format and format != "all":
        conditions.append("r.format = ?")
        params.append(format)
    if q:
        conditions.append("(s.name LIKE ? OR p.name LIKE ? OR r.id LIKE ? OR r.scan_id LIKE ?)")
        like = f"%{q}%"
        params.extend([like, like, like, like])
    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    breakdown = db.query(
        f"""SELECT r.format, COUNT(*) AS count, SUM(r.size) AS bytes
            FROM reports r JOIN scans s ON s.id = r.scan_id
            JOIN projects p ON p.id = s.project_id {where} GROUP BY r.format""", params)
    total = sum(r["count"] for r in breakdown)
    rows = db.query(
        f"""SELECT r.*, s.name AS scan_name, s.project_id, p.name AS project_name
           FROM reports r JOIN scans s ON s.id = r.scan_id
           JOIN projects p ON p.id = s.project_id
           {where} ORDER BY r.created_at DESC,r.id DESC LIMIT ? OFFSET ?""",
        (*params, limit, offset))
    items = []
    for row in rows:
        item = serialize_report(row)
        item["scan_name"] = row.get("scan_name")
        item["project_id"] = row.get("project_id")
        item["project_name"] = row.get("project_name")
        items.append(item)
    return {"items": items, "total": total, "breakdown": breakdown, "limit": limit, "offset": offset}


@router.get("/scans/{scan_id}/reports")
def list_scan_reports(scan_id: str):
    if not db.query_one("SELECT id FROM scans WHERE id = ?", (scan_id,)):
        raise HTTPException(404, "scan not found")
    rows = db.query("SELECT * FROM reports WHERE scan_id = ? ORDER BY created_at DESC",
                    (scan_id,))
    return {"items": [serialize_report(r) for r in rows]}


@router.post("/scans/{scan_id}/reports", status_code=201)
def generate(scan_id: str, payload: ReportRequest):
    if not db.query_one("SELECT id FROM scans WHERE id = ?", (scan_id,)):
        raise HTTPException(404, "scan not found")
    try:
        from ..core.reports import generate_report
    except Exception as exc:  # pragma: no cover
        raise HTTPException(503, f"report engine unavailable: {exc}") from exc
    try:
        record = generate_report(scan_id, payload.format)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(500, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(500, "report generation failed; see the scan log") from exc
    db.audit("report.generated", f"{payload.format} for {scan_id}", scan_id=scan_id)
    return serialize_report(record) if "url" not in record else record


@router.get("/reports/{report_id}/download")
def download(report_id: str):
    row = _report_row(report_id)
    path = _safe_path(row["path"])
    ext = row.get("format") or path.suffix.lstrip(".")
    filename = f"aegis-{row['scan_id']}-{row.get('created_at', '').replace(':', '')[:15]}.{ext}"
    media = {"html": "text/html", "csv": "text/csv",
             "pdf": "application/pdf"}.get(row.get("format"), "application/octet-stream")
    return FileResponse(str(path), media_type=media, filename=filename,
                        headers={"Cache-Control": "no-store"})


@router.get("/reports/inventory")
def review_index(project_id: str = "", q: str = "", offset: int = 0, limit: int = 30):
    """Metadata only. Resolve the latest observation for each asset/source before filtering."""
    limit, offset = max(1, min(limit, 100)), max(0, offset)
    base = """
        FROM assets a JOIN projects p ON p.id=a.project_id
        JOIN inventory_history h ON h.asset_id=a.id
        WHERE (?='' OR a.project_id=?) AND h.id=(
          SELECT id FROM inventory_history i WHERE i.asset_id=a.id AND i.source=h.source
          ORDER BY observed DESC,id DESC LIMIT 1)
        AND instr(lower(a.host || ' ' || p.name || ' ' || h.source || ' ' ||
            coalesce(json_extract(h.payload,'$.baseline.profile'),'')),lower(?))>0"""
    args = (project_id, project_id, q.strip())
    count = db.query_one("SELECT count(*) AS n " + base, args)
    rows = db.query("""
        SELECT h.asset_id,a.host,p.name AS project,h.source,h.observed,
          json_extract(h.payload,'$.baseline.profile') AS profile,
          json_extract(h.payload,'$.baseline.benchmark') AS benchmark,
          json_array_length(h.payload,'$.packages') AS packages
        """ + base + " ORDER BY h.observed DESC,h.id DESC LIMIT ? OFFSET ?", (*args, limit, offset))
    return {"items": rows, "total": count["n"], "limit": limit, "offset": offset}
