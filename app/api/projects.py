"""Projects and targets API."""
from __future__ import annotations

import re
import shutil
from pathlib import Path

from fastapi import APIRouter, HTTPException

from .. import config, db
from ..models import ProjectCreate, ProjectUpdate, TargetCreate, TargetValidate
from ..core.scanning import list_scans, serialize_target
from ..core.targets import parse_target

router = APIRouter(tags=["projects"])


def _split_values(values: list[str]) -> list[str]:
    out: list[str] = []
    for raw in values:
        for line in re.split(r"[\r\n,;]+", raw or ""):
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line)
    return list(dict.fromkeys(out))


def _project(project_id: str) -> dict:
    row = db.query_one("SELECT * FROM projects WHERE id = ?", (project_id,))
    if not row:
        raise HTTPException(404, "project not found")
    return row


def _severity_map(project_ids: list[str]) -> dict[str, dict]:
    if not project_ids:
        return {}
    marks = ",".join("?" for _ in project_ids)
    rows = db.query(
        f"SELECT project_id, severity, COUNT(*) AS c FROM findings "
        f"WHERE project_id IN ({marks}) GROUP BY project_id, severity", project_ids)
    out: dict[str, dict] = {}
    for row in rows:
        bucket = out.setdefault(row["project_id"], {s: 0 for s in config.SEVERITIES})
        sev = row["severity"] if row["severity"] in bucket else "info"
        bucket[sev] += int(row["c"])
    return out


def serialize_project(row: dict, severity: dict | None = None) -> dict:
    sev = {s: 0 for s in config.SEVERITIES}
    sev.update(severity or {})
    return {
        "id": row["id"], "name": row["name"], "client": row.get("client") or "",
        "description": row.get("description") or "", "status": row.get("status") or "active",
        "tags": db.loads(row.get("tags"), []),
        "created_at": row.get("created_at"), "updated_at": row.get("updated_at"),
        "target_count": int(row.get("target_count") or 0),
        "scan_count": int(row.get("scan_count") or 0),
        "finding_count": int(row.get("finding_count") or 0),
        "severity": sev,
        "last_scan_at": row.get("last_scan_at"),
    }


@router.get("/projects")
def list_projects(q: str | None = None, status: str | None = None,
                  tag: str | None = None):
    where, params = "", []
    conditions: list[str] = []
    if q:
        conditions.append("(p.name LIKE ? OR p.client LIKE ? OR p.description LIKE ?)")
        like = f"%{q}%"
        params.extend([like, like, like])
    if status and status != "all":
        conditions.append("p.status = ?")
        params.append(status)
    if tag:
        conditions.append("EXISTS (SELECT 1 FROM json_each(p.tags) WHERE json_each.value = ?)")
        params.append(tag)
    if conditions:
        where = "WHERE " + " AND ".join(conditions)
    rows = db.query(
        f"""SELECT p.*,
              (SELECT COUNT(*) FROM targets t WHERE t.project_id = p.id) AS target_count,
              (SELECT COUNT(*) FROM scans s WHERE s.project_id = p.id) AS scan_count,
              (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id) AS finding_count,
              (SELECT MAX(s.created_at) FROM scans s WHERE s.project_id = p.id) AS last_scan_at
            FROM projects p {where} ORDER BY p.created_at DESC""", params)
    sev = _severity_map([r["id"] for r in rows])
    return {"items": [serialize_project(r, sev.get(r["id"])) for r in rows]}


@router.post("/projects", status_code=201)
def create_project(payload: ProjectCreate):
    name = payload.name.strip()
    if not name:
        raise HTTPException(400, "project name is required")
    project_id = db.uid("prj_")
    ts = db.now()
    db.insert("projects", {
        "id": project_id, "name": name[:120], "client": (payload.client or "").strip()[:160],
        "description": (payload.description or "").strip()[:4000],
        "status": "active", "tags": db.dumps([t[:40] for t in payload.tags][:20]),
        "created_at": ts, "updated_at": ts,
    })
    db.audit("project.created", name, project_id=project_id)
    return serialize_project(_project(project_id))


@router.get("/projects/{project_id}")
def get_project(project_id: str):
    row = _project(project_id)
    row["target_count"] = (db.query_one(
        "SELECT COUNT(*) AS c FROM targets WHERE project_id = ?", (project_id,)) or {}).get("c", 0)
    row["scan_count"] = (db.query_one(
        "SELECT COUNT(*) AS c FROM scans WHERE project_id = ?", (project_id,)) or {}).get("c", 0)
    row["finding_count"] = (db.query_one(
        "SELECT COUNT(*) AS c FROM findings WHERE project_id = ?", (project_id,)) or {}).get("c", 0)
    row["last_scan_at"] = (db.query_one(
        "SELECT MAX(created_at) AS c FROM scans WHERE project_id = ?", (project_id,)) or {}).get("c")
    sev = _severity_map([project_id]).get(project_id)
    project = serialize_project(row, sev)
    project["targets"] = [serialize_target(t) for t in db.query(
        "SELECT * FROM targets WHERE project_id = ? ORDER BY created_at", (project_id,))]
    project["recent_scans"] = list_scans(project_id=project_id, limit=8)
    return project


@router.patch("/projects/{project_id}")
def update_project(project_id: str, payload: ProjectUpdate):
    _project(project_id)
    data = {k: v for k, v in payload.model_dump(exclude_unset=True).items() if v is not None}
    if "name" in data:
        data["name"] = str(data["name"]).strip()[:120]
    if "tags" in data:
        data["tags"] = db.dumps([t[:40] for t in data["tags"]][:20])
    if "description" in data:
        data["description"] = str(data["description"])[:4000]
    data["updated_at"] = db.now()
    db.update("projects", project_id, data)
    db.audit("project.updated", ", ".join(k for k in data if k != "updated_at"),
             project_id=project_id)
    return get_project(project_id)


@router.delete("/projects/{project_id}")
def delete_project(project_id: str):
    project = _project(project_id)
    active = db.query_one("SELECT COUNT(*) AS c FROM scans WHERE project_id = ? "
                          "AND status IN ('queued', 'running')", (project_id,))
    if int((active or {}).get("c") or 0):
        raise HTTPException(409, "cannot delete a project with queued or running scans")
    scans = db.query("SELECT id FROM scans WHERE project_id = ?", (project_id,))
    for scan in scans:
        _delete_scan_files(scan["id"])
    with db.get_conn() as conn:
        conn.execute("DELETE FROM findings WHERE project_id = ?", (project_id,))
        conn.execute("DELETE FROM scan_steps WHERE scan_id IN "
                     "(SELECT id FROM scans WHERE project_id = ?)", (project_id,))
        conn.execute("DELETE FROM scan_targets WHERE scan_id IN "
                     "(SELECT id FROM scans WHERE project_id = ?)", (project_id,))
        conn.execute("DELETE FROM reports WHERE scan_id IN "
                     "(SELECT id FROM scans WHERE project_id = ?)", (project_id,))
        conn.execute("DELETE FROM scans WHERE project_id = ?", (project_id,))
        conn.execute("DELETE FROM targets WHERE project_id = ?", (project_id,))
        conn.execute("DELETE FROM asset_services WHERE asset_id IN "
                     "(SELECT id FROM assets WHERE project_id = ?)", (project_id,))
        conn.execute("DELETE FROM assets WHERE project_id = ?", (project_id,))
        conn.execute("DELETE FROM credentials WHERE project_id = ?", (project_id,))
        conn.execute("UPDATE schedules SET enabled = 0, next_run_at = NULL WHERE project_id = ?",
                     (project_id,))
        conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
    db.audit("project.deleted", project["name"], project_id=project_id)
    return {"ok": True}


def _delete_scan_files(scan_id: str) -> None:
    for base, sub in ((config.SCANS_DIR, scan_id), (config.REPORTS_DIR, scan_id)):
        target = (base / sub).resolve()
        try:
            if base.resolve() in target.parents and target.exists():
                shutil.rmtree(target)
        except OSError:
            pass


# ---------------------------------------------------------------------- targets


@router.get("/projects/{project_id}/targets")
def list_targets(project_id: str):
    _project(project_id)
    rows = db.query("SELECT * FROM targets WHERE project_id = ? ORDER BY created_at",
                    (project_id,))
    return {"items": [serialize_target(r) for r in rows]}


@router.post("/projects/{project_id}/targets", status_code=201)
def add_targets(project_id: str, payload: TargetCreate):
    _project(project_id)
    values = list(payload.values or [])
    if payload.value:
        values.append(payload.value)
    values = _split_values(values)
    if not values:
        raise HTTPException(400, "no target values supplied")
    items, rejected = [], []
    for value in values:
        parsed = parse_target(value)
        if not parsed.valid:
            rejected.append({"input": value, "error": parsed.error})
            continue
        existing = db.query_one("SELECT id FROM targets WHERE project_id = ? AND value = ?",
                                (project_id, parsed.value))
        if existing:
            rejected.append({"input": value, "error": "already in this project"})
            continue
        target_id = db.uid("tgt_")
        db.insert("targets", {
            "id": target_id, "project_id": project_id, "kind": parsed.kind,
            "value": parsed.value[:500], "label": (payload.label or "")[:120],
            "tags": db.dumps([t[:40] for t in payload.tags][:20]), "created_at": db.now(),
        })
        items.append(serialize_target(db.query_one("SELECT * FROM targets WHERE id = ?",
                                                   (target_id,))))
    db.update("projects", project_id, {"updated_at": db.now()})
    db.audit("targets.added", f"{len(items)} added, {len(rejected)} rejected",
             project_id=project_id)
    if not items and rejected:
        raise HTTPException(400, "no targets added: " + "; ".join(
            f"{r['input']}: {r['error']}" for r in rejected[:5]))
    return {"items": items, "rejected": rejected}


@router.post("/projects/{project_id}/targets/validate")
def validate_targets(project_id: str, payload: TargetValidate):
    _project(project_id)
    lines = _split_values(payload.values)
    items = []
    for line in lines:
        parsed = parse_target(line)
        items.append(parsed.to_dict())
    return {"items": items}


@router.delete("/targets/{target_id}")
def delete_target(target_id: str):
    row = db.query_one("SELECT * FROM targets WHERE id = ?", (target_id,))
    if not row:
        raise HTTPException(404, "target not found")
    db.execute("DELETE FROM targets WHERE id = ?", (target_id,))
    db.execute("DELETE FROM scan_targets WHERE target_id = ?", (target_id,))
    db.update("projects", row["project_id"], {"updated_at": db.now()})
    db.audit("target.deleted", row["value"], project_id=row["project_id"])
    return {"ok": True}
