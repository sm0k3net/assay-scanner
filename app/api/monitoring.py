from typing import Literal
from fastapi import APIRouter, HTTPException, Query

from .. import db
from ..core import monitoring, policies

router = APIRouter(prefix="/projects/{project_id}/monitoring", tags=["assets"])


def run(fn, *args):
    try:
        return fn(*args)
    except LookupError as exc:
        raise HTTPException(404, "Project not found") from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.post("/feeds")
def import_feed(project_id: str, feed: monitoring.Feed):
    """Reconcile an internal or external management feed without changing targets."""
    return run(monitoring.apply, project_id, feed)


@router.get("")
def overview(project_id: str):
    return run(monitoring.dashboard, project_id)


@router.get("/events")
def events(
    project_id: str,
    open_only: bool = True,
    before: int | None = Query(None, gt=0),
    limit: int = Query(100, ge=1, le=500),
):
    with db.get_conn() as conn:
        run(monitoring.project, conn, project_id)
        rows = conn.execute(
            """SELECT * FROM inventory_events WHERE project_id=? AND
            (?=0 OR acknowledged IS NULL) AND (? IS NULL OR id<?) ORDER BY id DESC LIMIT ?""",
            (project_id, open_only, before, before, limit + 1),
        ).fetchall()
    return {
        "items": [dict(r) for r in rows[:limit]],
        "next": rows[limit - 1]["id"] if len(rows) > limit else None,
    }


@router.post("/events/{event_id}/acknowledge")
def acknowledge(project_id: str, event_id: int):
    with db.get_conn() as conn:
        if not conn.execute(
            "UPDATE inventory_events SET acknowledged=COALESCE(acknowledged,?) WHERE project_id=? AND id=?",
            (db.now(), project_id, event_id),
        ).rowcount:
            raise HTTPException(404, "Event not found")
    return {"id": event_id}


@router.put("/policy")
def set_policy(project_id: str, policy: policies.Policies):
    """Replace the project's full policy catalog."""
    return run(policies.publish, project_id, policy)


@router.get("/policy")
def get_policy(project_id: str):
    with db.get_conn() as conn:
        run(monitoring.project, conn, project_id)
    review = policies.Review(project_id)
    return {"policy": review.policy, "digest": review.digest}


@router.get("/lifecycle")
def lifecycle(
    project_id: str,
    state: Literal[
        "all", "unknown", "ending", "review", "listed", "stale", "conflict"
    ] = "all",
    q: str = Query("", max_length=128),
    offset: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
):
    """Count observations by support status. Counts represent evidence records, not unique machines."""
    with db.get_conn() as conn:
        run(monitoring.project, conn, project_id)
    counts = {
        key: 0 for key in ("unknown", "ending", "review", "listed", "stale", "conflict")
    }
    items = []
    total = 0
    for row in policies.observations(project_id):
        if (
            q
            and q.casefold()
            not in " ".join(
                [row["host"], row["product"] or "", row["release"] or ""]
            ).casefold()
        ):
            continue
        key = row["support"]["state"]
        counts[key] += 1
        if state == "all" or state == key:
            if offset <= total < offset + limit:
                items.append(row)
            total += 1
    return dict(items=items, counts=counts, total=total)


@router.post("/csv")
def import_csv(project_id: str, batch: monitoring.CsvImport):
    return run(monitoring.import_csv, project_id, batch)
