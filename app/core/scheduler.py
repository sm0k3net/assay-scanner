"""Recurring scan schedules and the background scheduler thread (v3).

The scheduler is deliberately small: one daemon thread per process, started by
the FastAPI lifespan and stopped on shutdown. It wakes every
``config.SCHEDULER_INTERVAL`` seconds (default 30) and creates queued scans for
due schedules through :func:`app.core.scanning.create_scan`, so all validation
(project, targets, tools, authorization) stays in one place.

Disable with ``ASSAY_SCHEDULER=0``. ``start_scheduler`` is idempotent, which
keeps tests and repeated TestClient lifespans from spawning duplicates.
"""
from __future__ import annotations

import threading
import time
import traceback
from datetime import datetime, timedelta, timezone

from .. import config, db
from ..models import Authorization, ScanCreate, ScheduleCreate
from . import scanning

_thread: threading.Thread | None = None
_stop_event: threading.Event | None = None
_thread_lock = threading.Lock()
_last_tick: str | None = None


# --------------------------------------------------------------------- clock


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def next_run(interval_hours: int, base: datetime | None = None) -> str:
    base = base or utcnow()
    return iso(base + timedelta(hours=max(1, int(interval_hours))))


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


# ----------------------------------------------------------------- queries


def days(row):
    return db.loads(row.get("weekdays"), list(range(7)))


def allowed_time(row, moment):
    end = parse_iso(row.get("expires_at"))
    return (not end or moment < end) and moment.weekday() in days(row)


def upcoming(row, now):
    candidate = now + timedelta(hours=int(row["interval_hours"]))
    for _ in range(7):
        if allowed_time(row, candidate):
            return iso(candidate)
        candidate += timedelta(days=1)
    return None


def rearm(row, now):
    due = upcoming(row, now) if row.get("enabled") else None
    return {"next_run_at": due, "enabled": int(bool(due))}


def serialize(row: dict) -> dict:
    enabled = bool(row.get("enabled"))
    return {
        "id": row["id"], "project_id": row["project_id"],
        "project_name": row.get("project_name") or "",
        "name": row.get("name") or "", "profile": row.get("profile") or "standard",
        "target_ids": db.loads(row.get("target_ids"), []),
        "tools": db.loads(row.get("tools"), []),
        "options": scanning.public_options(db.loads(row.get("options"), {})),
        "interval_hours": int(row.get("interval_hours") or 24),
        "enabled": enabled, "expires_at": row.get("expires_at"), "weekdays": days(row),
        "last_run_at": row.get("last_run_at"), "next_run_at": row.get("next_run_at"),
        "last_scan_id": row.get("last_scan_id"),
        "last_scan_status": row.get("last_scan_status"),
        "created_at": row.get("created_at"), "updated_at": row.get("updated_at"),
    }


def _row(schedule_id: str) -> dict | None:
    return db.query_one(
        """SELECT s.*, p.name AS project_name,
                  (SELECT status FROM scans WHERE id = s.last_scan_id) AS last_scan_status
           FROM schedules s LEFT JOIN projects p ON p.id = s.project_id
           WHERE s.id = ?""", (schedule_id,))


def list_schedules(project_id: str | None = None) -> dict:
    where, params = "", []
    if project_id:
        where, params = "WHERE s.project_id = ?", [project_id]
    rows = db.query(
        f"""SELECT s.*, p.name AS project_name,
                   (SELECT status FROM scans WHERE id = s.last_scan_id) AS last_scan_status
            FROM schedules s LEFT JOIN projects p ON p.id = s.project_id
            {where} ORDER BY s.created_at DESC, s.id DESC""", params)
    items = [serialize(row) for row in rows]
    return {"items": items, "total": len(items)}


def get_schedule(schedule_id: str) -> dict:
    row = _row(schedule_id)
    if not row:
        raise ValueError("schedule not found")
    return serialize(row)


def _project(project_id: str) -> dict:
    project = db.query_one("SELECT id, name FROM projects WHERE id = ?", (project_id,))
    if not project:
        raise ValueError("project not found")
    return project


def _clean_list(values, limit: int = 100) -> list[str]:
    return [str(v)[:200] for v in (values or []) if str(v).strip()][:limit]


def _interval(value) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError("interval_hours must be an integer") from None
    if not 1 <= number <= 24 * 365:
        raise ValueError("interval_hours must be between 1 and 8760")
    return number


# --------------------------------------------------------------------- CRUD


def _approval(project_id, ids, authorization):
    if not authorization or not authorization.confirmed:
        raise ValueError("Confirm recurring authorization before saving this scope")
    rows = db.query("SELECT id, value FROM targets WHERE project_id = ?", (project_id,))
    scope = {record["id"]: record["value"] for record in rows if not ids or record["id"] in ids}
    if not scope or (ids and set(scope) != set(ids)):
        raise ValueError("Select valid project targets before authorizing the schedule")
    return {"target_ids": db.dumps(list(scope)), "approval": db.dumps({
        "scope": scope, "confirmed": authorization.confirmed,
        "note": authorization.note[:800], "at": db.now()})}


def create_schedule(payload: ScheduleCreate) -> dict:
    project = _project(payload.project_id)
    name = (payload.name or "").strip()
    if not name:
        raise ValueError("schedule name is required")
    interval = _interval(payload.interval_hours)
    safe_options = scanning.sanitize_options(payload.options or {})
    scanning.enforce_policy(safe_options, payload.tools, payload.profile)
    schedule_id = db.uid("sch_")
    ts = db.now()
    now = utcnow()
    limits = {"weekdays": db.dumps(payload.weekdays),
              "expires_at": iso(payload.expires_at) if payload.expires_at else None}
    due = upcoming(dict(limits, interval_hours=interval), now)
    if payload.enabled and not due:
        raise ValueError("No allowed run before expiration")
    db.insert("schedules", {
        **limits,
        "id": schedule_id, "project_id": project["id"], "name": name[:120],
        "profile": payload.profile,
        **_approval(project["id"], payload.target_ids, payload.authorization),
        "tools": db.dumps(_clean_list(payload.tools)), "options": db.dumps(safe_options),
        "interval_hours": interval, "enabled": 1 if payload.enabled else 0,
        "last_run_at": None,
        "next_run_at": due if payload.enabled else None,
        "last_scan_id": None, "created_at": ts, "updated_at": ts,
    })
    db.audit("schedule.created",
             f"name={name[:80]} interval={interval}h enabled={bool(payload.enabled)}",
             project_id=project["id"])
    return get_schedule(schedule_id)


def update_schedule(schedule_id: str, payload) -> dict:
    row = _row(schedule_id)
    if not row:
        raise ValueError("schedule not found")
    data = payload.model_dump(exclude_unset=True) if hasattr(payload, "model_dump") else dict(payload)
    update: dict = {}
    for key in ("name", "profile", "target_ids", "tools", "options"):
        if key in data and data[key] is not None:
            if key in {"name", "profile"}:
                update[key] = str(data[key]).strip()[:120]
            elif key in {"target_ids", "tools"}:
                update[key] = db.dumps(_clean_list(data[key]))
            else:
                update[key] = db.dumps(scanning.sanitize_options(data[key] or {}))
    if {"options", "profile", "tools"} & update.keys() or data.get("enabled"):
        scanning.enforce_policy(db.loads(update.get("options", row["options"]), {}),
                                db.loads(update.get("tools", row["tools"]), []),
                                update.get("profile", row["profile"]))
    if data.get("interval_hours") is not None:
        update["interval_hours"] = _interval(data["interval_hours"])
    enabled = row.get("enabled")
    if data.get("enabled") is not None:
        enabled = 1 if data["enabled"] else 0
        update["enabled"] = enabled
    if "expires_at" in data:
        update["expires_at"] = iso(data["expires_at"]) if data["expires_at"] else None
    if "weekdays" in data:
        update["weekdays"] = db.dumps(data["weekdays"])
    if (set(update) & {"weekdays", "expires_at", "profile", "target_ids", "tools", "options"}
            or data.get("authorization") or (enabled and not row.get("approval"))):
        ids = db.loads(update.get("target_ids", row["target_ids"]), [])
        update.update(_approval(row["project_id"], ids, payload.authorization))
    if not enabled:
        update["next_run_at"] = None
    elif any(update.get(k, row.get(k)) != row.get(k)
             for k in ("enabled", "interval_hours", "expires_at", "weekdays")):
        update["next_run_at"] = upcoming({**row, **update}, utcnow())
        if not update["next_run_at"]:
            raise ValueError("No allowed run before expiration")
    update["updated_at"] = db.now()
    db.update("schedules", schedule_id, update)
    db.audit("schedule.updated",
             f"id={schedule_id} fields={','.join(k for k in update if k != 'updated_at')}",
             project_id=row["project_id"])
    return get_schedule(schedule_id)


def delete_schedule(schedule_id: str) -> dict:
    row = _row(schedule_id)
    if not row:
        raise ValueError("schedule not found")
    db.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
    db.audit("schedule.deleted", f"id={schedule_id} name={row.get('name') or ''}"[:200],
             project_id=row["project_id"])
    return {"ok": True, "id": schedule_id}


# ------------------------------------------------------------------ running


def build_scan_payload(row: dict) -> ScanCreate:
    approval = db.loads(row.get("approval"), {}) or {}
    ids = db.loads(row.get("target_ids"), [])
    if not ids or not approval.get("confirmed") or set(ids) != set(approval.get("scope", {})):
        raise ValueError("Schedule requires explicit authorization")
    note = f"Scheduled: {row.get('name') or ''}"
    if approval.get("note"):
        note += " — " + approval["note"]
    return ScanCreate(
        project_id=row["project_id"],
        name=f"{row.get('name') or 'Scheduled'} (scheduled)"[:160],
        profile=row.get("profile") or "standard",
        target_ids=db.loads(row.get("target_ids"), []),
        tools=db.loads(row.get("tools"), []),
        options=scanning.public_options(db.loads(row.get("options"), {})),
        authorization=Authorization(confirmed=approval["confirmed"], note=note[:1000]),
    )


def _active_scan(scan_id: str | None) -> bool:
    if not scan_id:
        return False
    row = db.query_one("SELECT status FROM scans WHERE id = ?", (scan_id,))
    return bool(row and row["status"] in {"queued", "running"})


def create_scan_for_schedule(row: dict, source: str = "scheduler") -> dict:
    """Create one scan for a schedule and advance its bookkeeping."""
    if not allowed_time(row, utcnow()):
        raise ValueError("Outside approved UTC weekdays or past expiration")
    payload = build_scan_payload(row)
    scan = scanning.create_scan(payload, approved_scope=db.loads(row["approval"], {})["scope"])
    now = utcnow()
    db.update("schedules", row["id"], {
        "last_run_at": iso(now), "last_scan_id": scan["id"],
        **rearm(row, now), "updated_at": db.now(),
    })
    db.audit("schedule.ran", f"scan_id={scan['id']} source={source}",
             scan_id=scan["id"], project_id=row["project_id"])
    return get_schedule(row["id"])


def run_now(schedule_id: str) -> dict:
    row = _row(schedule_id)
    if not row:
        raise ValueError("schedule not found")
    if not db.query_one("SELECT id FROM projects WHERE id = ?", (row["project_id"],)):
        db.update("schedules", schedule_id,
                  {"enabled": 0, "next_run_at": None, "updated_at": db.now()})
        db.audit("schedule.disabled", f"id={schedule_id} project missing",
                 project_id=row["project_id"])
        raise ValueError("project not found; schedule disabled")
    if _active_scan(row.get("last_scan_id")):
        raise ValueError("a scheduled scan from this schedule is already queued or running")
    return create_scan_for_schedule(row, source="run-now")


def due_schedules(now: datetime | None = None) -> list[dict]:
    stamp = iso(now or utcnow())
    return db.query(
        "SELECT * FROM schedules WHERE enabled = 1 "
        "AND (next_run_at IS NULL OR next_run_at <= ?) ORDER BY next_run_at, id", (stamp,))


def process_due(now: datetime | None = None) -> list[dict]:
    """Run every due schedule once. Never raises; returns created scans."""
    global _last_tick
    _last_tick = iso(now or utcnow())
    from .monitoring import process_inbox
    try:
        process_inbox()
    except Exception:
        traceback.print_exc()
    created: list[dict] = []
    for row in due_schedules(now):
        try:
            if not db.query_one("SELECT id FROM projects WHERE id = ?", (row["project_id"],)):
                db.update("schedules", row["id"],
                          {"enabled": 0, "next_run_at": None, "updated_at": db.now()})
                db.audit("schedule.disabled",
                         f"id={row['id']} name={row.get('name') or ''} project missing",
                         project_id=row["project_id"])
                continue
            stamp = now or utcnow()
            if not allowed_time(row, stamp):
                db.update("schedules", row["id"], {**rearm(row, stamp), "updated_at": db.now()})
                db.audit("schedule.restricted", f"id={row['id']} outside permitted dates",
                         project_id=row["project_id"])
                continue
            if _active_scan(row.get("last_scan_id")):
                # No duplicate scans: wait for the previous scheduled scan.
                continue
            created.append(create_scan_for_schedule(row, source="scheduler"))
        except Exception as exc:  # keep the scheduler alive; do not spin
            stamp = utcnow()
            db.update("schedules", row["id"], {
                **rearm(row, stamp),
                "updated_at": db.now(),
            })
            db.audit("schedule.failed", f"id={row['id']} error={str(exc)[:300]}",
                     project_id=row.get("project_id"))
            print(f"[assay] schedule {row.get('id')} failed: {exc}")
    return created


# -------------------------------------------------------------------- thread


class SchedulerThread(threading.Thread):
    def __init__(self, stop: threading.Event):
        super().__init__(name="aegis-scheduler", daemon=True)
        self.stop_event = stop

    def run(self) -> None:
        # Run one tick immediately so schedules overdue after downtime fire.
        try:
            process_due()
        except Exception:  # pragma: no cover - defensive
            print("[assay] scheduler initial tick failed")
            traceback.print_exc()
        while not self.stop_event.wait(config.SCHEDULER_INTERVAL):
            try:
                process_due()
            except Exception:  # pragma: no cover - defensive
                print("[assay] scheduler tick failed")
                traceback.print_exc()
            try:
                from . import evidence as evidence_module

                evidence_module.expire_reviews()
            except Exception:  # pragma: no cover - expiry must not stop schedules
                print("[assay] review expiry tick failed")


def start_scheduler() -> bool:
    """Start the singleton scheduler thread. Returns True when newly started."""
    global _thread, _stop_event
    if not config.SCHEDULER_ENABLED:
        return False
    with _thread_lock:
        if _thread is not None and _thread.is_alive():
            return False
        _stop_event = threading.Event()
        _thread = SchedulerThread(_stop_event)
        _thread.start()
        print(f"[assay] scheduler started (every {config.SCHEDULER_INTERVAL}s)")
        return True


def stop_scheduler() -> bool:
    """Stop the scheduler thread (idempotent, safe from any thread)."""
    global _thread, _stop_event
    with _thread_lock:
        thread, stop = _thread, _stop_event
        _thread, _stop_event = None, None
    if stop is not None:
        stop.set()
    if thread is not None and thread.is_alive() and thread is not threading.current_thread():
        thread.join(timeout=config.SCHEDULER_TICK_TIMEOUT)
    return thread is not None


def is_running() -> bool:
    with _thread_lock:
        return bool(_thread is not None and _thread.is_alive())


def status() -> dict:
    total = db.query_one("SELECT COUNT(*) AS c FROM schedules") or {}
    enabled = db.query_one("SELECT COUNT(*) AS c FROM schedules WHERE enabled = 1") or {}
    due = len(due_schedules())
    upcoming = db.query_one(
        "SELECT MIN(next_run_at) AS n FROM schedules WHERE enabled = 1 AND next_run_at IS NOT NULL")
    return {
        "enabled": bool(config.SCHEDULER_ENABLED),
        "running": is_running(),
        "interval_s": config.SCHEDULER_INTERVAL,
        "total": int(total.get("c") or 0),
        "enabled_count": int(enabled.get("c") or 0),
        "due": due,
        "next_run": (upcoming or {}).get("n"),
        "last_tick": _last_tick,
    }
