"""Recurring scan schedules API (v3)."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..models import ScheduleCreate, ScheduleUpdate
from ..core import scheduler, scanning

router = APIRouter(tags=["schedules"])


def _error(exc: Exception, status_code: int = 400) -> HTTPException:
    return HTTPException(422 if isinstance(exc, scanning.PolicyError) else status_code, str(exc))


@router.get("/schedules")
def list_schedules(project_id: str | None = None):
    return scheduler.list_schedules(project_id)


@router.post("/schedules", status_code=201)
def create_schedule(payload: ScheduleCreate):
    try:
        return scheduler.create_schedule(payload)
    except ValueError as exc:
        raise _error(exc, 404 if "project not found" in str(exc) else 400) from exc


@router.get("/schedules/{schedule_id}")
def get_schedule(schedule_id: str):
    try:
        return scheduler.get_schedule(schedule_id)
    except ValueError as exc:
        raise _error(exc, 404) from exc


@router.patch("/schedules/{schedule_id}")
def update_schedule(schedule_id: str, payload: ScheduleUpdate):
    try:
        return scheduler.update_schedule(schedule_id, payload)
    except ValueError as exc:
        raise _error(exc, 404 if "not found" in str(exc) else 400) from exc


@router.delete("/schedules/{schedule_id}")
def delete_schedule(schedule_id: str):
    try:
        return scheduler.delete_schedule(schedule_id)
    except ValueError as exc:
        raise _error(exc, 404) from exc


@router.post("/schedules/{schedule_id}/run")
def run_schedule(schedule_id: str):
    try:
        return scheduler.run_now(schedule_id)
    except ValueError as exc:
        message = str(exc)
        status = 404 if "not found" in message else 400
        raise _error(exc, status) from exc


@router.post("/schedules/{schedule_id}/run-now")
def run_schedule_now(schedule_id: str):
    """Alias kept for clients that use the explicit `run-now` verb."""
    return run_schedule(schedule_id)
