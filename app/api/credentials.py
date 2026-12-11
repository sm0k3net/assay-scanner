"""Project-scoped SSH credentials API (v3). Secrets are write-only."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from .. import db
from ..models import CredentialCreate, CredentialUpdate
from ..core import credentials

router = APIRouter(tags=["credentials"])


def _project(project_id: str) -> dict:
    row = db.query_one("SELECT id, name FROM projects WHERE id = ?", (project_id,))
    if not row:
        raise HTTPException(404, "project not found")
    return row


def _credential(credential_id: str) -> dict:
    try:
        return credentials.get_credential(credential_id)
    except credentials.CredentialError as exc:
        raise HTTPException(404, str(exc)) from exc


@router.get("/projects/{project_id}/credentials")
def list_credentials(project_id: str):
    _project(project_id)
    items = credentials.list_credentials(project_id)
    return {"items": items, "total": len(items)}


@router.post("/projects/{project_id}/credentials", status_code=201)
def create_credential(project_id: str, payload: CredentialCreate):
    _project(project_id)
    try:
        return credentials.create_credential(project_id, payload.model_dump())
    except credentials.CredentialError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/credentials/{credential_id}")
def get_credential(credential_id: str):
    return _credential(credential_id)


@router.patch("/credentials/{credential_id}")
def update_credential(credential_id: str, payload: CredentialUpdate):
    _credential(credential_id)
    try:
        return credentials.update_credential(
            credential_id, payload.model_dump(exclude_unset=True))
    except credentials.CredentialError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.delete("/credentials/{credential_id}")
def delete_credential(credential_id: str):
    try:
        return credentials.delete_credential(credential_id)
    except credentials.CredentialError as exc:
        raise HTTPException(404, str(exc)) from exc
