"""Topology API (v3): project/scan network graph with Mermaid export."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..core import topology

router = APIRouter(tags=["topology"])


@router.get("/projects/{project_id}/topology")
def get_project_topology(project_id: str):
    """Inventory topology for every asset in a project."""
    try:
        return topology.build_project_topology(project_id)
    except LookupError as exc:
        raise HTTPException(404, "project not found") from exc


@router.get("/scans/{scan_id}/topology")
def get_scan_topology(scan_id: str):
    """Topology limited to the assets observed by one scan."""
    try:
        return topology.build_scan_topology(scan_id)
    except LookupError as exc:
        raise HTTPException(404, "scan not found") from exc
