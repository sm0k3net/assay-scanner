"""MCP (Model Context Protocol) server for Assay.

A stateless Streamable-HTTP endpoint at ``POST /mcp`` speaking JSON-RPC 2.0, so AI
agents (Claude Desktop/Code, Cursor, custom clients) can drive Assay with the same
instance key the REST API uses.

Supported methods: ``initialize``, ``notifications/initialized``, ``ping``,
``tools/list``, ``tools/call``. Each tool returns a JSON payload as text content;
domain failures come back as ``isError: true`` tool results (not protocol errors),
which is what MCP clients expect.

Authentication is enforced by the shared ``Access`` middleware: ``/mcp`` requires
the instance key exactly like ``/api/*``.
"""
from __future__ import annotations

import time
from typing import Any, Callable

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .. import config, db
from ..core import evidence, scanning, targets as targets_mod
from ..models import Authorization, ScanCreate

router = APIRouter()

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}
SERVER_NAME = "assay"
SERVER_VERSION = config.VERSION

# --------------------------------------------------------------------- helpers


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _error(code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "error": {"code": code, "message": message}}


def _tool_error(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _tool_ok(payload: Any) -> dict:
    import json

    text = payload if isinstance(payload, str) else json.dumps(_jsonable(payload), indent=2)
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _require(arguments: dict, *names: str) -> None:
    missing = [name for name in names if not str(arguments.get(name) or "").strip()]
    if missing:
        raise ValueError(f"missing required argument(s): {', '.join(missing)}")


# ----------------------------------------------------------------------- tools

TOOLS: list[dict] = []


def tool(name: str, description: str, schema: dict) -> Callable:
    def register(fn: Callable) -> Callable:
        TOOLS.append({"name": name, "description": description, "inputSchema": schema,
                      "handler": fn})
        return fn
    return register


_OBJ = {"type": "object", "properties": {}, "additionalProperties": False}


@tool("system_status", "Return Assay version, executor mode and tool availability summary.",
      {**_OBJ, "properties": {"refresh": {"type": "boolean", "default": False}}})
def tool_system_status(args: dict) -> Any:
    from ..core import runtime

    catalogue = runtime.tool_catalog(runtime.get_executor())
    available = [t["name"] for t in catalogue if t.get("available")]
    return {
        "version": config.VERSION,
        "executor": {"mode": config.EXECUTOR_MODE,
                     "container": config.DOCKER_CONTAINER},
        "tools_available": available,
        "tools_total": len(catalogue),
        "scan_types": {key: {"label": value["label"], "tools": value["tools"]}
                       for key, value in config.SCAN_TYPES.items()},
    }


@tool("list_projects", "List projects with target and scan counts.",
      {**_OBJ, "properties": {"limit": {"type": "integer", "default": 50}}})
def tool_list_projects(args: dict) -> Any:
    limit = max(1, min(200, int(args.get("limit") or 50)))
    rows = db.query("SELECT * FROM projects ORDER BY created_at DESC LIMIT ?", (limit,))
    out = []
    for row in rows:
        out.append({
            "id": row["id"], "name": row["name"], "client": row.get("client") or "",
            "status": row.get("status") or "active",
            "targets": db.query_one("SELECT COUNT(*) AS c FROM targets WHERE project_id = ?",
                                    (row["id"],))["c"],
            "scans": db.query_one("SELECT COUNT(*) AS c FROM scans WHERE project_id = ?",
                                  (row["id"],))["c"],
        })
    return {"projects": out, "total": len(out)}


@tool("create_project", "Create a project (client/engagement container).",
      {"type": "object", "properties": {
          "name": {"type": "string"}, "client": {"type": "string", "default": ""},
          "description": {"type": "string", "default": ""}},
       "required": ["name"], "additionalProperties": False})
def tool_create_project(args: dict) -> Any:
    name = str(args.get("name") or "").strip()
    if not name:
        raise ValueError("name is required")
    project_id = db.uid("prj_")
    now = db.now()
    db.insert("projects", {"id": project_id, "name": name[:120],
                           "client": str(args.get("client") or "")[:120],
                           "description": str(args.get("description") or "")[:2000],
                           "status": "active", "tags": "[]", "created_at": now,
                           "updated_at": now})
    db.audit("project.created", f"project={project_id}", project_id=project_id)
    return {"id": project_id, "name": name}


@tool("list_targets", "List targets in a project.",
      {"type": "object", "properties": {"project_id": {"type": "string"}},
       "required": ["project_id"], "additionalProperties": False})
def tool_list_targets(args: dict) -> Any:
    _require(args, "project_id")
    rows = db.query("SELECT * FROM targets WHERE project_id = ? ORDER BY created_at",
                    (args["project_id"],))
    return {"targets": [{"id": r["id"], "value": r["value"], "kind": r["kind"],
                         "label": r.get("label") or ""} for r in rows]}


@tool("add_targets", "Add one or more targets (domain, IP, CIDR, range or URL).",
      {"type": "object", "properties": {
          "project_id": {"type": "string"},
          "values": {"type": "array", "items": {"type": "string"}},
          "label": {"type": "string", "default": ""}},
       "required": ["project_id", "values"], "additionalProperties": False})
def tool_add_targets(args: dict) -> Any:
    _require(args, "project_id")
    if not db.query_one("SELECT id FROM projects WHERE id = ?", (args["project_id"],)):
        raise ValueError("project not found")
    values = args.get("values") or []
    if not isinstance(values, list) or not values:
        raise ValueError("values must be a non-empty list")
    added, rejected = [], []
    parsed = targets_mod.parse_many([str(v) for v in values][:200])
    for item in parsed:
        if not item.valid:
            rejected.append({"input": item.input, "error": item.error})
            continue
        existing = db.query_one("SELECT id FROM targets WHERE project_id = ? AND value = ?",
                                (args["project_id"], item.value))
        if existing:
            rejected.append({"input": item.input, "error": "already in this project"})
            continue
        target_id = db.uid("tgt_")
        db.insert("targets", {"id": target_id, "project_id": args["project_id"],
                              "kind": item.kind, "value": item.value,
                              "label": str(args.get("label") or "")[:120], "tags": "[]",
                              "created_at": db.now()})
        added.append({"id": target_id, "value": item.value, "kind": item.kind})
    return {"added": added, "rejected": rejected}


@tool("list_credentials", "List project credentials metadata (never secrets).",
      {"type": "object", "properties": {"project_id": {"type": "string"}},
       "required": ["project_id"], "additionalProperties": False})
def tool_list_credentials(args: dict) -> Any:
    _require(args, "project_id")
    from ..core import credentials

    rows = credentials.list_credentials(args["project_id"])
    return {"credentials": [{"id": r["id"], "name": r.get("name"),
                             "auth_type": r.get("auth_type"),
                             "protocol": r.get("protocol"),
                             "target": r.get("target"), "port": r.get("port"),
                             "has_secret": r.get("has_secret")} for r in rows]}


@tool("create_scan",
      "Create an authorized scan. scan_type is vulnerability, infrastructure or cloud; "
      "tools must belong to that type; credential_ids are project credential ids.",
      {"type": "object", "properties": {
          "project_id": {"type": "string"},
          "scan_type": {"type": "string", "enum": ["vulnerability", "infrastructure", "cloud"]},
          "target_ids": {"type": "array", "items": {"type": "string"}},
          "tools": {"type": "array", "items": {"type": "string"}},
          "credential_ids": {"type": "array", "items": {"type": "string"}},
          "profile": {"type": "string", "default": "custom"},
          "name": {"type": "string"},
          "options": {"type": "object"},
          "authorization_note": {"type": "string"}},
       "required": ["project_id", "scan_type", "authorization_note"],
       "additionalProperties": False})
def tool_create_scan(args: dict) -> Any:
    _require(args, "project_id", "scan_type", "authorization_note")
    note = str(args["authorization_note"]).strip()
    if len(note) < 4:
        raise ValueError("authorization_note must explain the authorization (min 4 chars)")
    payload = ScanCreate(
        project_id=args["project_id"], scan_type=args.get("scan_type") or "vulnerability",
        name=args.get("name"), profile=args.get("profile") or "custom",
        target_ids=args.get("target_ids") or [], tools=args.get("tools") or [],
        credential_ids=args.get("credential_ids") or [],
        options=args.get("options") or {},
        authorization=Authorization(confirmed=True, note=note),
    )
    scan = scanning.create_scan(payload)
    return {"scan_id": scan["id"], "status": scan["status"],
            "scan_type": scan["scan_type"], "tools": scan["enabled_tools"]}


@tool("get_scan", "Get scan status, steps and findings count.",
      {"type": "object", "properties": {"scan_id": {"type": "string"}},
       "required": ["scan_id"], "additionalProperties": False})
def tool_get_scan(args: dict) -> Any:
    _require(args, "scan_id")
    scan = scanning.get_scan(args["scan_id"])
    if not scan:
        raise ValueError("scan not found")
    return {
        "id": scan["id"], "status": scan["status"], "progress": scan["progress"],
        "scan_type": scan["scan_type"], "error": scan.get("error") or "",
        "stats": scan.get("stats") or {},
        "steps": [{"key": s["key"], "status": s["status"], "findings": s["findings_count"],
                   "error": s.get("error") or ""} for s in scan.get("steps") or []],
        "findings": scan.get("finding_count", 0),
    }


@tool("wait_scan", "Wait until a scan reaches a terminal state, then return its summary.",
      {"type": "object", "properties": {
          "scan_id": {"type": "string"},
          "timeout_seconds": {"type": "integer", "default": 600}},
       "required": ["scan_id"], "additionalProperties": False})
def tool_wait_scan(args: dict) -> Any:
    _require(args, "scan_id")
    timeout = max(5, min(3600, int(args.get("timeout_seconds") or 600)))
    deadline = time.monotonic() + timeout
    while True:
        payload = scanning.progress_payload(args["scan_id"])
        if not payload:
            raise ValueError("scan not found")
        if payload["status"] in {"completed", "failed", "partial", "cancelled"}:
            return tool_get_scan(args)
        if time.monotonic() >= deadline:
            return {"scan_id": args["scan_id"], "status": payload["status"],
                    "progress": payload["progress"], "timed_out": True}
        time.sleep(2)


@tool("cancel_scan", "Request cancellation of a running scan.",
      {"type": "object", "properties": {"scan_id": {"type": "string"}},
       "required": ["scan_id"], "additionalProperties": False})
def tool_cancel_scan(args: dict) -> Any:
    _require(args, "scan_id")
    if not scanning.request_cancel(args["scan_id"]):
        raise ValueError("scan is not running")
    return {"ok": True, "scan_id": args["scan_id"]}


@tool("list_findings",
      "List findings filtered by project and/or scan, with severity/status.",
      {"type": "object", "properties": {
          "project_id": {"type": "string"}, "scan_id": {"type": "string"},
          "severity": {"type": "string"},
          "status": {"type": "string"},
          "limit": {"type": "integer", "default": 50}},
       "additionalProperties": False})
def tool_list_findings(args: dict) -> Any:
    where, params = ["1 = 1"], []
    if args.get("project_id"):
        where.append("project_id = ?")
        params.append(args["project_id"])
    if args.get("scan_id"):
        where.append("scan_id = ?")
        params.append(args["scan_id"])
    if args.get("severity"):
        where.append("severity = ?")
        params.append(str(args["severity"]).lower())
    if args.get("status"):
        where.append("status = ?")
        params.append(str(args["status"]).lower())
    limit = max(1, min(500, int(args.get("limit") or 50)))
    rows = db.query(f"SELECT * FROM findings WHERE {' AND '.join(where)} "
                    f"ORDER BY created_at DESC LIMIT ?", (*params, limit))
    items = []
    for row in rows:
        item = scanning.serialize_finding(row)
        items.append({k: item.get(k) for k in (
            "id", "scan_id", "project_id", "host", "port", "name", "severity",
            "confidence", "status", "tool", "cve", "risk_score", "first_seen")})
    return {"findings": items, "count": len(items)}


@tool("get_finding_evidence",
      "Return linked observations, evaluations, issue and review history of a finding.",
      {"type": "object", "properties": {"finding_id": {"type": "string"}},
       "required": ["finding_id"], "additionalProperties": False})
def tool_get_finding_evidence(args: dict) -> Any:
    _require(args, "finding_id")
    from ..api import findings as findings_api

    return findings_api.finding_evidence(args["finding_id"])


@tool("list_issues", "List canonical issues for a project (status/severity filters).",
      {"type": "object", "properties": {
          "project_id": {"type": "string"}, "status": {"type": "string"},
          "severity": {"type": "string"}},
       "required": ["project_id"], "additionalProperties": False})
def tool_list_issues(args: dict) -> Any:
    _require(args, "project_id")
    return evidence.list_issues(args["project_id"], status=args.get("status") or None,
                                severity=args.get("severity") or None)


@tool("update_issue", "Set lifecycle status, owner or due date for an issue.",
      {"type": "object", "properties": {
          "project_id": {"type": "string"}, "issue_id": {"type": "string"},
          "status": {"type": "string"}, "owner": {"type": "string"},
          "due_date": {"type": "string"}},
       "required": ["project_id", "issue_id"], "additionalProperties": False})
def tool_update_issue(args: dict) -> Any:
    _require(args, "project_id", "issue_id")
    return evidence.update_issue(args["project_id"], args["issue_id"],
                                 status=args.get("status"), owner=args.get("owner"),
                                 due_date=args.get("due_date"))


@tool("get_coverage", "Evidence coverage for a project: assessments, domains, stale evidence.",
      {"type": "object", "properties": {"project_id": {"type": "string"},
                                        "stale_days": {"type": "integer", "default": 30}},
       "required": ["project_id"], "additionalProperties": False})
def tool_get_coverage(args: dict) -> Any:
    _require(args, "project_id")
    return evidence.project_coverage(args["project_id"],
                                     stale_days=int(args.get("stale_days") or 30))


@tool("create_authorization", "Record a dated authorization over an asset set.",
      {"type": "object", "properties": {
          "project_id": {"type": "string"},
          "hosts": {"type": "array", "items": {"type": "string"}},
          "purpose": {"type": "string"}, "approver": {"type": "string"},
          "effective_to": {"type": "string"}, "limitations": {"type": "string"}},
       "required": ["project_id", "hosts", "purpose"], "additionalProperties": False})
def tool_create_authorization(args: dict) -> Any:
    _require(args, "project_id", "purpose")
    if not args.get("hosts"):
        raise ValueError("hosts must be a non-empty list")
    return evidence.create_authorization(
        args["project_id"], purpose=args["purpose"],
        approver=str(args.get("approver") or "operator"),
        hosts=[str(h) for h in args["hosts"]],
        effective_to=args.get("effective_to") or None,
        limitations=str(args.get("limitations") or ""))


@tool("create_report_snapshot",
      "Freeze the current evidence into a snapshot; returns artifact ids and formats.",
      {"type": "object", "properties": {
          "project_id": {"type": "string"},
          "audience": {"type": "string",
                       "enum": ["executive", "technical", "compliance", "remediation"]}},
       "required": ["project_id"], "additionalProperties": False})
def tool_create_snapshot(args: dict) -> Any:
    _require(args, "project_id")
    snapshot = evidence.create_report_snapshot(
        args["project_id"], audience=args.get("audience") or "technical")
    return {"snapshot_id": snapshot["id"], "audience": snapshot["audience"],
            "formats": snapshot["formats"],
            "download_path": (f"/api/projects/{args['project_id']}/report-snapshots/"
                              f"{snapshot['id']}/download?format="),
            "evidence_digest": snapshot["evidence_digest"]}


# -------------------------------------------------------------------- handlers


def _call_tool(name: str, arguments: dict) -> dict:
    entry = next((item for item in TOOLS if item["name"] == name), None)
    if entry is None:
        return _tool_error(f"unknown tool: {name}")
    try:
        result = entry["handler"](arguments or {})
        return _tool_ok(result)
    except Exception as exc:  # domain failures become tool errors, not protocol errors
        message = str(exc)[:2000] or type(exc).__name__
        return _tool_error(message)


def _dispatch(message: dict) -> dict | None:
    """Handle one JSON-RPC request; returns None for notifications."""
    method = str(message.get("method") or "")
    request_id = message.get("id")
    params = message.get("params") or {}
    if "id" not in message:
        return None
    if method == "initialize":
        requested = str(params.get("protocolVersion") or "")
        version = requested if requested in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return {"jsonrpc": "2.0", "id": request_id, "result": {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        }}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {
            "tools": [{"name": t["name"], "description": t["description"],
                       "inputSchema": t["inputSchema"]} for t in TOOLS]}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        if not name:
            return _error(-32602, "params.name is required") | {"id": request_id}
        result = _call_tool(name, params.get("arguments") or {})
        return {"jsonrpc": "2.0", "id": request_id, "result": result}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"resources": []}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"prompts": []}}
    return _error(-32601, f"method not found: {method}") | {"id": request_id}


@router.post("/mcp")
async def mcp_endpoint(request: Request):
    """JSON-RPC 2.0 over HTTP (Streamable HTTP transport, JSON responses)."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(_error(-32700, "parse error"), status_code=400)
    if isinstance(body, list):
        responses = [r for r in (_dispatch(item) for item in body
                                 if isinstance(item, dict)) if r is not None]
        if not responses:
            return JSONResponse({}, status_code=202)
        return JSONResponse(responses)
    if not isinstance(body, dict):
        return JSONResponse(_error(-32600, "invalid request"), status_code=400)
    response = _dispatch(body)
    if response is None:
        return JSONResponse({}, status_code=202)
    return JSONResponse(response)
