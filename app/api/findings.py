"""Global findings explorer API: filters, facets, sorting, CSV export and triage."""
from __future__ import annotations

import csv
from ..core.csvsafe import safe_row
import io
import re
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Response

from .. import config, db
from ..models import FindingReview, FindingUpdate
from ..core.scanning import serialize_finding

router = APIRouter(tags=["findings"])

FINDING_STATUSES = list(db.LIFECYCLE_STATUSES)
CONFIDENCES = ["confirmed", "likely", "informational"]

SEVERITY_RANK_SQL = ("CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 "
                     "WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END")

SORT_SQL = {
    "severity": SEVERITY_RANK_SQL,
    "created": "f.created_at",
    "confidence": "CASE f.confidence WHEN 'confirmed' THEN 3 WHEN 'likely' THEN 2 ELSE 1 END",
    "asset": "f.host COLLATE NOCASE",
    "tool": "f.tool COLLATE NOCASE",
    "status": ("CASE lower(trim(f.status)) WHEN 'confirmed' THEN 'triaged' "
               "WHEN 'accepted' THEN 'accepted_risk' ELSE coalesce(f.status, 'open') END COLLATE NOCASE"),
    "name": "f.name COLLATE NOCASE",
    "risk": "COALESCE(f.risk_score, 0)",
}

# Report-compatible CSV columns plus v2/v3 lifecycle columns (appended so the
# leading columns stay stable for existing consumers).
EXPORT_COLUMNS = [
    "id", "severity", "confidence", "cvss", "cve", "cwe", "owasp", "tool", "phase",
    "name", "host", "port", "service", "target", "status", "template_id",
    "description", "evidence", "remediation", "refs", "fingerprint", "created_at",
    "owner", "due_date", "kev", "epss", "risk_score", "fixed_version", "eol",
    "first_seen", "last_seen", "scan_count",
]

SEARCH_COLUMNS = ("name", "host", "target", "description", "cve", "template_id",
                  "service", "tool", "owner", "cwe", "port", "fixed_version", "id")
SEARCH_FIELDS = {key: key for key in SEARCH_COLUMNS}
SEARCH_FIELDS["asset"] = "host"


def _search(query):
    """AND across terms, OR across fields. User input never becomes a SQL identifier."""
    if len(query) > 512:
        raise HTTPException(422, "Use up to 512 characters")
    tokens = re.findall(r'(?:[^"\s]*"[^"]*"|[^\s]+)', query)
    if len(tokens) > 16:
        raise HTTPException(422, "Use up to 16 terms and 512 characters")
    for token in tokens:
        prefix, sep, rest = token.partition(":")
        column = SEARCH_FIELDS.get(prefix.lower()) if sep and rest else None
        value = (rest if column else token).strip('"')
        if not value:
            continue
        fields = [column] if column else SEARCH_COLUMNS
        if column == "port":
            yield ("q", "CAST(f.port AS TEXT) = ?", [value])
        else:
            clause = " OR ".join(f"instr(lower(f.{key}),lower(?)) > 0" for key in fields)
            yield ("q", f"({clause})", [value] * len(fields))


def _csv_float(value, digits: int = 1) -> str:
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return ""


def _number(value, low: float | None = None, high: float | None = None) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if low is not None:
        number = max(low, number)
    if high is not None:
        number = min(high, number)
    return number


def _conditions(project_id: str | None, scan_id: str | None, severity: str | None,
                status: str | None, tool: str | None, confidence: str | None,
                q: str | None, date_from: str | None, date_to: str | None,
                kev: str | None = None, eol: str | None = None,
                owner: str | None = None, patch_status: str | None = None,
                min_cvss: str | None = None,
                min_epss: str | None = None, validation: str | None = None, asset_id: str | None = None, deadline: str | None = None) -> list[tuple[str, str, list]]:
    conditions: list[tuple[str, str, list]] = []
    if project_id:
        conditions.append(("project", "f.project_id = ?", [project_id]))
    if deadline == "overdue":
        conditions.append(("deadline", "date(f.due_date) < date('now')", []))
    elif deadline == "week":
        conditions.append(("deadline", "date(f.due_date) BETWEEN date('now') AND date('now','+6 days')", []))
    elif deadline == "later":
        conditions.append(("deadline", "date(f.due_date) > date('now','+6 days')", []))
    elif deadline == "unset":
        conditions.append(("deadline", "date(f.due_date) IS NULL", []))
    if asset_id:
        conditions.append(("asset", """EXISTS (SELECT 1 FROM assets a
            WHERE a.id=? AND a.project_id=f.project_id AND
            (f.asset_id=a.id OR (COALESCE(f.asset_id,'')='' AND lower(f.host)=lower(a.host))))""", [asset_id]))
    if scan_id:
        conditions.append(("scan", "f.scan_id = ?", [scan_id]))
    severities = [s.lower() for s in db.parse_csv(severity)
                  if s.lower() in config.SEVERITIES]
    if severities:
        conditions.append(("severity",
                           f"f.severity IN ({','.join('?' for _ in severities)})",
                           severities))
    if status == "reported":
        conditions.append(("status", "COALESCE(f.status,'') != 'false_positive'", []))
    elif status and status != "all":
        wanted: list[str] = []
        for value in db.parse_csv(status):
            canonical = db.normalize_status(value, default="")
            if not canonical:
                continue
            wanted.append(canonical)
            # legacy rows keep the raw v2 value; match those too
            wanted.extend(alias for alias, target in db.STATUS_ALIASES.items()
                          if target == canonical)
        if wanted:
            wanted = list(dict.fromkeys(wanted))
            conditions.append(("status",
                               f"f.status IN ({','.join('?' for _ in wanted)})", wanted))
    if tool and tool != "all":
        conditions.append(("tool", "f.tool = ?", [tool]))
    confidences = [c.lower() for c in db.parse_csv(confidence)
                   if c.lower() in CONFIDENCES]
    if confidences:
        conditions.append(("confidence",
                           f"f.confidence IN ({','.join('?' for _ in confidences)})",
                           confidences))
    if q:
        conditions.extend(_search(q))
    if validation:
        conditions.append(("validation", "COALESCE(NULLIF(f.validation_status,''),'observed')=?", [validation]))
    low = db.iso_bound(date_from)
    high = db.iso_bound(date_to, end=True)
    if low:
        conditions.append(("date", "f.created_at >= ?", [low]))
    if high:
        conditions.append(("date", "f.created_at <= ?", [high]))
    kev_flag = db.parse_flag(kev)
    if kev_flag is not None:
        conditions.append(("kev", "COALESCE(f.kev, 0) = ?", [kev_flag]))
    eol_flag = db.parse_flag(eol)
    if eol_flag is not None:
        conditions.append(("eol", "COALESCE(f.eol, 0) = ?", [eol_flag]))
    if owner:
        token = owner.strip()
        if token.lower() in {"unassigned", "none", "-", "null"}:
            conditions.append(("owner", "COALESCE(f.owner, '') = ''", []))
        else:
            conditions.append(("owner", "f.owner = ?", [token[:120]]))
    patch_statuses = [value for value in db.parse_csv(patch_status)]
    if patch_statuses:
        conditions.append(("patch",
                           f"COALESCE(f.patch_status, '') IN "
                           f"({','.join('?' for _ in patch_statuses)})", patch_statuses))
    cvss_floor = _number(min_cvss, 0.0, 10.0)
    if cvss_floor is not None:
        conditions.append(("min_cvss", "f.cvss >= ?", [cvss_floor]))
    epss_floor = _number(min_epss, 0.0, 1.0)
    if epss_floor is not None:
        conditions.append(("min_epss", "f.epss >= ?", [epss_floor]))
    return conditions


def _order_clause(sort: str | None, order: str | None) -> str:
    direction = "ASC" if str(order or "desc").lower() == "asc" else "DESC"
    if sort == "age":
        age_order = "ASC" if direction == "DESC" else "DESC"
        return f"COALESCE(NULLIF(f.first_seen,''), f.created_at) {age_order}, f.id"
    if sort == "deadline":
        return f"date(f.due_date) IS NULL, date(f.due_date) {direction}, {SEVERITY_RANK_SQL} DESC, f.id"
    if sort == "cvss":
        # NULL CVSS always sorts last, then the requested direction, then stable ids.
        return f"f.cvss IS NULL ASC, f.cvss {direction}, f.created_at DESC, f.id ASC"
    if sort == "risk":
        return (f"COALESCE(f.risk_score, 0) {direction}, "
                f"{SEVERITY_RANK_SQL} DESC, f.created_at DESC, f.id ASC")
    expression = SORT_SQL.get(sort or "severity", SEVERITY_RANK_SQL)
    return f"{expression} {direction}, f.created_at DESC, f.id ASC"


def _severity_facet(conditions: list[tuple[str, str, list]]) -> dict:
    facet = {sev: 0 for sev in config.SEVERITIES}
    clause, params = db.build_where(conditions, exclude="severity")
    for row in db.query(f"SELECT f.severity AS k, COUNT(*) AS c FROM findings f "
                        f"{clause} GROUP BY f.severity", params):
        key = row["k"] if row["k"] in facet else "info"
        facet[key] += int(row["c"])
    return facet


def _lifecycle_facet(conditions: list[tuple[str, str, list]]) -> dict:
    facet = db.status_template()
    clause, params = db.build_where(conditions, exclude="status")
    for row in db.query(f"SELECT f.status AS k, COUNT(*) AS c FROM findings f "
                        f"{clause} GROUP BY f.status", params):
        facet[db.normalize_status(row["k"])] += int(row["c"])
    return facet


def _confidence_facet(conditions: list[tuple[str, str, list]]) -> dict:
    facet = {conf: 0 for conf in CONFIDENCES}
    clause, params = db.build_where(conditions, exclude="confidence")
    for row in db.query(f"SELECT f.confidence AS k, COUNT(*) AS c FROM findings f "
                        f"{clause} GROUP BY f.confidence", params):
        key = row["k"] if row["k"] in facet else "likely"
        facet[key] += int(row["c"])
    return facet


def _tool_facet(conditions: list[tuple[str, str, list]]) -> dict:
    clause, params = db.build_where(conditions, exclude="tool")
    rows = db.query(f"SELECT f.tool AS k, COUNT(*) AS c FROM findings f {clause} "
                    f"GROUP BY f.tool", params)
    counts = {row["k"]: int(row["c"]) for row in rows if row["k"]}
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return dict(ordered)


def _project_facet(conditions: list[tuple[str, str, list]]) -> dict:
    clause, params = db.build_where(conditions, exclude="project")
    rows = db.query(f"SELECT f.project_id AS id, p.name AS name, COUNT(*) AS c "
                    f"FROM findings f LEFT JOIN projects p ON p.id = f.project_id "
                    f"{clause} GROUP BY f.project_id, p.name ORDER BY c DESC", params)
    return {row["id"]: {"id": row["id"], "name": row["name"] or "",
                        "count": int(row["c"])} for row in rows}


def _flag_facet(conditions: list[tuple[str, str, list]], column: str, key: str) -> dict:
    facet = {"0": 0, "1": 0}
    clause, params = db.build_where(conditions, exclude=key)
    for row in db.query(f"SELECT COALESCE(f.{column}, 0) AS k, COUNT(*) AS c "
                        f"FROM findings f {clause} GROUP BY COALESCE(f.{column}, 0)",
                        params):
        facet["1" if int(row["k"] or 0) else "0"] += int(row["c"])
    return facet


def _facets(conditions: list[tuple[str, str, list]]) -> dict:
    clause, params = db.build_where(conditions, exclude="owner")
    owners = db.query(f"SELECT f.owner AS k, COUNT(*) AS c FROM findings f {clause} "
                      "GROUP BY f.owner ORDER BY c DESC", params)
    lifecycle = _lifecycle_facet(conditions)
    return {
        "owner": {r["k"]: r["c"] for r in owners if r["k"]},
        "severity": _severity_facet(conditions),
        "status": dict(lifecycle),
        "lifecycle": lifecycle,
        "confidence": _confidence_facet(conditions),
        "tool": _tool_facet(conditions),
        "project": _project_facet(conditions),
        "kev": _flag_facet(conditions, "kev", "kev"),
        "eol": _flag_facet(conditions, "eol", "eol"),
    }


def _select(conditions: list[tuple[str, str, list]], sort: str | None, order: str | None,
            limit: int | None = None, offset: int = 0) -> list[dict]:
    clause, params = db.build_where(conditions)
    sql = (f"SELECT f.*, p.name AS project_name, s.name AS scan_name FROM findings f "
           f"LEFT JOIN projects p ON p.id = f.project_id "
           f"LEFT JOIN scans s ON s.id = f.scan_id {clause} "
           f"ORDER BY {_order_clause(sort, order)}")
    values = list(params)
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        values.extend([limit, offset])
    rows = db.query(sql, values)
    items = []
    for row in rows:
        item = serialize_finding(row)
        item["project_name"] = row.get("project_name")
        item["scan_name"] = row.get("scan_name")
        items.append(item)
    return items


@router.get("/findings")
def list_findings(project_id: str | None = None, scan_id: str | None = None, asset_id: str | None = None, deadline: str | None = None,
                  severity: str | None = None, status: str | None = None,
                  tool: str | None = None, confidence: str | None = None,
                  q: str | None = None, date_from: str | None = None,
                  date_to: str | None = None, kev: str | None = None,
                  eol: str | None = None, owner: str | None = None,
                  patch_status: str | None = None, min_cvss: str | None = None,
                  min_epss: str | None = None, validation: str | None = None, sort: str | None = "severity",
                  order: str | None = "desc", limit: int = 50, offset: int = 0):
    limit = max(1, min(500, int(limit or 50)))
    offset = max(0, int(offset or 0))
    conditions = _conditions(project_id, scan_id, severity, status, tool, confidence,
                             q, date_from, date_to, kev, eol, owner, patch_status,
                             min_cvss, min_epss, validation, asset_id, deadline)
    clause, params = db.build_where(conditions)
    summary = db.query_one(f"""SELECT count(*) AS total,
        count(CASE WHEN f.severity='critical' THEN 1 END) AS critical,
        count(CASE WHEN f.severity='high' THEN 1 END) AS high,
        count(CASE WHEN f.kev=1 THEN 1 END) AS exploited,
        count(CASE WHEN coalesce(f.owner,'')='' THEN 1 END) AS unassigned,
        count(CASE WHEN date(f.due_date)<date('now') THEN 1 END) AS overdue,
        count(CASE WHEN date(f.due_date) BETWEEN date('now') AND date('now','+6 days') THEN 1 END) AS week,
        count(CASE WHEN date(f.due_date) > date('now','+6 days') THEN 1 END) AS later,
        count(CASE WHEN date(f.due_date) IS NULL THEN 1 END) AS unset,
        count(DISTINCT lower(nullif(f.host,''))) AS hosts,
        min(coalesce(nullif(f.first_seen,''),nullif(f.created_at,''))) AS oldest
        FROM findings f {clause}""", params)
    total = summary["total"]
    items = _select(conditions, sort, order, limit, offset)
    return {"items": items, "total": total, "limit": limit, "offset": offset,
            "summary": summary, "facets": _facets(conditions)}


def _csv_row(item: dict) -> list:
    refs = item.get("refs") or []
    return [
        item["id"], item["severity"], item.get("confidence") or "likely",
        _csv_float(item.get("cvss"), 1),
        item.get("cve") or "", item.get("cwe") or "", item.get("owasp") or "",
        item.get("tool") or "", item.get("phase") or "", item.get("name") or "",
        item.get("host") or "", "" if item.get("port") in (None, "") else item["port"],
        item.get("service") or "", item.get("target") or "", item.get("status") or "",
        item.get("template_id") or "", item.get("description") or "",
        item.get("evidence") or "", item.get("remediation") or "",
        "; ".join(str(ref) for ref in refs), item.get("fingerprint") or "",
        item.get("created_at") or "",
        item.get("owner") or "", item.get("due_date") or "",
        int(item.get("kev") or 0), _csv_float(item.get("epss"), 4),
        _csv_float(item.get("risk_score"), 1), item.get("fixed_version") or "",
        int(item.get("eol") or 0), item.get("first_seen") or "",
        item.get("last_seen") or "", int(item.get("scan_count") or 1),
    ]


@router.get("/findings/export")
def export_findings(project_id: str | None = None, scan_id: str | None = None, asset_id: str | None = None, deadline: str | None = None,
                    severity: str | None = None, status: str | None = None,
                    tool: str | None = None, confidence: str | None = None,
                    q: str | None = None, date_from: str | None = None,
                    date_to: str | None = None, kev: str | None = None,
                    eol: str | None = None, owner: str | None = None,
                    patch_status: str | None = None, min_cvss: str | None = None,
                    min_epss: str | None = None, validation: str | None = None, sort: str | None = "severity",
                    order: str | None = "desc"):
    conditions = _conditions(project_id, scan_id, severity, status, tool, confidence,
                             q, date_from, date_to, kev, eol, owner, patch_status,
                             min_cvss, min_epss, validation, asset_id, deadline)
    items = _select(conditions, sort, order)
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(EXPORT_COLUMNS)
    for item in items:
        writer.writerow(safe_row(_csv_row(item)))
    payload = ("\ufeff" + buffer.getvalue()).encode("utf-8")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"aegis-findings-{stamp}.csv"
    return Response(content=payload, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"',
                             "Cache-Control": "no-store"})


@router.patch("/findings/{finding_id}")
def update_finding(finding_id: str, payload: FindingUpdate):
    """Lifecycle/owner/due/confidence update in a single transaction.

    One connection, one audit insert: keeps bursts of triage PATCHes fast under
    WAL and avoids interleaving readers between the read and the write.
    """
    data = payload.model_dump(exclude_unset=True)
    if not data:
        raise HTTPException(400, "nothing to update")
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not row:
            raise HTTPException(404, "finding not found")
        row = dict(row)
        update: dict = {}
        changes: list[str] = []
        final_status = db.normalize_status(
            data.get("status") if data.get("status") is not None else row.get("status"))
        ticket_ref = str(data.get("ticket_ref", row.get("ticket_ref") or "")).strip()
        triage_reason = str(data.get("triage_reason", row.get("triage_reason") or "")).strip()
        acceptance_ref = str(data.get("acceptance_ref", row.get("acceptance_ref") or "")).strip()
        acceptance_approved = str(data.get("acceptance_approved_by",
                                        row.get("acceptance_approved_by") or "")).strip()
        if final_status in {"triaged", "assigned"} and not ticket_ref:
            raise HTTPException(400, "ticket_ref is required when triaged or assigned")
        if final_status == "accepted_risk":
            if not triage_reason:
                raise HTTPException(400, "triage_reason is required for accepted risk")
            if not acceptance_ref:
                raise HTTPException(400, "acceptance_ref is required for accepted risk")
            if not acceptance_approved:
                raise HTTPException(400, "acceptance_approved_by is required for accepted risk")
        if data.get("status") is not None:
            status = final_status
            if status != db.normalize_status(row.get("status")):
                update["status"] = status
                changes.append(f"status={status}")
        for field, label in (("ticket_ref", "ticket_ref"),
                             ("triage_reason", "triage_reason"),
                             ("acceptance_ref", "acceptance_ref"),
                             ("acceptance_expires", "acceptance_expires"),
                             ("acceptance_approved_by", "acceptance_approved_by")):
            if field in data:
                value = str(data.get(field) or "").strip()
                if value != str(row.get(field) or ""):
                    update[field] = value
                    changes.append(f"{label}={value or '(cleared)'}")
        if data.get("confidence") is not None:
            update["confidence"] = data["confidence"]
            changes.append(f"confidence={data['confidence']}")
        if data.get("owner") is not None:
            owner = str(data["owner"]).strip()[:120]
            if owner != (row.get("owner") or ""):
                update["owner"] = owner
                changes.append(f"owner={owner or '(cleared)'}")
        if data.get("due_date") is not None:
            due_date = str(data["due_date"]).strip()
            if due_date != (row.get("due_date") or ""):
                update["due_date"] = due_date
                changes.append(f"due_date={due_date or '(cleared)'}")
        if data.get("note"):
            stamp = db.now()
            note = f"\n\n[Analyst note {stamp}] {str(data['note']).strip()[:2000]}"
            update["evidence"] = ((row.get("evidence") or "") + note)[:8000]
            changes.append("note")
        if not update:
            # Idempotent PATCH: values already match, no audit noise.
            return serialize_finding(row)
        sets = ", ".join(f"{key} = ?" for key in update)
        conn.execute(f"UPDATE findings SET {sets} WHERE id = ?",
                     (*update.values(), finding_id))
        conn.execute(
            "INSERT INTO audit (id, ts, actor, action, detail, scan_id, project_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (db.uid("aud_"), db.now(), "operator", "finding.updated",
             (f"{finding_id} " + " ".join(changes))[:2000],
             row.get("scan_id"), row.get("project_id")))
        updated = conn.execute("SELECT * FROM findings WHERE id = ?",
                               (finding_id,)).fetchone()
    return serialize_finding(dict(updated))


# ---------------------------------------------------------------- evidence view

def _linked_observations(finding: dict) -> list[dict]:
    """Observations that support a finding, matched on asset and control id."""
    project_id = finding.get("project_id") or ""
    control = (finding.get("template_id") or "").strip()
    asset_id = (finding.get("asset_id") or "").strip()
    rows: list[dict] = []
    if asset_id:
        rows = db.query(
            "SELECT * FROM observations WHERE asset_id = ? ORDER BY observed_at DESC LIMIT 200",
            (asset_id,))
    if not rows and control:
        rows = db.query(
            """SELECT o.* FROM observations o
               JOIN artifacts a ON a.id = o.artifact_id
               JOIN assessments s ON s.id = a.assessment_id
               WHERE s.project_id = ? AND o.component = ?
               ORDER BY o.observed_at DESC LIMIT 200""", (project_id, control))
    return rows


@router.get("/findings/{finding_id}/evidence")
def finding_evidence(finding_id: str):
    finding = db.query_one("SELECT * FROM findings WHERE id = ?", (finding_id,))
    if not finding:
        raise HTTPException(404, "finding not found")
    observations = _linked_observations(finding)
    evaluation_rows = []
    if observations:
        ids = [row["id"] for row in observations]
        marks = ",".join("?" for _ in ids)
        evaluation_rows = db.query(
            f"SELECT * FROM evaluations WHERE observation_id IN ({marks}) "
            f"ORDER BY decided_at DESC, rowid DESC", ids)
    issue = None
    if finding.get("project_id"):
        from ..core import evidence as evidence_module

        key = evidence_module.canonical_issue_key(
            finding.get("host") or finding.get("target") or "",
            finding.get("template_id") or (finding.get("tool") or ""),
            "")
        issue = db.query_one("SELECT * FROM issues WHERE project_id = ? AND canonical_key = ?",
                             (finding["project_id"], key))
    reviews = db.query("SELECT * FROM finding_reviews WHERE finding_id = ? "
                       "ORDER BY created_at DESC, rowid DESC", (finding_id,))
    return {
        "finding": serialize_finding(finding),
        "observations": observations,
        "evaluations": evaluation_rows,
        "issue": issue,
        "reviews": reviews,
        "evidence_state": ("linked" if observations else "no_linked_observation"),
    }


@router.post("/findings/{finding_id}/reviews", status_code=201)
def review_finding(finding_id: str, payload: FindingReview):
    finding = db.query_one("SELECT * FROM findings WHERE id = ?", (finding_id,))
    if not finding:
        raise HTTPException(404, "finding not found")

    current = db.normalize_status(finding.get("status"))
    if payload.expected_status and payload.expected_status != current:
        raise HTTPException(409, f"finding changed: expected status "
                                 f"{payload.expected_status!r}, current {current!r}")

    status_after = current
    if payload.decision in db.LIFECYCLE_STATUSES:
        status_after = payload.decision
        db.update("findings", finding_id, {"status": status_after})

    record = {
        "id": db.uid("frv_"), "finding_id": finding_id, "actor": payload.actor[:120],
        "decision": payload.decision, "rationale": payload.rationale[:4000],
        "status_before": current, "status_after": status_after, "created_at": db.now(),
        "expires_at": payload.expires_at.isoformat(timespec="seconds")
        if payload.expires_at else "",
    }
    db.insert("finding_reviews", record)
    db.audit("finding.reviewed",
             f"{finding_id} {payload.decision} by {payload.actor} "
             f"({current} -> {status_after})",
             project_id=finding.get("project_id"))
    return record
