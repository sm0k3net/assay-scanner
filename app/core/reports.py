"""Professional, self-contained report generation for Assay.

Public API
----------
``generate_report(scan_id, fmt)``
    Render an ``html``, ``csv`` or ``pdf`` report for a scan, store it under
    ``data/reports/<scan_id>/`` and record it in the ``reports`` table.

``list_reports(scan_id)``
    Reports recorded for a scan, newest first, each with a download ``url``.

``report_file(report_id)``
    ``(path, row)`` for an existing report, or ``None`` when the row/path is
    missing. Paths outside the reports directory are refused.

Everything is read straight from SQLite through :mod:`app.db`; no FastAPI or
pipeline imports are required, so reports can be generated from a worker
thread, a CLI or a test.

v3 adds the infrastructure view: asset and service inventory, OS/EOL state,
missing patches, CVE/KEV/EPSS/risk scoring, lifecycle/owner/due metadata,
credentialed coverage (metadata only — secrets are never read) and explicit
"cannot verify" limitations for zero, partial and unauthenticated scans.
"""
from __future__ import annotations

import csv
from .csvsafe import safe_row
import io
import json
import re
import secrets
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import config, db
from .finding_content import finding_references

# --------------------------------------------------------------------------- constants

TEMPLATE_DIR = config.BASE_DIR / "app" / "templates"
TEMPLATE_NAME = "report.html"
CSS_NAME = "report_print.css"

FORMATS = ("html", "csv", "pdf")

# Existing columns keep their position so downstream spreadsheets do not break;
# the v3 risk/lifecycle columns are appended.
CSV_COLUMNS = [
    "id", "severity", "confidence", "cvss", "cve", "cwe", "owasp", "tool", "phase",
    "name", "host", "port", "service", "target", "status", "template_id", "description",
    "evidence", "remediation", "refs", "fingerprint", "created_at",
    "owner", "due_date", "kev", "epss", "risk_score", "cvss_vector", "fixed_version",
    "eol", "patch_status", "first_seen", "last_seen", "scan_count",
]

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_LABEL = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "info": "Info",
}
SEVERITY_COLOR = {
    "critical": "#dc2626", "high": "#ea580c", "medium": "#d97706",
    "low": "#0284c7", "info": "#64748b",
}
SEVERITY_WEIGHT = {"critical": 12.0, "high": 6.0, "medium": 3.0, "low": 1.0, "info": 0.2}

# Confidence is additive to the v1 data model. Rows written before the column
# existed are scored as "likely" unless the database migration already
# backfilled them as informational observations.
CONFIDENCE_ORDER = ["confirmed", "likely", "informational"]
CONFIDENCE_LABEL = {
    "confirmed": "Confirmed", "likely": "Likely", "informational": "Informational",
}
CONFIDENCE_COLOR = {
    "confirmed": "#15803d", "likely": "#b45309", "informational": "#475569",
}
CONFIDENCE_DESCRIPTION = {
    "confirmed": "Validated by content inspection, an authenticated package check or a reproduced proof.",
    "likely": "Strong heuristic, banner/version correlation or advisory match that was not fully proven.",
    "informational": "Observation or metadata; excluded from risk scoring and findings.",
}

STATUS_LABEL = {
    "completed": "Completed", "success": "Completed", "done": "Completed",
    "failed": "Failed", "error": "Failed", "cancelled": "Cancelled",
    "canceled": "Cancelled", "running": "Running", "pending": "Pending",
    "queued": "Queued", "skipped": "Skipped", "partial": "Partial",
}

# Finding lifecycle (v3). ``accepted`` is the legacy spelling of accepted_risk.
LIFECYCLE_ORDER = [
    "open", "triaged", "assigned", "accepted_risk", "mitigated", "verified_fixed",
]
LIFECYCLE_LABEL = {
    "open": "Open", "triaged": "Triaged", "assigned": "Assigned",
    "accepted_risk": "Accepted risk", "mitigated": "Mitigated",
    "verified_fixed": "Verified fixed", "false_positive": "False positive",
}
LIFECYCLE_COLOR = {
    "open": "#dc2626", "triaged": "#d97706", "assigned": "#2563eb",
    "accepted_risk": "#7c3aed", "mitigated": "#0d9488", "verified_fixed": "#15803d",
    "false_positive": "#94a3b8",
}
STATUS_ALIASES = {
    "accepted": "accepted_risk", "false-positive": "false_positive",
    "falsepositive": "false_positive", "fixed": "verified_fixed",
    "in-progress": "assigned", "in_progress": "assigned",
}

# Patch state recorded by the infrastructure tools (unknown vocabulary is
# rendered as a neutral "recorded" chip rather than being guessed).
PATCH_ORDER = ["missing", "update_available", "pending", "patched", "not_applicable"]
PATCH_LABEL = {
    "": "Not recorded", "missing": "Missing patch", "update_available": "Update available",
    "pending": "Patch pending", "patched": "Patched", "not_applicable": "Not applicable",
    "unknown": "Unknown",
}

CRITICALITY_ORDER = ["critical", "high", "medium", "low"]
CRITICALITY_LABEL = {
    "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
    "": "Unspecified",
}
CRITICALITY_COLOR = {
    "critical": "#dc2626", "high": "#ea580c", "medium": "#d97706",
    "low": "#0284c7", "": "#94a3b8",
}

KIND_LABEL = {
    "domain": "domain", "ip": "IP address", "cidr": "CIDR range",
    "range": "IP range", "url": "web URL", "host": "host",
}

KIND_PLURAL = {
    "domain": "domains", "ip": "IP addresses", "cidr": "CIDR ranges",
    "range": "IP ranges", "url": "web URLs", "host": "hosts",
}

PHASE_ALIASES = {
    "pre-engagement": "pre-engagement",
    "recon": "discovery", "reconnaissance": "discovery", "discovery": "discovery",
    "enumeration": "enumeration",
    "vulnerability": "vulnerability-analysis",
    "vulnerability-analysis": "vulnerability-analysis",
    "verification": "verification-exploitation",
    "exploitation": "verification-exploitation",
    "verification-exploitation": "verification-exploitation",
    "reporting": "reporting",
}

PHASE_OBJECTIVES = {
    "pre-engagement": "Authorization confirmation, scope definition and rules of engagement.",
    "discovery": "Host and service discovery across every in-scope asset.",
    "enumeration": "Technology fingerprinting plus content and path discovery.",
    "vulnerability-analysis": "Template, signature, version and advisory checks mapped to known weaknesses.",
    "verification-exploitation": "Targeted verification of exploitable conditions within authorized scope.",
    "reporting": "Normalization, de-duplication, risk scoring and report production.",
}

PHASE_PROCESS_LABEL = {
    "pre-engagement": "Engagement setup (process)",
    "reporting": "Assay report engine",
}

INTERNAL_TOOLS = {"aegis", "report", "reports", "internal", "system"}

GLOSSARY = [
    ("CVSS", "Common Vulnerability Scoring System v3.1 base score from 0.0 to 10.0; "
             "higher values indicate greater technical severity."),
    ("CVE", "Common Vulnerabilities and Exposures identifier assigned to a publicly "
            "disclosed vulnerability."),
    ("CISA KEV", "CISA Known Exploited Vulnerabilities catalog. A KEV flag means the "
                 "vulnerability is known to be exploited in the wild and should be "
                 "remediated ahead of its CVSS ranking."),
    ("EPSS", "Exploit Prediction Scoring System probability (0-100%) that a CVE will be "
             "exploited in the next 30 days. It complements CVSS severity with likelihood."),
    ("Risk score", "Assay exposure score (0-100) combining CVSS with KEV and EPSS signals "
                   "and asset context. It prioritizes remediation; it is not a universal "
                   "industry score."),
    ("PTES", "Penetration Testing Execution Standard, the six-phase methodology followed "
             "by the Assay pipeline."),
    ("EOL", "End-of-life software: the vendor no longer ships security updates, so known "
            "vulnerabilities may remain unpatched indefinitely."),
    ("Missing patch", "An installed package or service version that is older than the "
                      "vendor-fixed version recorded for a CVE."),
    ("Lifecycle status", "Triage state of a finding: open, triaged, assigned, accepted risk, "
                         "mitigated or verified fixed. False positives are excluded."),
    ("Confidence", "How strongly a finding is proven: confirmed by content validation or a "
                   "reproduced proof, likely from a strong heuristic, or informational as an "
                   "observation excluded from risk scoring."),
    ("Credentialed coverage", "Hosts checked with a read-only authenticated session. Only "
                              "credential metadata is ever reported; secrets are never read "
                              "into a report."),
    ("Fingerprint", "Stable hash used to de-duplicate findings reported by multiple tools "
                    "for the same asset and weakness."),
    ("Risk posture", "Weighted exposure score derived from confirmed and likely findings only, "
                     "normalized to a 0-100 scale. Informational observations score zero."),
]

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
HOST_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
PATCH_NAME_RE = re.compile(
    r"(?:missing patch|unpatched|outdated|end-of-life software)\s*:?\s*"
    r"(?P<product>[A-Za-z0-9][\w .+/()-]*?)\s+"
    r"(?P<version>\d[\w.~+:-]*)\b", re.I)

SENSITIVE_OPTION_RE = re.compile(r"secret|password|passwd|passphrase|token|api[_-]?key|private|headers|_args", re.I)

# --------------------------------------------------------------------------- jinja env

_env = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


# --------------------------------------------------------------------------- small utils


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            dt = None
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y/%m/%d %H:%M:%S"):
                try:
                    dt = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
            if dt is None:
                return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _fmt_dt(value: Any, fallback: str = "—") -> str:
    dt = _parse_dt(value)
    if dt is None:
        return fallback
    return f"{dt.day:02d} {dt:%b %Y} {dt:%H:%M} UTC"


def _fmt_day(value: Any, fallback: str = "—") -> str:
    dt = _parse_dt(value)
    if dt is None:
        return fallback
    return f"{dt.day:02d} {dt:%b %Y}"


def _fmt_duration(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    if seconds < 1:
        return "<1s"
    seconds = int(round(seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}h {minutes:02d}m"
    if minutes:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"


def _clean_text(value: Any, limit: int = 20000) -> str:
    """Strip ANSI escapes and control characters that would corrupt the PDF."""
    if value is None:
        return ""
    text = ANSI_RE.sub("", str(value))
    text = CONTROL_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    text = text.strip()
    if len(text) > limit:
        text = text[:limit].rstrip() + "\n… [output truncated for report]"
    return text


def _one_line(value: Any, limit: int = 220) -> str:
    text = re.sub(r"\s+", " ", _clean_text(value, limit * 3)).strip()
    if len(text) > limit:
        text = text[:limit].rstrip() + "…"
    return text


def _norm_severity(value: Any) -> str:
    text = str(value or "info").strip().lower()
    for sev in SEVERITY_ORDER:
        if sev in text:
            return sev
    return "info"


def _norm_confidence(value: Any) -> str:
    """Map stored confidence to the v2 vocabulary, defaulting to ``likely``.

    Old databases predate the column; their rows are treated as likely findings
    so reporting never silently drops or overstates them.
    """
    text = str(value or "").strip().lower()
    if text in CONFIDENCE_LABEL:
        return text
    if text in ("info", "observation", "observational", "not-applicable", "n/a"):
        return "informational"
    if text.startswith("confirm") or text.startswith("verif"):
        return "confirmed"
    if text.startswith("inform"):
        return "informational"
    if text.startswith("like") or text.startswith("probable") or text.startswith("possible"):
        return "likely"
    return "likely"


def _is_false_positive(value: Any) -> bool:
    """True when a finding was triaged as a false positive.

    Accepts the stored snake_case value plus the common hand-written variants;
    false positives are kept in the CSV but excluded from every report section
    that presents vulnerabilities.
    """
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    return text in {"false_positive", "falsepositive", "fp", "not_a_finding"}


def _norm_status(value: Any) -> str:
    text = str(value or "").strip().lower().replace(" ", "_")
    text = STATUS_ALIASES.get(text, text)
    return text or "open"


def _norm_patch_status(value: Any) -> str:
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    if not text:
        return ""
    if text in {"missing", "required", "unpatched", "not_patched", "update_required"}:
        return "missing"
    if text in {"available", "update_available", "updates_available", "outdated",
                "vulnerable", "pending_update"}:
        return "update_available"
    if text in {"pending", "scheduled", "in_progress"}:
        return "pending"
    if text in {"patched", "fixed", "up_to_date", "updated", "current", "installed"}:
        return "patched"
    if text in {"not_applicable", "n/a", "na", "none"}:
        return "not_applicable"
    return "unknown"


def _norm_phase(value: Any) -> str:
    text = str(value or "").strip().lower().replace(" ", "-")
    return PHASE_ALIASES.get(text, text or "vulnerability-analysis")


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().lower()
    return text in {"1", "true", "yes", "y", "kev", "confirmed"}


def _fmt_cvss(value: Any) -> str:
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return "—"


def _fmt_risk(value: Any) -> str:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return "—"
    return f"{score:.1f}"


def _risk_tone(score: Any) -> str:
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "na"
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def _epss_pct(value: Any) -> float | None:
    try:
        pct = float(value)
    except (TypeError, ValueError):
        return None
    if pct < 0:
        return None
    if pct <= 1.0:
        pct *= 100.0
    return max(0.0, min(100.0, pct))


def _fmt_epss(value: Any) -> str:
    pct = _epss_pct(value)
    if pct is None:
        return "—"
    return f"{pct:.1f}%"


def _fmt_score(value: Any) -> str:
    try:
        return f"{float(value):.2f}"
    except (TypeError, ValueError):
        return ""


def _iso(value: Any) -> str:
    """Machine-readable cell value for CSV (never a display glyph)."""
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text in {"—", "-"} else text


def _norm_host(value: Any) -> str:
    """Normalise a URL/host:port/host value to a bare lowercase host."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    text = HOST_RE.sub("", text)
    text = text.split("/")[0].split("?")[0].split("#")[0]
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.startswith("["):                      # [2001:db8::1]:443
        end = text.find("]")
        if end > 0:
            return text[1:end] or text
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        if port.isdigit():
            return host
    return text.strip(".")


def _host_matches(left: Any, right: Any) -> bool:
    a, b = _norm_host(left), _norm_host(right)
    return bool(a and b and a == b)


def _safe_component(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value or "")).strip("._")
    return cleaned[:80] or "scan"


def _as_list(value: Any) -> list:
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        return [value] if value.strip() else []
    return []


def _join_refs(value: Any) -> list[str]:
    refs = [str(r).strip() for r in _as_list(value) if str(r).strip()]
    return refs


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    return singular if count == 1 else (plural or singular + "s")


def _join_words(parts: list[str]) -> str:
    parts = [p for p in parts if p]
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def _json_dict(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except (TypeError, ValueError):
            return {}
    return {}


def _masked_options(options: Any) -> dict:
    """Scan options safe to print: credentials/secrets and internals are removed."""
    data = _json_dict(options)
    masked: dict[str, Any] = {}
    for key, value in data.items():
        text_key = str(key)
        if text_key.startswith("_") or SENSITIVE_OPTION_RE.search(text_key):
            masked[text_key] = "[redacted]"
            continue
        if isinstance(value, (dict, list)):
            rendered = json.dumps(value, ensure_ascii=False, sort_keys=True)
            masked[text_key] = rendered[:160] + ("…" if len(rendered) > 160 else "")
        elif value is None:
            masked[text_key] = "—"
        else:
            masked[text_key] = str(value)[:160]
    return masked


# --------------------------------------------------------------------------- loading


def _load_scan(scan_id: str) -> dict:
    if not isinstance(scan_id, str) or not scan_id.strip():
        raise ValueError("scan_id is required")
    scan = db.query_one("SELECT * FROM scans WHERE id = ?", (scan_id,))
    if not scan:
        raise ValueError(f"Unknown scan: {scan_id}")
    return scan


def _load_context(scan_id: str, report_id: str, generated_at: str, assessment=None) -> dict:
    scan = _load_scan(scan_id)
    scan.update(assessment or {})
    project_id = scan.get("project_id") or ""
    project = db.query_one("SELECT * FROM projects WHERE id = ?", (project_id,)) or {}
    from .scanning import load_scan_targets
    targets = load_scan_targets(scan_id)
    steps = db.query(
        "SELECT * FROM scan_steps WHERE scan_id = ? "
        "ORDER BY COALESCE(ord, 0) ASC, COALESCE(started_at, '') ASC, id ASC",
        (scan_id,),
    )
    findings = db.query(
        "SELECT * FROM findings WHERE scan_id = ?", (scan_id,),
    )

    assets = db.query(
        "SELECT * FROM assets WHERE project_id = ? "
        "ORDER BY COALESCE(first_seen, created_at, '') ASC, host ASC",
        (project_id,),
    )
    services: list[dict] = []
    if assets:
        ids = [a.get("id") for a in assets if a.get("id")]
        if ids:
            marks = ", ".join("?" for _ in ids)
            services = db.query(
                f"SELECT * FROM asset_services WHERE asset_id IN ({marks}) "
                "ORDER BY asset_id ASC, port ASC",
                ids,
            )
    # Credential metadata only — secret_enc/passphrase_enc are never selected.
    credentials = db.query(
        "SELECT id, project_id, name, protocol, username, auth_type, target, port, "
        "created_by, created_at, updated_at, last_used_at FROM credentials "
        "WHERE project_id = ? ORDER BY created_at ASC, name ASC",
        (project_id,),
    )
    schedules = db.query(
        "SELECT id, project_id, name, profile, interval_hours, enabled, last_run_at, "
        "next_run_at, last_scan_id FROM schedules WHERE project_id = ? "
        "ORDER BY enabled DESC, next_run_at ASC, name ASC",
        (project_id,),
    )

    return _build_view(scan, project, targets, steps, findings, scan_id,
                       report_id, generated_at, assets=assets, services=services,
                       credentials=credentials, schedules=schedules)


# --------------------------------------------------------------------------- view model


def _build_view(scan: dict, project: dict, targets: list[dict], steps: list[dict],
                findings: list[dict], scan_id: str, report_id: str,
                generated_at: str, assets: list[dict] | None = None,
                services: list[dict] | None = None,
                credentials: list[dict] | None = None,
                schedules: list[dict] | None = None) -> dict:
    assets = assets or []
    services = services or []
    credentials = credentials or []
    schedules = schedules or []
    now = _now()

    counts = {sev: 0 for sev in SEVERITY_ORDER}          # confirmed + likely, active
    all_counts = {sev: 0 for sev in SEVERITY_ORDER}      # every non-FP finding
    confidence_counts = {conf: 0 for conf in CONFIDENCE_ORDER}
    lifecycle_counts: dict[str, int] = {}
    owner_counts: dict[str, int] = {}
    kev_count = 0
    eol_count = 0
    patchable_count = 0
    risk_values: list[float] = []
    findings_view: list[dict] = []
    from .evaluation import evaluate_finding
    for idx, f in enumerate(findings, 1):
        evaluated = evaluate_finding(f)
        f = dict(f, confidence=evaluated["confidence"], validation_status=evaluated["validation_status"])
        sev = _norm_severity(f.get("severity"))
        conf = _norm_confidence(f.get("confidence"))
        false_positive = _is_false_positive(f.get("status"))
        status = _norm_status(f.get("status"))
        kev = _as_bool(f.get("kev"))
        eol = _as_bool(f.get("eol"))
        patch_status = _norm_patch_status(f.get("patch_status"))
        owner = _clean_text(f.get("owner") or "", 120) or "Unassigned"
        try:
            risk_score = float(f.get("risk_score")) if f.get("risk_score") not in (None, "") else None
        except (TypeError, ValueError):
            risk_score = None
        if not false_positive:
            all_counts[sev] += 1
            confidence_counts[conf] += 1
            lifecycle_counts[status] = lifecycle_counts.get(status, 0) + 1
            owner_counts[owner] = owner_counts.get(owner, 0) + 1
            if conf != "informational":
                counts[sev] += 1
                if kev:
                    kev_count += 1
                if eol:
                    eol_count += 1
                if f.get("fixed_version") and not eol:
                    patchable_count += 1
                if risk_score is not None:
                    risk_values.append(risk_score)
        raw_refs = f.get("refs")
        refs = db.loads(raw_refs, None) if isinstance(raw_refs, str) else raw_refs
        if refs is None:
            refs = [raw_refs] if raw_refs else []
        refs = finding_references(f, _join_refs(refs))
        host = (f.get("host") or f.get("target") or "").strip()
        target = (f.get("target") or host).strip()
        port = f.get("port")
        asset = host
        if port:
            asset = f"{host}:{port}"
        due = _parse_dt(f.get("due_date"))
        due_state = ""
        if due and status not in {"verified_fixed", "mitigated", "accepted_risk"}:
            if due < now:
                due_state = "overdue"
            elif due - now < timedelta(days=14):
                due_state = "due-soon"
        findings_view.append({
            "idx": idx,
            "id": f.get("id") or f"finding-{idx}",
            "name": _clean_text(f.get("name") or "Unnamed finding", 400),
            "severity": sev,
            "severity_label": SEVERITY_LABEL[sev],
            "severity_color": SEVERITY_COLOR[sev],
            "confidence": conf,
            "confidence_label": CONFIDENCE_LABEL[conf],
            "confidence_color": CONFIDENCE_COLOR[conf],
            "confidence_description": CONFIDENCE_DESCRIPTION[conf],
            "validation_status": _clean_text(f.get("validation_status") or "observed", 30),
            "validation_method": _clean_text(f.get("validation_method") or "", 180),
            "false_positive": false_positive,
            "cvss": f.get("cvss"),
            "cvss_display": _fmt_cvss(f.get("cvss")),
            "cvss_vector": _clean_text(f.get("cvss_vector") or "", 200) or "—",
            "cve": _clean_text(f.get("cve") or "", 160) or "—",
            "cwe": _clean_text(f.get("cwe") or "", 160) or "—",
            "owasp": _clean_text(f.get("owasp") or "", 160) or "—",
            "cves": CVE_RE.findall(str(f.get("cve") or "")),
            "tool": _clean_text(f.get("tool") or "", 120) or "—",
            "phase": _clean_text(f.get("phase") or "", 120) or "—",
            "template_id": _clean_text(f.get("template_id") or "", 220),
            "host": host or "—",
            "target": target or "—",
            "port": port,
            "service": _clean_text(f.get("service") or "", 120),
            "asset": asset or "—",
            "status": status,
            "status_label": LIFECYCLE_LABEL.get(status, status.replace("_", " ").title()),
            "owner": owner,
            "due_date": f.get("due_date") or "",
            "due_display": _fmt_day(f.get("due_date")),
            "due_state": due_state,
            "kev": kev,
            "epss": f.get("epss"),
            "epss_display": _fmt_epss(f.get("epss")),
            "epss_pct": _epss_pct(f.get("epss")),
            "risk_score": risk_score,
            "risk_display": _fmt_risk(risk_score),
            "risk_tone": _risk_tone(risk_score),
            "cvss_vector_raw": f.get("cvss_vector") or "",
            "fixed_version": _clean_text(f.get("fixed_version") or "", 160) or "—",
            "eol": eol,
            "patch_status": patch_status,
            "patch_label": PATCH_LABEL.get(patch_status, patch_status.replace("_", " ").title()),
            "first_seen": _fmt_day(f.get("first_seen") or f.get("created_at")),
            "first_seen_raw": f.get("first_seen") or f.get("created_at") or "",
            "last_seen": _fmt_day(f.get("last_seen") or f.get("created_at")),
            "last_seen_raw": f.get("last_seen") or f.get("created_at") or "",
            "scan_count": int(f.get("scan_count") or 1),
            "is_new": _as_bool(f.get("is_new")),
            "asset_id": f.get("asset_id") or "",
            "description": _clean_text(f.get("description") or ""),
            "evidence": _clean_text(f.get("evidence") or ""),
            "evidence_short": _one_line(f.get("evidence") or "", 260),
            "reason_short": _one_line(f.get("description") or "", 200),
            "remediation": _clean_text(f.get("remediation") or ""),
            "refs": refs,
            "fingerprint": _clean_text(f.get("fingerprint") or "", 120),
            "created_at": _fmt_dt(f.get("created_at")),
        })

    order = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}

    def _sort_key(item: dict) -> tuple:
        risk = item["risk_score"]
        return (
            order.get(item["severity"], 99),
            -(risk if isinstance(risk, (int, float)) else -1.0),
            -(float(item["cvss"]) if isinstance(item["cvss"], (int, float)) else -1.0),
            item["name"].lower(),
        )

    findings_view.sort(key=_sort_key)
    for idx, f in enumerate(findings_view, 1):
        f["idx"] = idx

    active_findings = [f for f in findings_view if not f["false_positive"]]
    false_positives = [f for f in findings_view if f["false_positive"]]
    total = len(active_findings)
    false_positive_total = len(false_positives)
    observation_total = confidence_counts["informational"]
    assessed_total = total - observation_total
    vuln_findings = [f for f in active_findings if f["confidence"] != "informational"]
    observations = [f for f in active_findings if f["confidence"] == "informational"]
    validation_order = ("validated", "correlated", "observed", "not_applicable")
    validation_counts = {key: 0 for key in validation_order}
    for item in active_findings:
        status_value = item["validation_status"]
        validation_counts[status_value] = validation_counts.get(status_value, 0) + 1
    validation_total = sum(validation_counts.values())
    validation_evaluation = {
        "version": "evidence-v2",
        "counts": validation_counts,
        "total": validation_total,
        "validated_pct": (validation_counts["validated"] / validation_total * 100.0
                           if validation_total else 0.0),
        "direct_or_correlated_pct": (
            (validation_counts["validated"] + validation_counts["correlated"])
            / validation_total * 100.0 if validation_total else 0.0
        ),
    }
    # Keep the PDF readable: full narrative for the highest-priority findings,
    # compact register for the rest. CSV/report consumers still get everything.
    detailed_findings = vuln_findings[:10]
    additional_findings = vuln_findings[10:]
    false_positive_groups = []
    grouped: dict[tuple, dict] = {}
    for f in false_positives:
        pattern, _, sample = f["name"].partition(":")
        pattern = pattern.strip() or f["name"]
        key = (pattern, f["host"], f["tool"], f["severity"])
        entry = grouped.get(key)
        if entry:
            entry["count"] += 1
            if sample.strip() and not entry["sample"]:
                entry["sample"] = sample.strip()
            continue
        entry = {
            "name": pattern,
            "sample": sample.strip(),
            "host": f["host"],
            "port": f["port"],
            "tool": f["tool"],
            "severity": f["severity"],
            "severity_label": f["severity_label"],
            "confidence": f["confidence"],
            "confidence_label": f["confidence_label"],
            "evidence": _one_line(f["evidence"] or "", 150),
            "reason": _one_line(f["description"] or "", 110),
            "count": 1,
        }
        grouped[key] = entry
        false_positive_groups.append(entry)
    false_positive_groups.sort(key=lambda g: (-g["count"], g["name"], g["host"]))
    for idx, g in enumerate(false_positive_groups, 1):
        g["idx"] = idx


    severity_rows = []
    for sev in SEVERITY_ORDER:
        count = counts[sev]
        severity_rows.append({
            "severity": sev,
            "label": SEVERITY_LABEL[sev],
            "count": count,
            "color": SEVERITY_COLOR[sev],
            "percent": (count / assessed_total * 100.0) if assessed_total else 0.0,
            "width": f"{(count / assessed_total * 100.0) if assessed_total else 0.0:.2f}",
        })

    confidence_rows = []
    for conf in CONFIDENCE_ORDER:
        count = confidence_counts[conf]
        confidence_rows.append({
            "confidence": conf,
            "label": CONFIDENCE_LABEL[conf],
            "description": CONFIDENCE_DESCRIPTION[conf],
            "count": count,
            "color": CONFIDENCE_COLOR[conf],
            "percent": (count / total * 100.0) if total else 0.0,
            "width": f"{(count / total * 100.0) if total else 0.0:.2f}",
        })

    # ----- lifecycle (non-FP only; unknown statuses are appended, never dropped)
    lifecycle_total = sum(lifecycle_counts.values())
    lifecycle_rows = []
    lifecycle_keys = list(LIFECYCLE_ORDER)
    for key in lifecycle_counts:
        if key not in lifecycle_keys:
            lifecycle_keys.append(key)
    for key in lifecycle_keys:
        count = lifecycle_counts.get(key, 0)
        if not count and key not in LIFECYCLE_ORDER:
            continue
        lifecycle_rows.append({
            "status": key,
            "label": LIFECYCLE_LABEL.get(key, key.replace("_", " ").title()),
            "count": count,
            "color": LIFECYCLE_COLOR.get(key, "#94a3b8"),
            "percent": (count / lifecycle_total * 100.0) if lifecycle_total else 0.0,
            "width": f"{(count / lifecycle_total * 100.0) if lifecycle_total else 0.0:.2f}",
        })

    risk = _risk_assessment(counts, assessed_total, total,
                            kev_count=kev_count, eol_count=eol_count)
    risk_max = max(risk_values) if risk_values else None
    risk_mean = (sum(risk_values) / len(risk_values)) if risk_values else None
    risk_extra = {
        "max": _fmt_risk(risk_max),
        "mean": _fmt_risk(risk_mean),
        "max_tone": _risk_tone(risk_max),
        "scored": len(risk_values),
        "kev": kev_count,
        "eol": eol_count,
        "patchable": patchable_count,
    }
    top_risks = sorted(
        [f for f in vuln_findings if isinstance(f["risk_score"], (int, float))],
        key=lambda f: -float(f["risk_score"]),
    )[:6]
    for item in top_risks:
        item["risk_width"] = f"{max(0.0, min(100.0, float(item['risk_score']))):.1f}"

    # ----- steps / tool runs
    steps_view = []
    telemetry: dict[str, dict] = {}
    for idx, s in enumerate(steps, 1):
        start = _parse_dt(s.get("started_at"))
        end = _parse_dt(s.get("finished_at"))
        seconds = (end - start).total_seconds() if start and end else None
        status = _clean_text(s.get("status") or "pending", 40).lower()
        summary_data = _json_dict(s.get("summary"))
        steps_view.append({
            "idx": idx,
            "id": s.get("id") or f"step-{idx}",
            "key": _clean_text(s.get("key") or "", 120),
            "name": _clean_text(s.get("name") or s.get("tool") or "Task", 200),
            "phase": _norm_phase(s.get("phase")),
            "phase_raw": _clean_text(s.get("phase") or "", 120),
            "tool": _clean_text(s.get("tool") or "", 120),
            "status": status,
            "status_label": STATUS_LABEL.get(status, status.title() or "Unknown"),
            "exit_code": s.get("exit_code"),
            "command": _clean_text(s.get("command") or "", 2000),
            "summary": _clean_text(
                (s.get("summary") if isinstance(s.get("summary"), str) else "") or "", 1200),
            "summary_data": summary_data,
            "coverage": _coverage_detail(summary_data),
            "timed_out": _as_bool(summary_data.get("timed_out")),
            "failures": int(summary_data.get("failures") or 0),
            "findings_count": int(s.get("findings_count") or 0),
            "error": _clean_text(s.get("error") or "", 1200),
            "started_at": _fmt_dt(s.get("started_at")),
            "finished_at": _fmt_dt(s.get("finished_at")),
            "duration_seconds": seconds,
            "duration": _fmt_duration(seconds),
        })
        _merge_telemetry(telemetry, "", summary_data)

    # ----- phases (always the full PTES set, plus any non-standard step phase)
    known = [key for key, _ in config.PHASES]
    extra = []
    for s in steps_view:
        if s["phase"] not in known and s["phase"] not in extra:
            extra.append(s["phase"])
    phase_defs = list(config.PHASES)
    if extra:
        phase_defs += [(key, key.replace("-", " ").title()) for key in extra]

    phase_rows = []
    for key, label in phase_defs:
        phase_steps = [s for s in steps_view if s["phase"] == key]
        tools: list[str] = []
        for s in phase_steps:
            tool = s["tool"] or s["name"]
            if tool and tool.lower() not in INTERNAL_TOOLS and tool not in tools:
                tools.append(tool)
        completed = sum(1 for s in phase_steps
                        if s["status"] in ("completed", "success", "done"))
        failed = sum(1 for s in phase_steps if s["status"] in ("failed", "error"))
        if phase_steps:
            if failed:
                state = "attention"
                state_label = f"{completed}/{len(phase_steps)} completed"
            elif completed == len(phase_steps):
                state = "ok"
                state_label = f"{completed}/{len(phase_steps)} completed"
            else:
                state = "partial"
                state_label = f"{completed}/{len(phase_steps)} completed"
        elif key == "reporting":
            state, state_label = "ok", "Completed"
        elif key == "pre-engagement" and (scan.get("authorization_note") or "").strip():
            state, state_label = "ok", "Authorized"
        else:
            state = "empty"
            state_label = "Not executed"
        tools_label = ", ".join(tools) if tools else PHASE_PROCESS_LABEL.get(key, "—")
        phase_rows.append({
            "key": key, "label": label,
            "objective": PHASE_OBJECTIVES.get(key, "Additional assessment activity."),
            "tools_label": tools_label,
            "tools": tools,
            "step_count": len(phase_steps),
            "state": state, "state_label": state_label,
        })

    tool_names: list[str] = []
    tool_rows: list[dict] = []
    for s in steps_view:
        name = s["tool"] or s["name"]
        if not name or name.lower() in INTERNAL_TOOLS:
            continue
        if name not in tool_names:
            tool_names.append(name)
    for name in tool_names:
        runs = [s for s in steps_view if (s["tool"] or s["name"]) == name]
        row = {
            "tool": name,
            "phase": ", ".join(sorted({s["phase"] for s in runs})),
            "runs": len(runs),
            "findings": sum(s["findings_count"] for s in runs),
            "status": "failed" if any(s["status"] in ("failed", "error") for s in runs)
            else ("partial" if any(s["timed_out"] or s["failures"] for s in runs) or
                  any(s["status"] not in ("completed", "success", "done") for s in runs)
                  else "completed"),
            "coverage": "; ".join(s["coverage"] for s in runs if s["coverage"]) or "—",
            "duration": _fmt_duration(sum(s["duration_seconds"] or 0 for s in runs)),
        }
        row["status_label"] = STATUS_LABEL.get(row["status"], row["status"].title())
        tool_rows.append(row)

    executed_phases = {s["phase"] for s in steps_view if s["phase"] in known}
    completed_steps = sum(1 for s in steps_view
                          if s["status"] in ("completed", "success", "done"))
    failed_steps = sum(1 for s in steps_view if s["status"] in ("failed", "error"))
    timed_out_steps = [s for s in steps_view if s["timed_out"] or s["failures"]]
    runs = [s for s in steps_view if s["tool"] and s["tool"].lower() not in INTERNAL_TOOLS]
    gaps = [s for s in runs if s["status"] not in {"completed", "success", "done"}
            or s["timed_out"] or s["failures"]]
    partial_scan = (bool(gaps) or scan.get("status") in ("partial", "failed", "cancelled", "canceled")
                    or bool(failed_steps) or bool(timed_out_steps))

    # ----- scope
    kind_counts: dict[str, int] = {}
    targets_view = []
    for t in targets:
        kind = _clean_text(t.get("kind") or "host", 40).lower()
        kind_counts[kind] = kind_counts.get(kind, 0) + 1
        targets_view.append({
            "kind": kind,
            "kind_label": KIND_LABEL.get(kind, kind.title()),
            "value": _clean_text(t.get("value") or "", 400),
            "label": _clean_text(t.get("label") or "", 200),
            "tags": [_clean_text(x, 80) for x in _as_list(db.loads(t.get("tags"), []))],
        })
    kind_parts = []
    for kind, count in kind_counts.items():
        name = KIND_LABEL.get(kind, kind)
        plural = KIND_PLURAL.get(kind, name + "s")
        kind_parts.append(f"{count} {_plural(count, name, plural)}")

    scan_name = _clean_text(scan.get("name") or "", 200) or f"Scan {scan_id}"
    profile = _clean_text(scan.get("profile") or "", 40).lower() or "standard"
    profile_label = config.PROFILES.get(profile, {}).get("label", profile.title())
    options = db.loads(scan.get("options"), {})
    if not isinstance(options, dict):
        options = {}
    started = scan.get("started_at") or scan.get("created_at")
    finished = scan.get("finished_at")
    date_range = _date_range(started, finished)

    # ----- credentials (metadata only) and authenticated coverage
    scan_hosts = _collect_scan_hosts(targets, findings_view, telemetry)
    credential_rows = []
    credential_id = str(options.get("credential_id") or "")
    for cred in credentials:
        target = _clean_text(cred.get("target") or "", 300)
        if not credential_id or cred.get("id") != credential_id:
            continue
        used = False
        credential_rows.append({
            "id": cred.get("id") or "",
            "name": _clean_text(cred.get("name") or "SSH credential", 160),
            "protocol": _clean_text(cred.get("protocol") or "ssh", 20),
            "username": _clean_text(cred.get("username") or "", 160),
            "auth_type": _clean_text(cred.get("auth_type") or "password", 40),
            "target": target or "—",
            "port": cred.get("port") or 22,
            "created_at": _fmt_day(cred.get("created_at")),
            "last_used_at": _fmt_dt(cred.get("last_used_at")),
            "used": used,
        })
    authenticated_hosts = _authenticated_hosts(steps_view, credential_rows)
    for cred in credential_rows:
        cred["used"] = any(_host_matches(cred["target"], h["host"]) for h in authenticated_hosts)
    for host in authenticated_hosts:
        if not host.get("credential"):
            host["credential"] = next(
                (c["name"] for c in credential_rows if _host_matches(c["target"], host["host"])),
                "read-only SSH")
    credentialed = bool(credential_id or authenticated_hosts
                        or any(c["used"] for c in credential_rows))

    scope = {
        "target_count": len(targets_view),
        "kind_counts": kind_parts,
        "summary": _scope_summary(len(targets_view), kind_parts, profile_label, len(steps_view)),
        "profile": profile,
        "profile_label": profile_label,
        "tool_count": len(tool_names),
        "tool_names": tool_names,
        "step_count": len(steps_view),
        "phase_count": len(executed_phases),
        "completed_steps": completed_steps,
        "failed_steps": failed_steps,
        "partial": partial_scan,
    }

    # ----- assets
    asset_rows, asset_service_rows = _asset_inventory(
        assets=assets, services=services, scan_hosts=scan_hosts,
        findings_view=findings_view, telemetry=telemetry, project=project,
        authenticated_hosts=authenticated_hosts,
    )
    authenticated_assets = sum(1 for a in asset_rows if a["authenticated"])
    eol_assets = sum(1 for a in asset_rows if a["eol"])
    inventory_source = ("asset inventory" if assets
                        else "scan telemetry and findings")
    if assets and not any(a["in_scope"] for a in asset_rows):
        inventory_source = "project asset inventory (no scan-to-asset link recorded)"

    # ----- missing patches and EOL software
    service_versions = _service_index(services, telemetry)
    patch_rows, eol_rows = _patch_rows(findings_view, service_versions)
    patch_total = len(patch_rows)
    eol_total = len(eol_rows)
    patch_by_status: dict[str, int] = {}
    for row in patch_rows:
        patch_by_status[row["patch_status"]] = patch_by_status.get(row["patch_status"], 0) + 1
    patch_status_rows = []
    for key in PATCH_ORDER:
        if patch_by_status.get(key):
            patch_status_rows.append({
                "status": key, "label": PATCH_LABEL.get(key, key),
                "count": patch_by_status[key],
                "class": "patch-" + key.replace("_", "-"),
            })

    coverage_rows = [s for s in steps_view if s["tool"]]
    credential_coverage = {
        "configured": bool(credential_rows),
        "used": any(c["used"] for c in credential_rows),
        "authenticated": bool(authenticated_hosts),
        "credential_count": len(credential_rows),
        "authenticated_count": len(authenticated_hosts),
        "assets_total": len(asset_rows),
        "assets_authenticated": authenticated_assets,
        "coverage_pct": (authenticated_assets / len(asset_rows) * 100.0) if asset_rows else 0.0,
    }

    limitations = _limitations(
        scan=scan, scope=scope, total=total, assessed_total=assessed_total,
        observation_total=observation_total, failed_steps=failed_steps,
        timed_out_steps=timed_out_steps, credentialed=credentialed,
        credential_coverage=credential_coverage, tool_names=tool_names,
        false_positive_total=false_positive_total, kev_count=kev_count,
        patch_total=patch_total, authenticated_hosts=authenticated_hosts,
    )

    schedules_view = []
    for item in schedules:
        schedules_view.append({
            "name": _clean_text(item.get("name") or "Scheduled scan", 160),
            "profile": _clean_text(item.get("profile") or "standard", 40),
            "interval_hours": item.get("interval_hours") or 0,
            "enabled": _as_bool(item.get("enabled")),
            "last_run_at": _fmt_dt(item.get("last_run_at")),
            "next_run_at": _fmt_dt(item.get("next_run_at")),
            "last_scan_id": _clean_text(item.get("last_scan_id") or "", 80),
        })

    context = {
        "report": {
            "id": report_id,
            "generated_at": generated_at,
            "generated_display": _fmt_dt(generated_at),
            "version": config.VERSION,
            "app_name": config.APP_NAME,
            "classification": "CONFIDENTIAL",
        },
        "scan": {
            "id": scan_id,
            "name": scan_name,
            "profile": profile,
            "profile_label": profile_label,
            "status": _clean_text(scan.get("status") or "unknown", 40).lower(),
            "progress": int(scan.get("progress") or 0),
            "created_at": _fmt_dt(scan.get("created_at")),
            "started_at": _fmt_dt(scan.get("started_at")),
            "finished_at": _fmt_dt(scan.get("finished_at")),
            "date_range": date_range,
            "authorization_note": _clean_text(scan.get("authorization_note") or "", 1200),
            "options": _masked_options(options),
            "partial": partial_scan,
        },
        "project": {
            "id": project.get("id") or scan.get("project_id") or "",
            "name": _clean_text(project.get("name") or "Unassigned project", 200),
            "client": _clean_text(project.get("client") or "", 200),
            "description": _clean_text(project.get("description") or "", 2000),
            "status": _clean_text(project.get("status") or "", 40),
            "owner": _clean_text(project.get("owner") or "", 160),
            "criticality": _clean_text(project.get("criticality") or "", 40).lower(),
            "criticality_label": CRITICALITY_LABEL.get(
                _clean_text(project.get("criticality") or "", 40).lower(), "Unspecified"),
            "exposure": _clean_text(project.get("exposure") or "", 40),
            "tags": [_clean_text(t, 80) for t in _as_list(db.loads(project.get("tags"), []))],
        },
        "scope": scope,
        "targets": targets_view,
        "steps": steps_view,
        "tool_rows": tool_rows,
        "coverage_rows": coverage_rows,
        "phase_rows": phase_rows,
        "findings": findings_view,
        "vuln_findings": vuln_findings,
        "detailed_findings": detailed_findings,
        "additional_findings": additional_findings,
        "observations": observations,
        "false_positives": false_positives,
        "false_positive_groups": false_positive_groups,
        "top_findings": vuln_findings[:5],
        "top_risks": top_risks,
        "counts": counts,
        "all_counts": all_counts,
        "confidence_counts": confidence_counts,
        "confidence_rows": confidence_rows,
        "validation_evaluation": validation_evaluation,
        "total": total,
        "false_positive_total": false_positive_total,
        "assessed_total": assessed_total,
        "observation_total": observation_total,
        "severity_rows": severity_rows,
        "donut": _donut(severity_rows, assessed_total),
        "risk": risk,
        "risk_extra": risk_extra,
        "lifecycle_rows": lifecycle_rows,
        "lifecycle_total": lifecycle_total,
        "owner_counts": owner_counts,
        "kev_count": kev_count,
        "kev_findings": [f for f in vuln_findings if f["kev"]],
        "eol_count": eol_count,
        "patchable_count": patchable_count,
        "asset_rows": asset_rows,
        "asset_total": len(asset_rows),
        "asset_service_rows": asset_service_rows,
        "authenticated_assets": authenticated_assets,
        "authenticated_hosts": authenticated_hosts,
        "authenticated_count": len(authenticated_hosts),
        "inventory_source": inventory_source,
        "eol_assets": eol_assets,
        "patch_rows": patch_rows,
        "patch_total": patch_total,
        "patch_status_rows": patch_status_rows,
        "eol_rows": eol_rows,
        "eol_total": eol_total,
        "credential_rows": credential_rows,
        "credentialed": credentialed,
        "assurance": {"total": len(runs), "complete": len(runs)-len(gaps), "gaps": gaps,
                      "validated": validation_counts["validated"], "active": validation_total},
        "credential_coverage": credential_coverage,
        "schedules": schedules_view,
        "schedule_count": len(schedules_view),
        "limitations": limitations,
        "narrative": _narrative(
            scan, project, scope, counts, risk, date_range, total,
            assessed_total, observation_total, confidence_counts,
            false_positive_total, kev_count=kev_count, eol_total=eol_total,
            patch_total=patch_total, asset_total=len(asset_rows),
            authenticated_count=len(authenticated_hosts),
            credentialed=credentialed),
        "glossary": [{"term": t, "definition": d} for t, d in GLOSSARY],
        "authorization_note": _clean_text(scan.get("authorization_note") or "", 1200),
    }
    return context


# --------------------------------------------------------------------------- inventory helpers


def _merge_telemetry(telemetry: dict[str, dict], host: str, summary: dict) -> None:
    """Collect asset/service/OS facts emitted in scan-step summaries."""
    if not isinstance(summary, dict):
        return

    def _host_key(value: Any) -> str:
        return _norm_host(value) or _norm_host(host)

    entries: list[dict] = []
    for key in ("assets", "hosts_detail", "hosts"):
        value = summary.get(key)
        if isinstance(value, list):
            entries.extend(item for item in value if isinstance(item, dict))
    for entry in entries:
        key = _host_key(entry.get("host") or entry.get("ip") or entry.get("hostname"))
        if not key:
            continue
        bucket = telemetry.setdefault(key, {"services": [], "os": {}})
        for field in ("os_family", "os_name", "os_version", "os_accuracy", "ip", "hostname"):
            if entry.get(field) and not bucket["os"].get(field):
                bucket["os"][field] = entry[field]
        for svc in _as_list(entry.get("services")):
            if isinstance(svc, dict):
                bucket["services"].append(svc)
    # nmap adapter shape: summary["ports"] is a flat service list.
    for svc in _as_list(summary.get("ports")):
        if not isinstance(svc, dict):
            continue
        key = _host_key(svc.get("host"))
        if not key:
            continue
        bucket = telemetry.setdefault(key, {"services": [], "os": {}})
        bucket["services"].append(svc)
    os_value = summary.get("os")
    if isinstance(os_value, dict) or isinstance(os_value, str):
        key = _host_key(summary.get("host"))
        if key:
            bucket = telemetry.setdefault(key, {"services": [], "os": {}})
            if isinstance(os_value, dict):
                for field in ("os_family", "os_name", "os_version"):
                    if os_value.get(field) and not bucket["os"].get(field):
                        bucket["os"][field] = os_value[field]
            elif not bucket["os"].get("os_name"):
                bucket["os"]["os_name"] = os_value


def _collect_scan_hosts(targets: list[dict], findings_view: list[dict],
                        telemetry: dict[str, dict]) -> set[str]:
    hosts: set[str] = set()
    for t in targets:
        value = str(t.get("value") or "")
        if "/" in value and str(t.get("kind") or "") in ("cidr", "range"):
            continue
        host = _norm_host(value)
        if host:
            hosts.add(host)
    for f in findings_view:
        host = _norm_host(f.get("host")) or _norm_host(f.get("target"))
        if host:
            hosts.add(host)
    hosts.update(telemetry.keys())
    return hosts


def _service_index(services: list[dict],
                   telemetry: dict[str, dict]) -> dict[tuple[str, int], dict]:
    index: dict[tuple[str, int], dict] = {}
    for row in services:
        host = _norm_host(row.get("host"))
        try:
            port = int(row.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if host and port:
            index[(host, port)] = row
    for host, bucket in telemetry.items():
        for svc in bucket.get("services") or []:
            try:
                port = int(svc.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            if port and (host, port) not in index:
                index[(host, port)] = svc
    return index


def _service_rows_for(asset_hosts: set[str], asset_id: str,
                      services: list[dict],
                      telemetry: dict[str, dict]) -> list[dict]:
    rows: list[dict] = []
    seen: set[tuple[int, str]] = set()
    for svc in services:
        if svc.get("asset_id") != asset_id:
            continue
        try:
            port = int(svc.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not port or (port, str(svc.get("protocol") or "tcp")) in seen:
            continue
        seen.add((port, str(svc.get("protocol") or "tcp")))
        rows.append(svc)
    for host in asset_hosts:
        for svc in telemetry.get(host, {}).get("services") or []:
            try:
                port = int(svc.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            if not port or (port, str(svc.get("protocol") or "tcp")) in seen:
                continue
            seen.add((port, str(svc.get("protocol") or "tcp")))
            rows.append({**svc, "host": host})
    rows.sort(key=lambda item: int(item.get("port") or 0))
    return rows


def _asset_inventory(assets: list[dict], services: list[dict], scan_hosts: set[str],
                     findings_view: list[dict], telemetry: dict[str, dict],
                     project: dict, authenticated_hosts: list[dict]) -> tuple[list[dict], list[dict]]:
    # Aggregated finding statistics per normalised host and per asset_id.
    host_stats: dict[str, dict] = {}
    asset_stats: dict[str, dict] = {}
    auth_hosts = {_norm_host(h.get("host")) for h in authenticated_hosts}

    def _bucket(store: dict, key: str) -> dict:
        return store.setdefault(key, {
            "assessed": 0, "observations": 0, "kev": 0, "eol": 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
            "max_severity": "", "max_rank": len(SEVERITY_ORDER),
        })

    for f in findings_view:
        if f["false_positive"]:
            continue
        buckets = []
        host = _norm_host(f.get("host")) or _norm_host(f.get("target"))
        if host:
            buckets.append(_bucket(host_stats, host))
        if f.get("asset_id"):
            buckets.append(_bucket(asset_stats, f["asset_id"]))
        for bucket in buckets:
            if f["confidence"] == "informational":
                bucket["observations"] += 1
                continue
            bucket["assessed"] += 1
            bucket[f["severity"]] += 1
            if SEVERITY_ORDER.index(f["severity"]) < bucket["max_rank"]:
                bucket["max_rank"] = SEVERITY_ORDER.index(f["severity"])
                bucket["max_severity"] = f["severity"]
            if f["kev"]:
                bucket["kev"] += 1
            if f["eol"]:
                bucket["eol"] += 1

    def _stats_for(host: str, ip: str, hostname: str, asset_id: str) -> dict:
        merged = {k: 0 for k in ("assessed", "observations", "kev", "eol",
                                 "critical", "high", "medium", "low", "info")}
        merged["max_severity"] = ""
        if asset_id and asset_id in asset_stats:
            src = asset_stats[asset_id]
            for key in merged:
                if key != "max_severity":
                    merged[key] += src.get(key, 0)
            merged["max_severity"] = src.get("max_severity", "")
        for candidate in (_norm_host(host), _norm_host(ip), _norm_host(hostname)):
            src = host_stats.get(candidate)
            if not src:
                continue
            for key in merged:
                if key != "max_severity":
                    merged[key] = max(merged[key], src.get(key, 0))
            if src.get("max_severity"):
                if (not merged["max_severity"] or
                        SEVERITY_ORDER.index(src["max_severity"]) <
                        SEVERITY_ORDER.index(merged["max_severity"])):
                    merged["max_severity"] = src["max_severity"]
        return merged

    rows: list[dict] = []
    service_rows: list[dict] = []
    represented_hosts: set[str] = set()
    for asset in assets:
        host = _clean_text(asset.get("host") or "", 200)
        ip = _clean_text(asset.get("ip") or "", 120)
        hostname = _clean_text(asset.get("hostname") or "", 200)
        asset_hosts = {h for h in (_norm_host(host), _norm_host(ip), _norm_host(hostname)) if h}
        in_scope = bool(asset_hosts & scan_hosts) or (asset.get("id") in asset_stats)
        if not in_scope:
            continue
        represented_hosts.update(asset_hosts)
        svc = _service_rows_for(asset_hosts, asset.get("id") or "", services, telemetry)
        stats = _stats_for(host, ip, hostname, asset.get("id") or "")
        os_family = _clean_text(asset.get("os_family") or "", 80)
        os_name = _clean_text(asset.get("os_name") or "", 80)
        os_version = _clean_text(asset.get("os_version") or "", 80)
        os_label = " ".join(x for x in (os_name or os_family, os_version) if x).strip()
        if not os_label:
            guess = telemetry.get(_norm_host(host) or "", {}).get("os") or {}
            os_label = " ".join(x for x in (guess.get("os_name") or guess.get("os_family"),
                                            guess.get("os_version")) if x).strip()
        criticality = _clean_text(asset.get("criticality") or project.get("criticality")
                                  or "medium", 40).lower()
        rows.append({
            "id": asset.get("id") or "",
            "host": host or ip or hostname or "—",
            "ip": ip or "—",
            "hostname": hostname,
            "os_label": os_label or "Not fingerprinted",
            "os_accuracy": asset.get("os_accuracy") or 0,
            "owner": _clean_text(asset.get("owner") or project.get("owner") or "", 160) or "Unassigned",
            "criticality": criticality,
            "criticality_label": CRITICALITY_LABEL.get(criticality, criticality.title()),
            "criticality_color": CRITICALITY_COLOR.get(criticality, "#94a3b8"),
            "exposure": _clean_text(asset.get("exposure") or project.get("exposure") or "", 40) or "—",
            "service_count": len(svc),
            "service_list": svc,
            "service_summary": _service_summary(svc),
            "finding_count": stats["assessed"],
            "observation_count": stats["observations"],
            "kev_count": stats["kev"],
            "eol_count": stats["eol"],
            "eol": bool(stats["eol"]),
            "max_severity": stats["max_severity"],
            "max_severity_label": SEVERITY_LABEL.get(stats["max_severity"], "None"),
            "authenticated": (_norm_host(host) in auth_hosts or _norm_host(ip) in auth_hosts),
            "in_scope": in_scope,
            "source": _clean_text(asset.get("source") or "", 120) or "inventory",
            "derived": False,
            "first_seen": _fmt_day(asset.get("first_seen")),
            "last_seen": _fmt_day(asset.get("last_seen")),
        })
    # Observed hosts without an inventory row: synthesise from telemetry/findings.
    for host in sorted(scan_hosts):
        if host in represented_hosts:
            continue
        svc = _service_rows_for({host}, "", [], telemetry)
        stats = _stats_for(host, "", "", "")
        os_guess = telemetry.get(host, {}).get("os") or {}
        os_label = " ".join(x for x in (os_guess.get("os_name") or os_guess.get("os_family"),
                                        os_guess.get("os_version")) if x).strip()
        row = {
            "id": "",
            "host": host,
            "ip": host if IPV4_RE.fullmatch(host) else "—",
            "hostname": "",
            "os_label": os_label or "Not fingerprinted",
            "os_accuracy": os_guess.get("os_accuracy") or 0,
            "owner": _clean_text(project.get("owner") or "", 160) or "Unassigned",
            "criticality": _clean_text(project.get("criticality") or "medium", 40).lower(),
            "criticality_label": CRITICALITY_LABEL.get(
                _clean_text(project.get("criticality") or "medium", 40).lower(), "Medium"),
            "criticality_color": CRITICALITY_COLOR.get(
                _clean_text(project.get("criticality") or "medium", 40).lower(), "#94a3b8"),
            "exposure": _clean_text(project.get("exposure") or "", 40) or "—",
            "service_count": len(svc),
            "service_list": svc,
            "service_summary": _service_summary(svc),
            "finding_count": stats["assessed"],
            "observation_count": stats["observations"],
            "kev_count": stats["kev"],
            "eol_count": stats["eol"],
            "eol": bool(stats["eol"]),
            "max_severity": stats["max_severity"],
            "max_severity_label": SEVERITY_LABEL.get(stats["max_severity"], "None"),
            "authenticated": host in auth_hosts,
            "in_scope": True,
            "source": "scan telemetry",
            "derived": True,
            "first_seen": "—",
            "last_seen": "—",
        }
        rows.append(row)

    # If there are inventory rows but none matched the scan, show the project
    # inventory (clearly labelled) rather than silently dropping it.
    if assets and not any(row["in_scope"] for row in rows):
        for row in rows:
            row["in_scope"] = True

    def _rank(row: dict) -> tuple:
        sev = row["max_severity"] or "info"
        return (
            0 if row["in_scope"] else 1,
            SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else 99,
            -int(row["kev_count"]),
            -int(row["finding_count"]),
            str(row["host"]),
        )

    rows.sort(key=_rank)
    for idx, row in enumerate(rows, 1):
        row["idx"] = idx
        for svc_item in row["service_list"][:12]:
            service_rows.append(_service_detail_row(row, svc_item))
    service_rows.sort(key=lambda item: (item["asset_idx"], item["port_num"]))
    return rows, service_rows


def _service_summary(services: list[dict]) -> str:
    parts = []
    for svc in services[:6]:
        port = svc.get("port")
        name = _clean_text(svc.get("service") or svc.get("name") or "", 40)
        product = _clean_text(svc.get("product") or "", 60)
        version = _clean_text(svc.get("version") or "", 40)
        label = f"{port}/{_clean_text(svc.get('protocol') or 'tcp', 8)}"
        detail = " ".join(x for x in (name, product, version) if x)
        parts.append(f"{label} {detail}".strip())
    if len(services) > 6:
        parts.append(f"+{len(services) - 6} more")
    return " · ".join(parts) or "—"


def _service_detail_row(asset_row: dict, svc: dict) -> dict:
    try:
        port = int(svc.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    return {
        "asset_idx": asset_row["idx"],
        "asset": asset_row["host"],
        "port": port,
        "port_num": port,
        "protocol": _clean_text(svc.get("protocol") or "tcp", 12),
        "service": _clean_text(svc.get("service") or svc.get("name") or "", 80) or "—",
        "product": _clean_text(svc.get("product") or "", 120),
        "version": _clean_text(svc.get("version") or "", 80),
        "state": _clean_text(svc.get("state") or "open", 20),
        "banner": _one_line(svc.get("banner") or "", 120),
    }


def _patch_rows(findings_view: list[dict], service_versions: dict[tuple[str, int], dict]
                ) -> tuple[list[dict], list[dict]]:
    patch_rows: list[dict] = []
    eol_rows: list[dict] = []
    for f in findings_view:
        if f["false_positive"]:
            continue
        name = f["name"]
        lower = name.lower()
        patch_status = f["patch_status"]
        is_eol = f["eol"] or "end-of-life" in lower or "end of life" in lower
        is_patch = (bool(f["fixed_version"] and f["fixed_version"] != "—") or
                    patch_status in ("missing", "update_available", "pending") or
                    lower.startswith(("missing patch", "unpatched", "outdated")))
        if is_eol:
            product, version = _parse_patch_name(name)
            eol_rows.append({
                "asset": f["asset"],
                "product": product or f["service"] or "Operating system",
                "version": version or "—",
                "cve": f["cve"],
                "cvss": f["cvss_display"],
                "confidence": f["confidence"],
                "confidence_label": f["confidence_label"],
                "severity": f["severity"],
                "severity_label": f["severity_label"],
                "status": f["status"],
                "status_label": f["status_label"],
                "fixed_version": f["fixed_version"],
                "evidence": f["evidence_short"] or "—",
                "name": name,
            })
            continue
        if not is_patch:
            continue
        product, version = _parse_patch_name(name)
        if not version:
            svc = service_versions.get((_norm_host(f["host"]), int(f["port"] or 0)))
            if svc:
                product = product or _clean_text(svc.get("product") or "", 120)
                version = _clean_text(svc.get("version") or "", 80)
        patch_rows.append({
            "asset": f["asset"],
            "product": product or f["service"] or "—",
            "installed_version": version or "—",
            "fixed_version": f["fixed_version"],
            "cve": f["cve"],
            "cvss": f["cvss_display"],
            "confidence": f["confidence"],
            "confidence_label": f["confidence_label"],
            "severity": f["severity"],
            "severity_label": f["severity_label"],
            "patch_status": patch_status,
            "patch_label": f["patch_label"],
            "advisory": _advisory_from_evidence(f["evidence"]),
            "kev": f["kev"],
            "epss_display": f["epss_display"],
            "owner": f["owner"],
            "due_display": f["due_display"],
            "evidence": f["evidence_short"] or "—",
            "name": name,
        })
    patch_rows.sort(key=lambda row: (
        SEVERITY_ORDER.index(row["severity"]) if row["severity"] in SEVERITY_ORDER else 99,
        0 if row["kev"] else 1,
        row["asset"],
    ))
    eol_rows.sort(key=lambda row: (
        SEVERITY_ORDER.index(row["severity"]) if row["severity"] in SEVERITY_ORDER else 99,
        row["asset"],
    ))
    return patch_rows, eol_rows


def _parse_patch_name(name: str) -> tuple[str, str]:
    match = PATCH_NAME_RE.search(name or "")
    if not match:
        return "", ""
    product = re.sub(r"\s+", " ", match.group("product")).strip(" -—:")
    version = match.group("version").strip()
    if product.lower() in {"missing patch", "unpatched"}:
        product = ""
    return product, version


ADVISORY_RE = re.compile(r"\b(USN-[\d-]+|RHSA-\d{4}:\d+|GHSA-[\w-]+|OSV-[\w-]+|DSA-[\d-]+)\b", re.I)


def _advisory_from_evidence(value: Any) -> str:
    match = ADVISORY_RE.search(str(value or ""))
    return match.group(1).upper() if match else "—"


def _coverage_detail(summary: dict) -> str:
    if not isinstance(summary, dict):
        return ""
    parts: list[str] = []

    def _num(key: str, label: str) -> None:
        value = summary.get(key)
        if isinstance(value, (int, float)) and value:
            parts.append(f"{int(value)} {label}")

    _num("ports", "ports")
    _num("hosts", "hosts")
    _num("targets", "targets")
    _num("urls", "URLs")
    _num("requests", "requests")
    _num("packages", "packages")
    _num("queries", "queries")
    _num("matches", "matches")
    _num("alerts", "alerts")
    _num("items", "items")
    _num("hits", "hits")
    ports = summary.get("ports")
    if isinstance(ports, list) and ports:
        parts.append(f"{len(ports)} ports")
    if summary.get("timed_out"):
        parts.append("timed out")
    if summary.get("failures"):
        parts.append(f"{summary['failures']} failures")
    if summary.get("skipped"):
        skipped = summary.get("skipped")
        parts.append("skipped: " + (skipped if isinstance(skipped, str) else "yes"))
    return ", ".join(parts)


def _authenticated_hosts(steps_view: list[dict], credential_rows: list[dict]) -> list[dict]:
    hosts: list[dict] = []
    seen: set[str] = set()
    for step in steps_view:
        summary = step.get("summary_data") or {}
        flag = summary.get("authenticated")
        if step.get("tool") != "ssh_inventory" or step.get("status") not in {"completed", "partial"} or flag is not True:
            continue
        candidates: list[str] = []
        for key in ("host", "target", "hostname"):
            if summary.get(key):
                candidates.append(str(summary[key]))
        for key in ("hosts", "authenticated_hosts"):
            value = summary.get(key)
            if isinstance(value, list):
                candidates.extend(str(v) for v in value if v)
        for host in candidates:
            key = _norm_host(host)
            if not key or key in seen:
                continue
            seen.add(key)
            os_bits = summary.get("os")
            os_label = ""
            if isinstance(os_bits, dict):
                os_label = " ".join(x for x in (os_bits.get("os_name") or os_bits.get("name"),
                                                os_bits.get("os_version") or
                                                os_bits.get("version")) if x)
            elif isinstance(os_bits, str):
                os_label = os_bits
            hosts.append({
                "host": host,
                "os": _one_line(os_label, 120) or "—",
                "tool": step.get("tool") or step.get("name") or "ssh",
                "packages": int(summary.get("packages") or 0),
                "credential": "",
            })
    return hosts


def _limitations(scan: dict, scope: dict, total: int, assessed_total: int,
                 observation_total: int, failed_steps: int,
                 timed_out_steps: list[dict], credentialed: bool,
                 credential_coverage: dict, tool_names: list[str],
                 false_positive_total: int, kev_count: int, patch_total: int,
                 authenticated_hosts: list[dict]) -> list[dict]:
    rows: list[dict] = []

    if assessed_total == 0:
        if total == 0:
            detail = ("This scan recorded no findings. Automated checks cover only the mapped "
                      "attack surface, so the result cannot verify the absence of "
                      "vulnerabilities, missing patches or configuration weaknesses — it "
                      "reports only that the configured checks produced no result.")
        else:
            detail = ("Only informational observations were recorded. Observations are context, "
                      "not evidence of exposure; the absence of an assessed vulnerability in "
                      "this report cannot verify that the environment is free of exploitable "
                      "issues.")
        rows.append({
            "title": "No-proof result",
            "kind": "coverage",
            "text": detail,
        })

    if scan.get("status") in ("partial", "failed", "cancelled", "canceled"):
        rows.append({
            "title": "Scan did not complete",
            "kind": "coverage",
            "text": (f"The scan finished with status '{scan.get('status')}'. Sections of the "
                     "planned assessment did not run or did not finish, so coverage is partial "
                     "and the report cannot verify the untested surface."),
        })

    if failed_steps:
        rows.append({
            "title": "Failed tool runs",
            "kind": "coverage",
            "text": (f"{failed_steps} recorded task{'s' if failed_steps != 1 else ''} reported "
                     "an error. Results for those checks are incomplete; the affected tools "
                     "cannot verify the conditions they were configured to test."),
        })

    if timed_out_steps:
        names = ", ".join(sorted({s["tool"] or s["name"] for s in timed_out_steps}))
        rows.append({
            "title": "Timed-out or partially failing checks",
            "kind": "coverage",
            "text": (f"{names or 'One or more tools'} reported a timeout or partial failure. "
                     "Areas those tools had not reached remain unverified, so findings for "
                     "them are absent by coverage, not by result."),
        })

    if not credentialed:
        rows.append({
            "title": "No credentialed verification",
            "kind": "credential",
            "text": ("No authenticated (read-only SSH) session was used, so this assessment "
                     "cannot verify installed package versions, missing OS patches or local "
                     "configuration hardening. Patch and EOL statements are inferred from "
                     "network banners and public advisories only."),
        })
    elif not authenticated_hosts:
        rows.append({
            "title": "Credential configured, authentication not proven",
            "kind": "credential",
            "text": ("An SSH credential is recorded for this project, but no successful "
                     "authenticated session appears in the scan steps. Patch-level claims "
                     "cannot be verified for hosts where authentication did not succeed."),
        })
    else:
        hosts = ", ".join(h["host"] for h in authenticated_hosts[:6])
        rows.append({
            "title": "Credentialed coverage is bounded",
            "kind": "credential",
            "text": (f"Read-only SSH verification succeeded on {hosts}"
                     f"{'…' if len(authenticated_hosts) > 6 else ''}. Only package inventory, "
                     "OS release and listener information were read; no sudo, writes or file "
                     "reads outside that scope were performed, so kernel-level and "
                     "application-specific patches outside the package database cannot be "
                     "verified."),
        })

    rows.append({
        "title": "Version correlation and backports",
        "kind": "evidence",
        "text": ("Banner and package version matching can mis-classify distributions that "
                 "backport security fixes without changing the upstream version string, and "
                 "patch/EOL state is a point-in-time snapshot. Confirm findings rated likely "
                 "against the vendor advisory and re-test after changes."),
    })
    if kev_count:
        rows.append({
            "title": "KEV context is advisory",
            "kind": "evidence",
            "text": (f"{kev_count} finding{'s are' if kev_count != 1 else ' is'} listed in the "
                     "CISA KEV catalog. KEV indicates known exploitation in the wild; it does "
                     "not prove that this environment is reachable or exploitable today."),
        })
    if false_positive_total or observation_total:
        bits = []
        if false_positive_total:
            bits.append(f"{false_positive_total} tool result"
                        f"{'s were' if false_positive_total != 1 else ' was'} rejected as "
                        f"false positive during manual review (Appendix B)")
        if observation_total:
            bits.append(f"{observation_total} informational observation"
                        f"{'s are' if observation_total != 1 else ' is'} reported for "
                        f"context in Appendix A")
        rows.append({
            "title": "Triage and observations",
            "kind": "scope",
            "text": ("; ".join(bits) + ". Rejected results are excluded from every count, "
                     "finding and score in this report; observations carry no severity and do "
                     "not contribute to the risk score. Neither should be read as confirmed "
                     "weakness."),
        })
    rows.append({
        "title": "Automated assessment boundary",
        "kind": "method",
        "text": ("Testing used " + (", ".join(tool_names) if tool_names else "the selected tools")
                 + ". Automated tooling cannot evaluate business logic, authorisation design, "
                   "secrets handling or social-engineering exposure; manual testing and code "
                   "review remain necessary for those areas."),
    })
    return rows


# --------------------------------------------------------------------------- summary helpers


def _date_range(started: Any, finished: Any) -> str:
    start = _parse_dt(started)
    end = _parse_dt(finished)
    if start and end:
        if start.date() == end.date():
            return f"{_fmt_day(start)}, {start:%H:%M} — {end:%H:%M} UTC"
        return f"{_fmt_day(start)} — {_fmt_day(end)}"
    if start:
        return f"Initiated {_fmt_day(start)}"
    return "Not recorded"


def _scope_summary(target_count: int, kind_parts: list[str], profile_label: str,
                   step_count: int) -> str:
    if not target_count:
        return ("No in-scope targets are linked to this scan. The findings and evidence "
                "below reflect whatever the pipeline was able to collect.")
    kinds = _join_words(kind_parts)
    return (f"{target_count} in-scope {_plural(target_count, 'asset')} assessed"
            f"{' (' + kinds + ')' if kinds else ''} using the {profile_label} profile "
            f"and {step_count} recorded {_plural(step_count, 'task')}.")


def _risk_assessment(counts: dict, assessed_total: int, total: int,
                     kev_count: int = 0, eol_count: int = 0) -> dict:
    if assessed_total == 0:
        if total == 0:
            summary = "No findings were recorded, so no exposure could be quantified."
            action = ("Maintain routine monitoring and repeat the assessment when the "
                      "attack surface changes.")
        else:
            summary = (f"No confirmed or likely vulnerabilities were identified. "
                       f"{total} informational {_plural(total, 'observation')} "
                       f"{'is' if total == 1 else 'are'} excluded from the exposure score.")
            action = ("Review the informational observations in Appendix A and confirm "
                      "whether any requires a manual follow-up or a targeted rescan.")
        return {
            "score": 0, "label": "Minimal", "tone": "minimal",
            "summary": summary, "action": action,
        }
    weighted = sum(SEVERITY_WEIGHT[sev] * counts.get(sev, 0) for sev in SEVERITY_ORDER)
    # Known-exploited and unsupported-platform findings outrank their CVSS rank.
    weighted += min(24.0, 8.0 * kev_count) + min(10.0, 4.0 * eol_count)
    score = int(round(min(100.0, weighted)))
    if score >= 75:
        label, tone = "Critical", "critical"
        action = ("Immediate remediation of critical and high findings is required, "
                  "followed by a verification rescan before the environment is considered "
                  "production-ready.")
    elif score >= 50:
        label, tone = "High", "high"
        action = ("Remediate critical and high findings first, then address medium issues "
                  "in the current sprint and confirm fixes with a verification rescan.")
    elif score >= 25:
        label, tone = "Moderate", "moderate"
        action = ("Address high-impact findings in the near term and schedule the "
                  "remainder through routine maintenance, re-testing after changes.")
    else:
        label, tone = "Low", "low"
        action = ("Maintain the current baseline, remediate low-risk findings as part of "
                  "routine maintenance and continue periodic assessment.")
    observations = max(0, total - assessed_total)
    summary = (f"A weighted exposure score of {score}/100 is derived from "
               f"{assessed_total} assessed {_plural(assessed_total, 'finding')} "
               f"(confirmed and likely).")
    if observations:
        summary += (f" {observations} informational "
                    f"{_plural(observations, 'observation')} "
                    f"{'is' if observations == 1 else 'are'} excluded from the score.")
    return {"score": score, "label": label, "tone": tone,
            "summary": summary, "action": action}


def _donut(severity_rows: list[dict], total: int) -> dict:
    radius = 70.0
    circumference = 2.0 * 3.141592653589793 * radius
    segments = []
    offset = 0.0
    for row in severity_rows:
        if not row["count"]:
            continue
        length = circumference * row["count"] / total if total else 0.0
        segments.append({
            "severity": row["severity"],
            "color": row["color"],
            "count": row["count"],
            "label": row["label"],
            "dash": f"{length:.2f} {circumference - length:.2f}",
            "offset": f"{-offset:.2f}",
            "percent": f"{row['percent']:.1f}",
        })
        offset += length
    return {
        "radius": radius,
        "circumference": circumference,
        "segments": segments,
        "total": total,
        "empty": total == 0,
    }


def _narrative(scan: dict, project: dict, scope: dict, counts: dict, risk: dict,
               date_range: str, total: int, assessed_total: int,
               observation_total: int, confidence_counts: dict,
               false_positive_total: int = 0, *, kev_count: int = 0, eol_total: int = 0,
               patch_total: int = 0, asset_total: int = 0,
               authenticated_count: int = 0, credentialed: bool = False) -> dict:
    client = (project.get("client") or project.get("name") or "the client").strip()
    paragraphs = []
    overview = (f"This report presents the results of an automated vulnerability assessment "
                f"of {scope['target_count']} in-scope {_plural(scope['target_count'], 'asset')} "
                f"for {client}, performed {date_range} using the {scope['profile_label']} "
                f"assessment profile and {scope['tool_count']} security "
                f"{_plural(scope['tool_count'], 'tool')}. Testing followed the PTES "
                f"methodology from authorization through reporting; all activity was limited "
                f"to the authorized scope listed in Section 02.")
    if asset_total:
        overview += (f" {asset_total} {_plural(asset_total, 'asset')} were inventoried, "
                     f"{'including service, OS and credential coverage metadata' if asset_total > 1 else 'including service, OS and credential coverage metadata'}.")
    if authenticated_count:
        overview += (f" {authenticated_count} host{'s were' if authenticated_count != 1 else ' was'} "
                     f"verified with a read-only authenticated session.")
    elif credentialed:
        overview += (" A credential is configured, but no successful authenticated session was "
                     "recorded, so patch-level verification remains unproven.")
    else:
        overview += (" All checks were unauthenticated; patch levels and local configuration "
                     "could not be verified directly.")
    paragraphs.append(overview)

    if total == 0:
        if false_positive_total:
            paragraphs.append(
                f"No active findings remained after triage. {false_positive_total} "
                f"{_plural(false_positive_total, 'finding')} "
                f"{'was' if false_positive_total == 1 else 'were'} marked as false "
                f"positive during manual review and are listed in Appendix B. The "
                f"configured checks did not prove an exploitable issue within the tested "
                f"scope; this does not guarantee that the environment is free of "
                f"vulnerabilities.")
        else:
            paragraphs.append(
                "No findings were recorded during this assessment. This indicates that the "
                "configured checks did not detect known issues within the tested scope; it does "
                "not guarantee that the environment is free of vulnerabilities. Manual "
                "verification and broader coverage are recommended where high assurance is "
                "required.")
    elif assessed_total == 0:
        paragraphs.append(
            f"The assessment recorded {total} informational "
            f"{_plural(total, 'observation')} and no confirmed or likely vulnerabilities. "
            f"Observations are recorded for context and do not contribute to the risk "
            f"score; they are listed in Appendix A. The overall risk posture is rated "
            f"{risk['label']}, with a weighted exposure score of {risk['score']}/100.")
    else:
        counts_text = _join_words([
            f"{counts[sev]} {SEVERITY_LABEL[sev].lower()}" for sev in SEVERITY_ORDER
            if counts.get(sev)
        ])
        assessed_text = (
            f"{assessed_total} assessed {_plural(assessed_total, 'vulnerability', 'vulnerabilities')} "
            f"({confidence_counts['confirmed']} confirmed, "
            f"{confidence_counts['likely']} likely)")
        if observation_total:
            recorded_text = (f"{total} items in total: {assessed_text} "
                             f"and {observation_total} informational "
                             f"{_plural(observation_total, 'observation')}")
        else:
            recorded_text = (f"{total} {_plural(total, 'finding')}, all assessed "
                             f"({confidence_counts['confirmed']} confirmed, "
                             f"{confidence_counts['likely']} likely)")
        paragraphs.append(
            f"The assessment recorded {recorded_text}. Across assessed vulnerabilities the "
            f"severity profile is: {counts_text}. Findings are normalized across tools, "
            f"de-duplicated by fingerprint and sorted by severity, risk score and CVSS in "
            f"Section 05. Informational observations are held separately in Appendix A and "
            f"never inflate the risk totals. The overall risk posture is rated "
            f"{risk['label']}, with a weighted exposure score of {risk['score']}/100.")
        if kev_count:
            paragraphs[-1] += (
                f" {kev_count} {_plural(kev_count, 'vulnerability', 'vulnerabilities')} "
                f"{'is' if kev_count == 1 else 'are'} listed in the CISA KEV catalog and "
                f"should be treated as exploited in the wild, regardless of CVSS rank.")
        if eol_total:
            paragraphs[-1] += (
                f" {eol_total} end-of-life {_plural(eol_total, 'finding')} "
                f"{'requires' if eol_total == 1 else 'require'} a platform upgrade rather "
                f"than a routine patch.")
        if false_positive_total:
            paragraphs[-1] += (
                f" {false_positive_total} "
                f"{_plural(false_positive_total, 'finding')} previously recorded by the "
                f"tools {'was' if false_positive_total == 1 else 'were'} marked as false "
                f"positive during manual review and {'is' if false_positive_total == 1 else 'are'} "
                f"excluded from every count, table and score above (Appendix B).")

    if patch_total:
        paragraphs.append(
            f"Section 04 tracks {patch_total} missing-patch "
            f"{_plural(patch_total, 'item')} with the installed and fixed versions, the "
            f"associated CVE and the evidence used to correlate them. Patch state should be "
            f"confirmed by the asset owner before change windows are scheduled.")

    paragraphs.append(
        f"{scope['tool_count']} {_plural(scope['tool_count'], 'tool')} executed across "
        f"{scope['phase_count']} {_plural(scope['phase_count'], 'PTES phase')}, producing "
        f"{scope['step_count']} recorded {_plural(scope['step_count'], 'task')}; "
        f"{scope['completed_steps']} completed successfully and {scope['failed_steps']} "
        f"reported {'an error' if scope['failed_steps'] == 1 else 'errors'}. Coverage gaps, "
        f"credential boundaries and results that cannot be verified are stated explicitly in "
        f"Section 02; full command lines, exit codes and durations are documented in Appendix C.")
    return {"paragraphs": paragraphs}


# --------------------------------------------------------------------------- renderers


def _render_html(context: dict) -> str:
    css_path = TEMPLATE_DIR / CSS_NAME
    css = css_path.read_text(encoding="utf-8")
    template = _env.get_template(TEMPLATE_NAME)
    return template.render(css=css, **context)


def _unique_path(scan_id: str, fmt: str) -> Path:
    out_dir = config.REPORTS_DIR / _safe_component(scan_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = _now().strftime("%Y%m%d-%H%M%S")
    base = f"aegis-{_safe_component(scan_id)}-{stamp}"
    path = out_dir / f"{base}.{fmt}"
    counter = 2
    while path.exists():
        path = out_dir / f"{base}-{counter}.{fmt}"
        counter += 1
    return path


def _write_html(context: dict, path: Path) -> None:
    path.write_text(_render_html(context), encoding="utf-8", newline="\n")


def _write_csv(context: dict, path: Path) -> None:
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for f in context["findings"]:
        refs = f.get("refs") or []
        try:
            cvss = "" if f.get("cvss") in (None, "") else f"{float(f['cvss']):.1f}"
        except (TypeError, ValueError):
            cvss = ""
        writer.writerow(safe_row([
            f["id"], f["severity"], f["confidence"], cvss, f["cve"].replace("—", ""),
            f["cwe"].replace("—", ""), f["owasp"].replace("—", ""), f["tool"],
            f["phase"], f["name"], f["host"],
            "" if f["port"] in (None, "") else f["port"], f["service"],
            f["target"], f["status"], f["template_id"], f["description"],
            f["evidence"], f["remediation"], "; ".join(refs), f["fingerprint"],
            f["created_at"],
            "" if f["owner"] == "Unassigned" else f["owner"],
            _iso(f["due_date"]),
            "1" if f["kev"] else "0",
            _fmt_score(f["epss"]),
            _fmt_score(f["risk_score"]),
            _iso(f["cvss_vector_raw"]),
            _iso(f["fixed_version"]),
            "1" if f["eol"] else "0",
            f["patch_status"],
            _iso(f["first_seen_raw"]),
            _iso(f["last_seen_raw"]),
            f["scan_count"],
        ]))
    # utf-8-sig writes the BOM Excel needs; newline="" keeps our CRLF intact.
    path.write_text(buffer.getvalue(), encoding="utf-8-sig", newline="")


def _pdf_page_count(path: Path) -> int:
    from pypdf import PdfReader
    from pypdf.errors import PdfReadError

    try:
        return len(PdfReader(path).pages)
    except (OSError, PdfReadError, ValueError):
        return 0


def _verify_pdf(path: Path, min_pages: int = 1) -> tuple[bool, str]:
    if not path.exists():
        return False, "PDF file was not created"
    size = path.stat().st_size
    if size <= 2048:
        return False, f"PDF is unexpectedly small ({size} bytes)"
    try:
        with path.open("rb") as fh:
            header = fh.read(5)
    except OSError as exc:
        return False, f"PDF could not be read: {exc}"
    if header != b"%PDF-":
        return False, "output does not start with a PDF header"
    pages = _pdf_page_count(path)
    if pages < min_pages:
        return False, f"PDF contains {pages} page(s)"
    return True, f"{pages} pages, {size} bytes"


def _chrome_pdf(chrome: str, html_file: Path, out_path: Path,
                profile_dir: Path) -> tuple[bool, str]:
    args = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        "--no-first-run",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-default-apps",
        "--hide-scrollbars",
        "--mute-audio",
        "--run-all-compositor-stages-before-draw",
        f"--user-data-dir={profile_dir}",
        f"--print-to-pdf={out_path}",
        html_file.as_uri(),
    ]
    try:
        proc = subprocess.run(args, capture_output=True, timeout=120, check=False)
    except subprocess.TimeoutExpired:
        return False, "headless Chrome timed out after 120s"
    except OSError as exc:
        return False, f"headless Chrome could not start: {exc}"
    if proc.returncode != 0:
        err = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
        detail = err[-1] if err else f"exit code {proc.returncode}"
        return False, f"headless Chrome failed: {detail}"
    ok, detail = _verify_pdf(out_path)
    return (True, detail) if ok else (False, detail)


def _weasyprint_pdf(html_text: str, out_path: Path, base_url: Path) -> tuple[bool, str]:
    try:
        from weasyprint import HTML  # type: ignore
    except Exception as exc:  # ImportError or missing native libs
        return False, f"WeasyPrint is not available ({exc.__class__.__name__})"
    try:
        HTML(string=html_text, base_url=str(base_url)).write_pdf(str(out_path))
    except Exception as exc:
        return False, f"WeasyPrint failed: {exc}"
    ok, detail = _verify_pdf(out_path)
    return (True, detail) if ok else (False, detail)


def _write_pdf(context: dict, path: Path) -> None:
    html_text = _render_html(context)
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="aegis-report-") as tmp:
        tmp_dir = Path(tmp)
        html_file = tmp_dir / "report.html"
        html_file.write_text(html_text, encoding="utf-8", newline="\n")
        chrome = (config.CHROME_PATH or "").strip()
        if chrome:
            ok, detail = _chrome_pdf(chrome, html_file, path, tmp_dir / "chrome-profile")
            if ok:
                return
            errors.append(f"Chrome: {detail}")
        else:
            errors.append("Chrome: no executable found (config.CHROME_PATH is empty)")
        ok, detail = _weasyprint_pdf(html_text, path, tmp_dir)
        if ok:
            return
        errors.append(f"WeasyPrint: {detail}")
    raise RuntimeError(
        "PDF generation failed. Install Google Chrome (set ASSAY_CHROME) or "
        "WeasyPrint. Details: " + "; ".join(errors)
    )


# --------------------------------------------------------------------------- public API


def generate_report(scan_id: str, fmt: str, *, assessment=None) -> dict:
    """Render a report for ``scan_id`` and persist its metadata.

    Returns ``{id, scan_id, format, path, size, created_at, url}``.
    Raises ``ValueError`` for unknown scans or unsupported formats.
    """
    fmt = (fmt or "").strip().lower()
    if fmt not in FORMATS:
        raise ValueError(f"Unsupported report format: {fmt!r}. "
                         f"Choose one of: {', '.join(FORMATS)}")
    report_id = "rep_" + secrets.token_hex(8)
    generated_at = db.now()
    context = _load_context(str(scan_id).strip(), report_id, generated_at, assessment)

    path = _unique_path(str(scan_id).strip(), fmt)
    try:
        if fmt == "html":
            _write_html(context, path)
        elif fmt == "csv":
            _write_csv(context, path)
        else:
            _write_pdf(context, path)
        if not path.exists() or path.stat().st_size <= 0:
            raise RuntimeError(f"report writer produced no output at {path}")
    except Exception:
        # Only ever remove the partial artifact we just created, inside the scan dir.
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    size = path.stat().st_size
    row = {
        "id": report_id,
        "scan_id": str(scan_id).strip(),
        "format": fmt,
        "path": str(path),
        "size": size,
        "created_at": generated_at,
    }
    db.insert("reports", row)
    try:
        db.audit("report.generate",
                 f"{fmt} report {report_id} ({size} bytes) for scan {scan_id}",
                 scan_id=str(scan_id).strip(),
                 project_id=context["project"].get("id") or None)
    except Exception:
        pass  # reporting must not fail because the audit table is unavailable
    return {
        "id": report_id,
        "scan_id": row["scan_id"],
        "format": fmt,
        "path": str(path),
        "size": size,
        "created_at": generated_at,
        "url": f"/api/reports/{report_id}/download",
    }


def list_reports(scan_id: str) -> list[dict]:
    """All recorded reports for a scan, newest first."""
    rows = db.query(
        "SELECT id, scan_id, format, path, size, created_at FROM reports "
        "WHERE scan_id = ? ORDER BY created_at DESC, rowid DESC",
        (scan_id,),
    )
    for row in rows:
        row["url"] = f"/api/reports/{row['id']}/download"
    return rows


def report_file(report_id: str) -> tuple[Path, dict] | None:
    """Resolve a report id to ``(path, row)`` when the file still exists."""
    if not report_id:
        return None
    row = db.query_one("SELECT * FROM reports WHERE id = ?", (report_id,))
    if not row:
        return None
    raw = row.get("path") or ""
    if not raw:
        return None
    try:
        root = config.REPORTS_DIR.resolve()
        path = Path(raw).resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not path.is_file() or root not in path.parents:
        return None
    row["url"] = f"/api/reports/{row['id']}/download"
    return path, row
