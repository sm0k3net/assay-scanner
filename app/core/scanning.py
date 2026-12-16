"""Scan lifecycle: creation, queueing, serialization and cancellation."""
from __future__ import annotations

import hashlib
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .. import config, db
from .finding_content import finding_references
from ..models import ScanCreate
from .targets import parse_target

_cancel_events: dict[str, threading.Event] = {}
_cancel_lock = threading.Lock()

CONFIDENCES = ["confirmed", "likely", "informational"]
SCAN_STATUSES = ["pending_approval", "queued", "running", "completed", "failed", "partial", "cancelled"]


class ScanManager:
    def __init__(self) -> None:
        self.pool = self._new_pool()
        self.active: set[str] = set()
        self.futures: dict[str, Any] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _new_pool() -> ThreadPoolExecutor:
        return ThreadPoolExecutor(max_workers=config.MAX_WORKERS,
                                   thread_name_prefix="aegis-scan")

    def _ensure_pool(self) -> None:
        # The FastAPI lifespan shuts down the shared manager during tests and
        # process-local reloads. Recovery must be able to start a fresh pool.
        if getattr(self.pool, "_shutdown", False):
            self.pool = self._new_pool()

    def submit(self, scan_id: str) -> None:
        with self._lock:
            row = db.query_one("SELECT status FROM scans WHERE id = ?", (scan_id,))
            if not row or row["status"] != "queued":
                return
            existing = self.futures.get(scan_id)
            if existing is not None and not existing.done():
                return
            self._ensure_pool()
            # Register the future while still holding the same lock used by
            # duplicate submitters. The worker may start immediately, but it
            # cannot race a second submit into this critical section.
            future = self.pool.submit(self._run, scan_id)
            self.futures[scan_id] = future

    def _run(self, scan_id: str) -> None:
        with self._lock:
            self.active.add(scan_id)
        try:
            from .pipeline import execute_scan
            execute_scan(scan_id)
        except Exception as exc:  # pragma: no cover - last-resort guard
            # Do not overwrite a cancellation or a terminal state if the worker
            # fails while unwinding. The conditional transition is the final
            # guard against a late exception resurrecting lifecycle state.
            with db.get_conn() as conn:
                row = conn.execute("SELECT status FROM scans WHERE id = ?",
                                   (scan_id,)).fetchone()
                if row and row["status"] in {"queued", "running"}:
                    conn.execute(
                        "UPDATE scans SET status = ?, error = ?, finished_at = ?, "
                        "progress = 100 WHERE id = ? AND status IN ('queued', 'running')",
                        ("cancelled" if cancel_event(scan_id).is_set() else "failed",
                         f"internal error: {exc}"[:2000], db.now(), scan_id))
            db.audit("scan.failed", str(exc), scan_id=scan_id)
        finally:
            with self._lock:
                self.active.discard(scan_id)
                self.futures.pop(scan_id, None)
            clear_cancel(scan_id)

    def active_count(self) -> int:
        with self._lock:
            return len(self.active)

    def queued_count(self) -> int:
        row = db.query_one("SELECT COUNT(*) AS c FROM scans WHERE status = 'queued'")
        return int(row["c"]) if row else 0


manager = ScanManager()


# --------------------------------------------------------------------- cancel

def cancel_event(scan_id: str) -> threading.Event:
    with _cancel_lock:
        event = _cancel_events.get(scan_id)
        if event is None:
            event = threading.Event()
            _cancel_events[scan_id] = event
        return event


def clear_cancel(scan_id: str) -> None:
    with _cancel_lock:
        _cancel_events.pop(scan_id, None)


def request_cancel(scan_id: str) -> bool:
    event = cancel_event(scan_id)
    event.set()
    # First attempt the queued transition atomically. If the worker has already
    # claimed the scan, leave it running and let the event stop the active tool.
    changed = 0
    with db.get_conn() as conn:
        changed = conn.execute(
            "UPDATE scans SET status = 'cancelled', finished_at = ?, progress = 100, "
            "error = ? WHERE id = ? AND status IN ('queued', 'pending_approval')",
            (db.now(), "cancelled before start", scan_id)).rowcount
        if changed:
            conn.execute("UPDATE scan_steps SET status = 'skipped', finished_at = ?, "
                         "error = 'cancelled before start' "
                         "WHERE scan_id = ? AND status = 'pending'", (db.now(), scan_id))
        else:
            row = conn.execute("SELECT status FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row or row["status"] != "running":
                clear_cancel(scan_id)
                return False
    db.audit("scan.cancel_requested", "operator requested cancellation", scan_id=scan_id)
    if changed:
        with manager._lock:
            future = manager.futures.get(scan_id)
        if future is not None:
            future.cancel()
    return True


# ------------------------------------------------------------------ creation

def _coerce_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def default_options() -> dict:
    return {
        "ports": config.DEFAULT_PORTS,
        "nmap_ports": config.DEFAULT_PORTS,
        "port_profile": "standard",
        "udp_ports": "53,67,68,69,123,137,138,161,162,500,514,623,1434,1900,4500",
        "scan_transport": "tcp",
        "rate_limit": config.DEFAULT_RATE,
        "max_hosts": config.MAX_HOSTS,
        "tool_timeout": config.TOOL_TIMEOUT,
        "scan_timeout": config.SCAN_TIMEOUT,
        "request_timeout": 10,
        "ffuf_threads": 40,
        "ffuf_extensions": ".php,.bak,.old,.zip",
        "ffuf_recursion": False,
        "nuclei_severity": "critical,high,medium,low",
        "nuclei_rate_limit": 150,
        "nuclei_retries": 1,
        "nuclei_dast": False,
        "nmap_timing": "T4",
        "nmap_discovery": True,
        "nmap_discovery_probes": "pe,ps,pa,pu",
        "nmap_discovery_timeout": 90,
        "nmap_discovery_fallback": True,
        "nmap_min_rate": 0,
        "nmap_max_retries": 1,
        "nmap_version_intensity": 5,
        "nmap_host_timeout": 0,
        "sqlmap_forms": True,
        "sqlmap_level": 1,
        "sqlmap_risk": 1,
        "zap_timeout": 240,
        "zap_mode": "baseline",
        "allow_credential_attacks": False,
        "hydra_acknowledge": False,
        "user_agent": "Assay/1.0 (authorized security assessment)",
        # Bound to project credentials at scan creation (see create_scan); empty
        # means no credentialed step. Declared here so they are known options.
        "credential_id": "",
        "credential_ids": [],
    }


# Options that must never be operator-controlled: free-form arguments, wordlist and
# template paths, operator headers and script paths. Matched exactly *and* as a
# suffix, so tool-prefixed variants (nmap_vuln_scripts, zap_script) are covered
# too -- deriving the allow-list from adapters must not reopen them.
_FORBIDDEN_OPTIONS = frozenset({
    "hydra_users", "hydra_passwords", "args", "wordlist", "scripts", "script", "script_path",
    "nmap_script", "nmap_scripts", "nuclei_templates",
    "extra_headers", "ffuf_extra_headers", "nuclei_extra_headers",
})


# Operator-selectable file paths that are read as data, never executed locally.
# They are still contained to ASSAY_PEASS_DIR by the adapters.
_PATH_OPTIONS = frozenset({"linpeas_script", "winpeas_script"})


def forbidden_option(key: str) -> bool:
    text = str(key or "").lower().strip()
    if not text:
        return False
    if text in _PATH_OPTIONS:
        return False
    if text.endswith("_args") or text == "args":
        return True
    if text in _FORBIDDEN_OPTIONS:
        return True
    return any(text.endswith(f"_{name}") for name in _FORBIDDEN_OPTIONS)


def public_options(options: dict) -> dict:
    return {key: value for key, value in options.items()
            if not forbidden_option(key) and not key.startswith("_")
            and key not in {"hydra_users", "hydra_passwords"}}


OPTION_ALIASES: dict[str, str] = {
    # Legacy / UI spellings mapped onto the canonical adapter option key.
    "threads": "ffuf_threads",
    "extensions": "ffuf_extensions",
    "autocalibrate": "ffuf_autocalibrate",
    "recursion": "ffuf_recursion",
    "rate": "rate_limit",
    "tags": "nuclei_tags",
    "exclude_tags": "nuclei_exclude_tags",
    "severity": "nuclei_severity",
    "level": "sqlmap_level",
    "risk": "sqlmap_risk",
    "forms": "sqlmap_forms",
    "min_rate": "nmap_min_rate",
    "max_retries": "nmap_max_retries",
    "version_intensity": "nmap_version_intensity",
    "host_timeout": "nmap_host_timeout",
    "discovery": "nmap_discovery",
    "discovery_probes": "nmap_discovery_probes",
    "discovery_timeout": "nmap_discovery_timeout",
    "discovery_fallback": "nmap_discovery_fallback",
    "pn": "nmap_pn",
    "timing": "nmap_timing",
}

# Explicit bounds for options where a generic ceiling would be wrong.
_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "rate_limit": (1, 500), "nuclei_rate_limit": (1, 500),
    "ffuf_threads": (1, 500), "ffuf_rate": (1, 500),
    "max_hosts": (1, config.MAX_HOSTS),
    "sqlmap_level": (1, 5), "sqlmap_risk": (1, 3),
    "nmap_version_intensity": (0, 9), "nmap_max_retries": (0, 5),
    "nmap_min_rate": (0, 10000), "nmap_discovery_timeout": (1, 600),
    "ffuf_recursion_depth": (1, 5), "searchsploit_timeout": (1, 3600),
}


def known_options() -> dict:
    """Every option the core or a registered adapter understands, with defaults.

    Derived from the adapter registry instead of a hand-maintained whitelist so
    the API surface cannot drift from the tool layer: a new adapter option
    becomes settable automatically, and an unknown option is rejected loudly
    instead of being dropped silently (see DEEP-DIVE D1/D2).
    """
    allowed: dict = dict(default_options())
    try:
        from .tools.registry import all_tools

        for tool in all_tools():
            for key, value in (tool.default_options or {}).items():
                # Never surface a blocked key just because an adapter declares it,
                # including when only the tool-prefixed name collides
                # (templates -> nuclei_templates).
                name = f"{tool.name}_{key}"
                if forbidden_option(name):
                    continue
                if forbidden_option(key) and name not in _PATH_OPTIONS:
                    continue
                allowed.setdefault(name, value)
    except Exception:  # pragma: no cover - a broken adapter must not block scans
        pass
    return allowed


def _coerce_bool(key: str, value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value in {0, 1}:
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"true", "1", "yes", "on"}:
            return True
        if text in {"false", "0", "no", "off"}:
            return False
    raise ValueError(f"option {key} expects a boolean")


def _coerce_option(key: str, value: Any, default: Any) -> Any:
    """Coerce one option value to the type implied by its default."""
    if key in {"ports", "nmap_ports", "udp_ports"}:
        if isinstance(value, (dict, list, tuple)):
            raise ValueError(f"option {key} expects a port list such as '22,80,8000-8100'")
        text = str(value).strip()
        return text[:500] if text else str(default)
    if key == "scan_transport":
        transport = str(value).strip().lower()
        if transport not in {"tcp", "udp", "both"}:
            raise ValueError("scan_transport must be tcp, udp or both")
        return transport
    if isinstance(default, bool):
        return _coerce_bool(key, value)
    if isinstance(default, (int, float)) and not isinstance(default, bool):
        if key.endswith("_port"):
            low, high = 1, 65535
        else:
            low, high = _INT_BOUNDS.get(
                key, (0, 86400 if key.endswith(("tool_timeout", "scan_timeout")) else 3600))
        try:
            number = int(str(value).strip()) if not isinstance(value, bool) else int(value)
        except (TypeError, ValueError):
            raise ValueError(f"option {key} expects an integer") from None
        if not low <= number <= high:
            raise ValueError(f"option {key} must be between {low} and {high}")
        return number
    if isinstance(default, list):
        if isinstance(value, (list, tuple)):
            return [str(item)[:200] for item in value][:100]
        if isinstance(value, str):
            return [part.strip()[:200] for part in value.splitlines() if part.strip()][:100]
        raise ValueError(f"option {key} expects a list")
    if isinstance(value, (dict, list, tuple)):
        raise ValueError(f"option {key} expects a string")
    return str(value).strip()[:500]


class PolicyError(ValueError):
    pass


def enforce_policy(options, tools=(), profile=None):
    if profile in {"quick", "standard"} and options.get("zap_mode", "baseline") != "baseline":
        raise PolicyError("Quick and Standard require ZAP baseline mode")
    if ("hydra" in tools or options.get("allow_credential_attacks")
            or options.get("hydra_acknowledge")):
        raise PolicyError("Credential attacks are disabled by server policy")
    if int(options.get("sqlmap_level", 1)) > 2 or int(options.get("sqlmap_risk", 1)) > 1:
        raise PolicyError("Server policy limits sqlmap level to 2 and risk to 1")


def sanitize_options(raw: dict | None) -> dict:
    """Validate operator options against the adapter-derived contract.

    Unknown keys are a client error, not something to swallow: silently dropping
    them made whole UI sections inert and hid the nuclei tags defect. Every key
    is mapped through OPTION_ALIASES, coerced to its declared type and bounded.
    """
    import difflib

    opts = default_options()
    incoming = raw or {}
    for key in incoming:
        if key in {"hydra_users", "hydra_passwords"}:
            raise PolicyError("Inline credential lists are disabled")
        if forbidden_option(key):
            raise ValueError(f"unsupported scan option: {key}")

    allowed = known_options()
    canonical: dict = {}
    for key, value in incoming.items():
        target = OPTION_ALIASES.get(key, key)
        if target not in allowed:
            suggestion = difflib.get_close_matches(str(key), sorted(allowed), n=1, cutoff=0.6)
            hint = f"; did you mean '{suggestion[0]}'?" if suggestion else ""
            raise ValueError(f"unknown scan option: {key}{hint}")
        canonical[target] = value

    if "ports" in canonical and "nmap_ports" not in canonical:
        canonical["nmap_ports"] = canonical["ports"]
    for key, value in canonical.items():
        opts[key] = _coerce_option(key, value, allowed[key])

    if "nmap_ports" in canonical and "ports" not in canonical:
        opts["ports"] = opts["nmap_ports"]
    elif "ports" in canonical and "nmap_ports" not in canonical:
        opts["nmap_ports"] = opts["ports"]
    opts["ports"] = opts.get("ports") or opts.get("nmap_ports") or config.DEFAULT_PORTS
    opts["nmap_ports"] = opts.get("nmap_ports") or opts["ports"]
    enforce_policy(opts)
    return opts


def _validate_scan_scope(targets: list[dict], max_hosts: int) -> None:
    """Validate the immutable scan snapshot before queueing any work.

    API target validation protects newly-created rows, but older rows and
    imported databases can contain values that are no longer safe. Revalidate
    the exact selected snapshot and reject aggregate expansion overflow rather
    than allowing the runtime loader to truncate the requested scope.
    """
    errors: list[str] = []
    expanded = 0
    seen: set[str] = set()
    for row in targets:
        parsed = parse_target(str(row.get("value") or ""), max_hosts)
        if not parsed.valid:
            errors.append(f"{row.get('value', '')}: {parsed.error}")
            continue
        values = parsed.hosts or [parsed.host or parsed.value]
        for value in values:
            key = str(value).lower()
            if key not in seen:
                seen.add(key)
                expanded += 1
    if expanded > max_hosts:
        errors.append(f"selected targets expand to {expanded} unique hosts, "
                      f"exceeding host limit of {max_hosts}")
    if errors:
        raise ValueError("scope validation failed: " + "; ".join(errors[:5]))


def create_scan(payload: ScanCreate, *, approved_scope: dict | None = None) -> dict:
    return _create(payload, approved_scope=approved_scope, proposal=False)


def propose_scan(project_id: str, target_ids: list[str]) -> dict:
    if not target_ids or len(target_ids) > 50:
        raise ValueError("Select 1 to 50 existing targets")
    payload = ScanCreate(project_id=project_id, target_ids=target_ids, profile="quick",
                         name="MCP request · Quick review")
    with db.transaction():
        count = db.query_one("SELECT COUNT(*) AS n FROM scans WHERE project_id=? "
                             "AND status='pending_approval'", (project_id,))["n"]
        if count >= 10:
            raise ValueError("Pending proposal limit reached")
        return _create(payload, approved_scope=None, proposal=True)


def _create(payload: ScanCreate, *, approved_scope, proposal: bool) -> dict:
    from .tools.registry import tool_names

    project = db.query_one("SELECT * FROM projects WHERE id = ?", (payload.project_id,))
    if not project:
        raise ValueError("project not found")
    if not proposal and config.REQUIRE_AUTHORIZATION and not payload.authorization.confirmed:
        raise ValueError("authorization must be confirmed before a scan can be created")

    targets = db.query("SELECT * FROM targets WHERE project_id = ? ORDER BY created_at",
                       (payload.project_id,))
    azure = payload.scan_type == "cloud" and "azure_audit" in payload.tools
    if azure:
        from .credentials import validate_credential
        supplied = payload.options.get("credential_ids", [])
        single = payload.options.get("credential_id", "")
        if not isinstance(supplied, list) or not all(isinstance(v, str) for v in supplied) or not isinstance(single, str):
            raise ValueError("Invalid Azure credential selection")
        ids = set(payload.credential_ids + supplied + ([single] if single else []))
        if len(ids) != 1 or set(payload.tools) != {"azure_audit"} or payload.target_ids:
            raise ValueError("Azure requires one project credential, no network targets and a separate run")
        cid = next(iter(ids))
        account = validate_credential(payload.project_id, cid)
        if account["auth_type"] != "azure" or not account["has_passphrase"]:
            raise ValueError("Select an Azure service principal")
        targets = [{"id": cid, "kind": "subscription", "value": "azure:" + account["target"],
                    "label": account["name"]}]
    if not targets:
        raise ValueError("project has no targets; add at least one target first")
    selected_ids = list(dict.fromkeys(payload.target_ids or [t["id"] for t in targets]))
    by_id = {t["id"]: t for t in targets}
    missing = [tid for tid in selected_ids if tid not in by_id]
    if missing:
        raise ValueError(f"targets not found in this project: {', '.join(missing[:5])}")

    if approved_scope is not None and {tid: by_id[tid]["value"] for tid in selected_ids} != approved_scope:
        raise ValueError("Scheduled targets changed; renew authorization")

    known = set(tool_names())
    scan_type = payload.scan_type if payload.scan_type in config.SCAN_TYPES else "vulnerability"
    type_tools = set(config.SCAN_TYPES[scan_type]["tools"])
    requested = [t for t in (payload.tools or []) if t]
    enforce_policy({}, requested)
    if requested:
        unknown = [t for t in requested if t not in known]
        if unknown:
            raise ValueError(f"unknown tools: {', '.join(unknown)}")
        outside = [t for t in requested if t not in type_tools]
        if outside:
            raise ValueError(
                f"tools outside the '{scan_type}' scan type: {', '.join(outside)}")
        tools = list(dict.fromkeys(requested))
    elif scan_type == "cloud":
        tools = ["aws_audit"]  # keep the original single-provider default
    elif scan_type != "vulnerability":
        # Audit types have a fixed default tool set; no profile fallback applies.
        tools = [t for t in config.SCAN_TYPES[scan_type]["tools"] if t in known]
    else:
        tools = [t for t in config.PROFILES.get(payload.profile, {}).get("tools", [])
                 if t in known and t in type_tools]
    if not tools:
        raise ValueError("select at least one tool")

    options = sanitize_options(payload.options)
    enforce_policy(options, tools, payload.profile)
    if not azure:
        _validate_scan_scope([by_id[tid] for tid in selected_ids],
                             int(options.get("max_hosts", config.MAX_HOSTS)))
    supplied_options = payload.options or {}
    if payload.profile == "quick" and "port_profile" not in supplied_options:
        options["port_profile"] = "quick"
    elif payload.profile == "deep":
        if "port_profile" not in supplied_options:
            options["port_profile"] = "top1000"
        if "scan_transport" not in supplied_options:
            options["scan_transport"] = "both"
    # One or more project credentials. Audit scans routinely need different
    # credential types (SSH for Linux, WinRM for Windows, AWS keys for cloud), so
    # the scan binds a set and each adapter picks the one matching its protocol.
    requested_credentials = [str(item).strip() for item in (payload.credential_ids or options.get("credential_ids") or [])
                             if str(item).strip()]
    if options.get("credential_id"):
        requested_credentials.insert(0, str(options["credential_id"]).strip())
    credential_ids = list(dict.fromkeys(item for item in requested_credentials if item))
    if credential_ids:
        from .credentials import CredentialError, validate_credential

        for credential_id in credential_ids:
            try:
                meta = validate_credential(payload.project_id, credential_id)
                if meta["auth_type"] == "azure" and not azure:
                    raise ValueError("Azure credentials require an Azure cloud audit")
            except CredentialError as exc:
                raise ValueError(f"credential: {exc}") from exc
        options["credential_ids"] = credential_ids
        options["credential_id"] = credential_ids[0]
    profile_tools = config.PROFILES.get(payload.profile, {}).get("tools", [])
    if scan_type == "vulnerability" and profile_tools and set(tools) - set(profile_tools):
        raise ValueError("selected tools are outside the named profile")

    scan_id = db.uid("scn_")
    created = db.now()
    name = (payload.name or "").strip() or (
        f"{config.PROFILES.get(payload.profile, {}).get('label', 'Custom')} scan — "
        f"{project['name']}"
    )
    # A proposal has no authorization until a reviewer approves the snapshot.
    from . import evidence as evidence_module

    authorization = None if proposal else evidence_module.create_authorization(
        payload.project_id,
        purpose=(payload.authorization.note or f"scan: {name}")[:500],
        approver="operator", hosts=[by_id[tid]["value"] for tid in selected_ids])
    db.insert("scans", {
        "id": scan_id, "project_id": payload.project_id, "name": name[:160],
        "profile": payload.profile, "scan_type": scan_type,
        "status": "pending_approval" if proposal else "queued", "progress": 0,
        "enabled_tools": db.dumps(tools), "options": db.dumps(options),
        "stats": db.dumps({}), "error": None,
        "authorization_note": (payload.authorization.note or "").strip()[:1000],
        "authorization_id": authorization["id"] if authorization else "",
        "created_at": created, "started_at": None, "finished_at": None,
    })
    db.executemany("INSERT INTO scan_targets "
                   "(scan_id, target_id, snapshot_value, snapshot_kind, snapshot_label) "
                   "VALUES (?, ?, ?, ?, ?)",
                   [(scan_id, tid, by_id[tid]["value"], by_id[tid]["kind"],
                     by_id[tid].get("label") or "") for tid in selected_ids])
    if proposal:
        digest = snapshot_digest(get_scan_row(scan_id))
        db.insert("scan_approvals", {"scan_id": scan_id, "digest": digest})
        db.audit("scan.proposed", f"snapshot={digest}", scan_id=scan_id,
                 project_id=payload.project_id, actor="mcp")
        return get_scan(scan_id)
    db.audit("scan.created",
             f"profile={payload.profile} tools={','.join(tools)} targets={len(selected_ids)} "
             f"authz=\"{payload.authorization.note[:200]}\"",
             scan_id=scan_id, project_id=payload.project_id)
    manager.submit(scan_id)
    return get_scan(scan_id)


def snapshot_digest(row):
    fields = ("id", "project_id", "profile", "scan_type", "enabled_tools", "options")
    data = {k: row[k] for k in fields}
    data["scope"] = db.query("SELECT target_id, snapshot_value, snapshot_kind FROM scan_targets "
                             "WHERE scan_id=? ORDER BY target_id", (row["id"],))
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def approve_scan(scan_id, digest):
    from . import evidence

    with db.transaction():
        row = get_scan_row(scan_id)
        approval = db.query_one("SELECT * FROM scan_approvals WHERE scan_id=?", (scan_id,))
        if not approval or not row or row["status"] != "pending_approval":
            raise ValueError("This request is no longer pending")
        if digest != approval["digest"] or snapshot_digest(row) != digest:
            raise ValueError("The proposal changed. Reject it and request a new review.")
        targets = db.query("SELECT t.* FROM scan_targets st JOIN targets t ON t.id=st.target_id "
                           "WHERE st.scan_id=? AND t.project_id=? AND t.value=st.snapshot_value "
                           "AND t.kind=st.snapshot_kind", (scan_id, row["project_id"]))
        if not targets or len(targets) != db.query_one(
                "SELECT COUNT(*) AS n FROM scan_targets WHERE scan_id=?", (scan_id,))["n"]:
            raise ValueError("Target scope changed. Reject and recreate this proposal.")
        options = db.loads(row["options"], {})
        enforce_policy(options, db.loads(row["enabled_tools"], []))
        _validate_scan_scope(targets, int(options["max_hosts"]))
        note = f"Console approval of MCP request {scan_id} · snapshot {digest}"
        auth = evidence.create_authorization(row["project_id"], purpose=note,
                                             approver="session", hosts=[t["value"] for t in targets])
        db.execute("UPDATE scan_approvals SET approved_at=?, actor='session' WHERE scan_id=?",
                   (db.now(), scan_id))
        db.update("scans", scan_id, {"authorization_id": auth["id"],
                                     "authorization_note": note, "status": "queued"})
        db.audit("scan.approved", note, scan_id, row["project_id"], actor="session")
    manager.submit(scan_id)
    return get_scan(scan_id)


# ----------------------------------------------------------------- serializing

def _severity_dict() -> dict:
    return {sev: 0 for sev in config.SEVERITIES}


def _confidence_dict() -> dict:
    return {conf: 0 for conf in CONFIDENCES}


def confidence_counts(scan_ids: list[str] | None = None,
                      include_false_positives: bool = False) -> dict[str, dict]:
    """Confidence histogram per scan (missing/NULL confidence counts as `likely`).

    False positives are excluded by default: they are not actionable findings.
    """
    fpos = "" if include_false_positives else " AND COALESCE(status, '') != 'false_positive'"
    if not scan_ids:
        rows = db.query("SELECT scan_id, confidence, COUNT(*) AS c FROM findings "
                        f"WHERE 1 = 1{fpos} GROUP BY scan_id, confidence")
    else:
        marks = ",".join("?" for _ in scan_ids)
        rows = db.query(f"SELECT scan_id, confidence, COUNT(*) AS c FROM findings "
                        f"WHERE scan_id IN ({marks}){fpos} "
                        f"GROUP BY scan_id, confidence", scan_ids)
    out: dict[str, dict] = {}
    for row in rows:
        bucket = out.setdefault(row["scan_id"], _confidence_dict())
        conf = row["confidence"] if row["confidence"] in bucket else "likely"
        bucket[conf] += int(row["c"])
    return out


def severity_counts(scan_ids: list[str] | None = None,
                    include_false_positives: bool = False) -> dict[str, dict]:
    """Severity histogram per scan; false positives are excluded by default."""
    if not scan_ids:
        rows = db.query("SELECT scan_id, severity, COUNT(*) AS c FROM findings "
                        "WHERE COALESCE(status, '') != 'false_positive' GROUP BY scan_id, severity")
    else:
        marks = ",".join("?" for _ in scan_ids)
        rows = db.query(f"SELECT scan_id, severity, COUNT(*) AS c FROM findings "
                        f"WHERE scan_id IN ({marks}) AND COALESCE(status, '') != 'false_positive' "
                        f"GROUP BY scan_id, severity", scan_ids)
    out: dict[str, dict] = {}
    for row in rows:
        bucket = out.setdefault(row["scan_id"], _severity_dict())
        sev = row["severity"] if row["severity"] in bucket else "info"
        bucket[sev] += int(row["c"])
    return out


def serialize_target(row: dict) -> dict:
    return {
        "id": row["id"], "project_id": row["project_id"], "kind": row["kind"],
        "value": row["value"], "label": row.get("label") or "",
        "tags": db.loads(row.get("tags"), []), "created_at": row["created_at"],
    }


def serialize_step(row: dict) -> dict:
    return {
        "id": row["id"], "scan_id": row["scan_id"], "key": row["key"], "name": row["name"],
        "phase": row["phase"], "tool": row["tool"], "status": row["status"],
        "started_at": row["started_at"], "finished_at": row["finished_at"],
        "exit_code": row["exit_code"], "command": row.get("command") or "",
        "output_file": row.get("output_file") or "",
        "summary": db.loads(row.get("summary"), {}),
        "findings_count": row.get("findings_count") or 0,
        "error": row.get("error") or "", "ord": row.get("ord") or 0,
    }


def confidence_percent(row: dict) -> tuple[int, str]:
    """Human-readable 0–100 confidence, calibrated by evidence source."""
    level = str(row.get("confidence") or "likely").lower()
    base = {"confirmed": 90, "likely": 60, "informational": 22}.get(level, 60)
    tool = str(row.get("tool") or "").lower()
    base += {"ffuf": 8, "ssh_inventory": 8, "sqlmap": 7, "wapiti": 2,
             "zap": -4, "nuclei": -3, "nikto": -5, "searchsploit": -15}.get(tool, 0)
    evidence = str(row.get("evidence") or "")
    if len(evidence) >= 80:
        base += 3
    if level == "confirmed" and not evidence:
        base -= 12
    if level == "informational":
        base = min(base, 25)
    score = max(0, min(100, base))
    reason = ("Direct/validated evidence" if level == "confirmed"
              else "Correlated observation; validate before treating as confirmed"
              if level == "likely" else "Context only; not a vulnerability")
    return score, reason


def serialize_finding(row: dict) -> dict:
    first_seen = row.get("first_seen") or row.get("created_at")
    confidence_score, confidence_reason = confidence_percent(row)
    return {
        "id": row["id"], "scan_id": row["scan_id"], "project_id": row["project_id"],
        "target": row.get("target") or "", "host": row.get("host") or "",
        "port": row.get("port"), "service": row.get("service") or "",
        "tool": row.get("tool") or "", "phase": row.get("phase") or "",
        "template_id": row.get("template_id") or "", "name": row["name"],
        "severity": row["severity"], "cvss": row.get("cvss"),
        "cve": row.get("cve") or "", "cwe": row.get("cwe") or "",
        "owasp": row.get("owasp") or "", "description": row.get("description") or "",
        "evidence": row.get("evidence") or "", "remediation": row.get("remediation") or "",
        "refs": finding_references(row, db.loads(row.get("refs"), [])),
        "status": db.normalize_status(row.get("status")),
        "fingerprint": row.get("fingerprint") or "",
        "confidence": row.get("confidence") or "likely",
        "validation_status": row.get("validation_status") or "observed",
        "validation_method": row.get("validation_method") or "",
        "confidence_score": confidence_score,
        "confidence_reason": confidence_reason,
        "likelihood": __import__("app.core.classification", fromlist=["likelihood"]).likelihood(row),
        "created_at": row.get("created_at"),
        # ---- v3 lifecycle / risk enrichment (additive) ----
        "owner": row.get("owner") or "", "due_date": row.get("due_date") or "",
        "ticket_ref": row.get("ticket_ref") or "",
        "triage_reason": row.get("triage_reason") or "",
        "acceptance_ref": row.get("acceptance_ref") or "",
        "acceptance_expires": row.get("acceptance_expires") or "",
        "acceptance_approved_by": row.get("acceptance_approved_by") or "",
        "asset_id": row.get("asset_id") or "",
        "kev": int(row.get("kev") or 0), "epss": row.get("epss"),
        "risk_score": row.get("risk_score"),
        "cvss_vector": row.get("cvss_vector") or "",
        "fixed_version": row.get("fixed_version") or "",
        "eol": int(row.get("eol") or 0),
        "patch_status": row.get("patch_status") or "",
        "first_seen": first_seen or "", "last_seen": row.get("last_seen") or "",
        "scan_count": int(row.get("scan_count") or 1),
        "is_new": int(row.get("is_new") if row.get("is_new") is not None else 1),
    }


def serialize_scan(row: dict, severity: dict | None = None,
                   confidence: dict | None = None) -> dict:
    sev = _severity_dict()
    if severity:
        sev.update(severity)
    conf = _confidence_dict()
    if confidence:
        conf.update(confidence)
    return {
        "id": row["id"], "project_id": row["project_id"],
        "project_name": row.get("project_name") or "",
        "name": row["name"], "profile": row["profile"],
        "scan_type": row.get("scan_type") or "vulnerability", "status": row["status"],
        "progress": row.get("progress") or 0,
        "created_at": row["created_at"], "started_at": row.get("started_at"),
        "finished_at": row.get("finished_at"),
        "enabled_tools": db.loads(row.get("enabled_tools"), []),
        "options": public_options(db.loads(row.get("options"), {})),
        "stats": db.loads(row.get("stats"), {}),
        "error": row.get("error") or "",
        "authorization_note": row.get("authorization_note") or "",
        "authorization_id": row.get("authorization_id") or "",
        "target_count": int(row.get("target_count") or 0),
        "finding_count": int(row.get("finding_count") or 0),
        "severity": sev,
        "confidence": conf,
        # ---- v3 additive summary fields ----
        "asset_count": int((db.loads(row.get("stats"), {}) or {}).get("asset_count") or 0),
        "delta": (db.loads(row.get("stats"), {}) or {}).get("delta") or {},
    }


def _scan_conditions(project_id: str | None = None, status: str | None = None,
                     profile: str | None = None, q: str | None = None,
                     date_from: str | None = None,
                     date_to: str | None = None) -> list[tuple[str, str, list]]:
    conditions: list[tuple[str, str, list]] = []
    if project_id:
        conditions.append(("project", "s.project_id = ?", [project_id]))
    if status and status != "all":
        conditions.append(("status", "s.status = ?", [status]))
    if profile and profile != "all":
        conditions.append(("profile", "s.profile = ?", [profile]))
    if q:
        like = f"%{q}%"
        conditions.append(("q", "(s.name LIKE ? OR s.id LIKE ? OR p.name LIKE ?)",
                           [like, like, like]))
    low = db.iso_bound(date_from)
    high = db.iso_bound(date_to, end=True)
    if low:
        conditions.append(("date", "s.created_at >= ?", [low]))
    if high:
        conditions.append(("date", "s.created_at <= ?", [high]))
    return conditions


_SCAN_SELECT = """SELECT s.*, p.name AS project_name,
           (SELECT COUNT(*) FROM scan_targets st WHERE st.scan_id = s.id) AS target_count,
           (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id
                AND COALESCE(f.status, '') != 'false_positive') AS finding_count
        FROM scans s JOIN projects p ON p.id = s.project_id"""


def _scan_rows(conditions: list[tuple[str, str, list]], limit: int,
               offset: int) -> list[dict]:
    clause, params = db.build_where(conditions)
    rows = db.query(f"{_SCAN_SELECT} {clause} ORDER BY s.created_at DESC, s.id DESC "
                    f"LIMIT ? OFFSET ?", (*params, limit, offset))
    counts = severity_counts([r["id"] for r in rows])
    conf = confidence_counts([r["id"] for r in rows])
    return [serialize_scan(r, counts.get(r["id"]), conf.get(r["id"])) for r in rows]


def _scan_facets(conditions: list[tuple[str, str, list]]) -> dict:
    status = {key: 0 for key in SCAN_STATUSES}
    clause, params = db.build_where(conditions, exclude="status")
    for row in db.query(f"SELECT s.status AS k, COUNT(*) AS c FROM scans s "
                        f"JOIN projects p ON p.id = s.project_id {clause} "
                        f"GROUP BY s.status", params):
        key = row["k"] if row["k"] in status else (row["k"] or "unknown")
        status[key] = status.get(key, 0) + int(row["c"])

    profile = {key: 0 for key in config.PROFILES}
    clause, params = db.build_where(conditions, exclude="profile")
    for row in db.query(f"SELECT s.profile AS k, COUNT(*) AS c FROM scans s "
                        f"JOIN projects p ON p.id = s.project_id {clause} "
                        f"GROUP BY s.profile", params):
        key = row["k"] if row["k"] in profile else (row["k"] or "custom")
        profile[key] = profile.get(key, 0) + int(row["c"])

    clause, params = db.build_where(conditions, exclude="project")
    project: dict[str, dict] = {}
    for row in db.query(f"SELECT s.project_id AS id, p.name AS name, COUNT(*) AS c "
                        f"FROM scans s JOIN projects p ON p.id = s.project_id {clause} "
                        f"GROUP BY s.project_id, p.name ORDER BY c DESC", params):
        project[row["id"]] = {"id": row["id"], "name": row["name"] or "",
                              "count": int(row["c"])}
    return {"status": status, "profile": profile, "project": project}


def query_scans(project_id: str | None = None, status: str | None = None,
                profile: str | None = None, q: str | None = None,
                date_from: str | None = None, date_to: str | None = None,
                limit: int = 100, offset: int = 0, activity: bool = False,
                day: str | None = None) -> dict:
    """Paginated scan explorer with filter-aware facets."""
    limit = max(1, min(500, int(limit or 100)))
    offset = max(0, int(offset or 0))
    conditions = _scan_conditions(project_id, status, profile, q, date_from, date_to)
    extra = {}
    if activity:
        # Keep the trend visible during day drill-down. Never derive counts from one page.
        clause, params = db.build_where(conditions)
        daily = db.query(f"""SELECT substr(s.created_at,1,10) AS date, s.status, COUNT(*) AS runs
            FROM scans s JOIN projects p ON p.id=s.project_id {clause}
            GROUP BY date,s.status ORDER BY date""", params)
        trend = {}
        for row in daily:
            point = trend.setdefault(row["date"], {"date": row["date"], "total": 0})
            point["total"] += row["runs"]
            if row["status"] in SCAN_STATUSES:
                point[row["status"]] = row["runs"]
        extra["activity"] = list(trend.values())
    if day:
        conditions.append(("day", "substr(s.created_at,1,10)=?", [day]))
    clause, params = db.build_where(conditions)
    if activity:
        extra["summary"] = db.query_one(f"""SELECT
            AVG(CASE WHEN s.status='completed' AND s.finished_at>=s.started_at
                THEN (julianday(s.finished_at)-julianday(s.started_at))*86400 END) AS duration,
            SUM((SELECT COUNT(*) FROM findings f WHERE f.scan_id=s.id AND
                COALESCE(f.status,'')!='false_positive')) AS findings
            FROM scans s JOIN projects p ON p.id=s.project_id {clause}""", params)
    total_row = db.query_one(f"SELECT COUNT(*) AS c FROM scans s "
                             f"JOIN projects p ON p.id = s.project_id {clause}", params)
    total = int(total_row["c"]) if total_row else 0
    return {"items": _scan_rows(conditions, limit, offset), "total": total,
            "limit": limit, "offset": offset, "facets": _scan_facets(conditions), **extra}


def list_scans(project_id: str | None = None, status: str | None = None,
               limit: int = 100, profile: str | None = None, q: str | None = None,
               date_from: str | None = None, date_to: str | None = None,
               offset: int = 0) -> list[dict]:
    conditions = _scan_conditions(project_id, status, profile, q, date_from, date_to)
    return _scan_rows(conditions, max(1, min(500, int(limit or 100))),
                      max(0, int(offset or 0)))


def get_scan(scan_id: str, include_detail: bool = True) -> dict | None:
    row = db.query_one(
        """SELECT s.*, p.name AS project_name,
               (SELECT COUNT(*) FROM scan_targets st WHERE st.scan_id = s.id) AS target_count,
               (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id
                AND COALESCE(f.status, '') != 'false_positive') AS finding_count
           FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = ?""",
        (scan_id,),
    )
    if not row:
        return None
    counts = severity_counts([scan_id]).get(scan_id)
    conf = confidence_counts([scan_id]).get(scan_id)
    scan = serialize_scan(row, counts, conf)
    if not include_detail:
        return scan
    if row["status"] == "pending_approval":
        scan["approval_digest"] = snapshot_digest(row)
    scan["steps"] = [serialize_step(r) for r in db.query(
        "SELECT * FROM scan_steps WHERE scan_id = ? ORDER BY ord, started_at", (scan_id,))]
    scan["targets"] = [serialize_target(r) for r in db.query(
        """SELECT st.target_id AS id, t.project_id,
                  COALESCE(NULLIF(st.snapshot_kind, ''), t.kind) AS kind,
                  COALESCE(NULLIF(st.snapshot_value, ''), t.value) AS value,
                  COALESCE(NULLIF(st.snapshot_label, ''), t.label) AS label,
                  t.tags, t.created_at
           FROM scan_targets st LEFT JOIN targets t ON st.target_id = t.id
           WHERE st.scan_id = ? ORDER BY st.target_id""", (scan_id,))]
    return scan


def get_scan_row(scan_id: str) -> dict | None:
    return db.query_one("SELECT * FROM scans WHERE id = ?", (scan_id,))


def load_scan_targets(scan_id: str) -> list[dict]:
    return db.query(
        """SELECT st.target_id AS id, t.project_id,
                  COALESCE(NULLIF(st.snapshot_kind, ''), t.kind) AS kind,
                  COALESCE(NULLIF(st.snapshot_value, ''), t.value) AS value,
                  COALESCE(NULLIF(st.snapshot_label, ''), t.label) AS label,
                  t.tags, t.created_at
           FROM scan_targets st LEFT JOIN targets t ON st.target_id = t.id
           WHERE st.scan_id = ? ORDER BY st.target_id""", (scan_id,))


def progress_payload(scan_id: str) -> dict | None:
    scan = db.query_one("SELECT status, progress, error FROM scans WHERE id = ?", (scan_id,))
    if not scan:
        return None
    steps = db.query("SELECT key, status, tool FROM scan_steps WHERE scan_id = ? ORDER BY ord",
                     (scan_id,))
    counts = severity_counts([scan_id]).get(scan_id) or _severity_dict()
    return {"status": scan["status"], "progress": scan["progress"], "error": scan["error"],
            "steps": [{"key": s["key"], "status": s["status"], "tool": s["tool"]} for s in steps],
            "severity": counts, "findings": sum(counts.values())}


def recover_incomplete() -> None:
    """Requeue interrupted work and submit it after the database is available.

    Completed findings and step summaries remain durable.  A restarted worker
    may repeat a tool, but fingerprint de-duplication keeps the scan idempotent
    and avoids silently losing a partially completed assessment.
    """
    rows = db.query("SELECT id, status FROM scans WHERE status IN ('queued', 'running')")
    resumed = 0
    for row in rows:
        if row["status"] == "running":
            db.update("scans", row["id"], {
                "status": "queued", "error": "resuming after server restart",
                "started_at": None, "finished_at": None,
            })
            db.execute("UPDATE scan_steps SET status = 'pending', started_at = NULL, "
                       "finished_at = NULL, error = 'resuming after server restart' "
                       "WHERE scan_id = ? AND status = 'running'", (row["id"],))
            resumed += 1
        manager.submit(row["id"])
    if rows:
        db.audit("scan.recovered", f"{len(rows)} queued scan(s) resubmitted; {resumed} resumed")


def _step_discovered(summary: Any) -> list:
    if not isinstance(summary, dict):
        return []
    entries = summary.get("discovered_paths")
    return entries if isinstance(entries, list) else []


def discovered_paths(scan_id: str) -> list[dict]:
    """Aggregate `discovered_paths` recorded in step summaries (deduplicated)."""
    items: list[dict] = []
    seen: set[tuple] = set()
    signatures: set[tuple] = set()
    rows = db.query("SELECT summary FROM scan_steps WHERE scan_id = ? ORDER BY ord",
                    (scan_id,))
    for row in rows:
        summary = db.loads(row.get("summary"), {})
        default_host = ""
        if isinstance(summary, dict):
            default_host = str(summary.get("host") or summary.get("target")
                               or summary.get("origin") or "")
        for entry in _step_discovered(summary):
            if isinstance(entry, str):
                entry = {"path": entry}
            if not isinstance(entry, dict):
                continue
            path = str(entry.get("path") or entry.get("url") or "")[:2000]
            if not path:
                continue
            host = str(entry.get("host") or default_host or "")[:300]
            status = entry.get("status")
            length = entry.get("length")
            try:
                length = int(length) if length is not None and str(length).strip() else None
            except (TypeError, ValueError):
                length = None
            item = {
                "host": host, "path": path, "status": status, "length": length,
                "content_type": str(entry.get("content_type") or entry.get("mime")
                                    or entry.get("type") or "")[:160],
                "kind": str(entry.get("kind") or "")[:80],
            }
            signature = (path, str(status), length, item["content_type"], item["kind"])
            key = (host, *signature)
            # A step without host context must not duplicate an entry already
            # recorded for a concrete host; different hosts keep their own row.
            if key in seen or (not host and signature in signatures):
                continue
            seen.add(key)
            signatures.add(signature)
            items.append(item)
    return items


def discovered_paths_count(scan_id: str) -> int:
    """Sum of `discovered_paths` lengths across a scan's step summaries."""
    total = 0
    for row in db.query("SELECT summary FROM scan_steps WHERE scan_id = ?", (scan_id,)):
        total += len(_step_discovered(db.loads(row.get("summary"), {})))
    return total


def expansion_preview(values: list[str]) -> list[dict]:
    from .targets import parse_many
    return [p.to_dict() for p in parse_many(values)]
