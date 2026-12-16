"""SQLite persistence layer for Assay (WAL, per-operation connections)."""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

from . import config

_init_lock = threading.Lock()
_initialized = False
_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, client TEXT DEFAULT '', description TEXT DEFAULT '',
    status TEXT DEFAULT 'active', tags TEXT DEFAULT '[]', created_at TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
    label TEXT DEFAULT '', tags TEXT DEFAULT '[]', created_at TEXT,
    UNIQUE(project_id, value)
);
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, name TEXT, profile TEXT, status TEXT DEFAULT 'queued',
    progress INTEGER DEFAULT 0, enabled_tools TEXT DEFAULT '[]', options TEXT DEFAULT '{}',
    stats TEXT DEFAULT '{}', error TEXT, authorization_note TEXT DEFAULT '',
    authorization_id TEXT DEFAULT '', scan_type TEXT DEFAULT 'vulnerability',
    created_at TEXT, started_at TEXT, finished_at TEXT
);
CREATE TABLE IF NOT EXISTS scan_approvals (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    digest TEXT NOT NULL, approved_at TEXT, actor TEXT
);
CREATE TABLE IF NOT EXISTS scan_targets (
    scan_id TEXT NOT NULL, target_id TEXT NOT NULL,
    snapshot_value TEXT DEFAULT '', snapshot_kind TEXT DEFAULT '', snapshot_label TEXT DEFAULT '',
    PRIMARY KEY (scan_id, target_id)
);
CREATE TABLE IF NOT EXISTS scan_steps (
    id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, key TEXT, name TEXT, phase TEXT, tool TEXT,
    status TEXT DEFAULT 'pending', started_at TEXT, finished_at TEXT, exit_code INTEGER,
    command TEXT DEFAULT '', output_file TEXT DEFAULT '', summary TEXT DEFAULT '{}',
    findings_count INTEGER DEFAULT 0, error TEXT DEFAULT '', ord INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, project_id TEXT NOT NULL, target TEXT DEFAULT '',
    host TEXT DEFAULT '', port INTEGER, service TEXT DEFAULT '', tool TEXT, phase TEXT,
    template_id TEXT DEFAULT '', name TEXT NOT NULL, severity TEXT DEFAULT 'info', cvss REAL,
    cve TEXT DEFAULT '', cwe TEXT DEFAULT '', owasp TEXT DEFAULT '', description TEXT DEFAULT '',
    evidence TEXT DEFAULT '', remediation TEXT DEFAULT '', refs TEXT DEFAULT '[]',
    status TEXT DEFAULT 'open', fingerprint TEXT DEFAULT '', created_at TEXT,
    confidence TEXT DEFAULT 'likely', validation_status TEXT DEFAULT 'observed',
    validation_method TEXT DEFAULT '',
    owner TEXT DEFAULT '', due_date TEXT DEFAULT '', asset_id TEXT DEFAULT '',
    kev INTEGER DEFAULT 0, epss REAL, risk_score REAL, cvss_vector TEXT DEFAULT '',
    fixed_version TEXT DEFAULT '', eol INTEGER DEFAULT 0,
    first_seen TEXT DEFAULT '', last_seen TEXT DEFAULT '',
    scan_count INTEGER DEFAULT 1, is_new INTEGER DEFAULT 1, patch_status TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, format TEXT, path TEXT, size INTEGER,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id TEXT PRIMARY KEY, ts TEXT, actor TEXT DEFAULT 'operator', action TEXT, detail TEXT DEFAULT '',
    scan_id TEXT, project_id TEXT
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, host TEXT NOT NULL, ip TEXT DEFAULT '',
    hostname TEXT DEFAULT '', os_family TEXT DEFAULT '', os_name TEXT DEFAULT '',
    os_version TEXT DEFAULT '', os_accuracy INTEGER DEFAULT 0, owner TEXT DEFAULT '',
    criticality TEXT DEFAULT 'medium', exposure TEXT DEFAULT 'external',
    source TEXT DEFAULT '', tags TEXT DEFAULT '[]', first_seen TEXT, last_seen TEXT,
    created_at TEXT, updated_at TEXT, UNIQUE(project_id, host)
);
CREATE TABLE IF NOT EXISTS asset_services (
    id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, port INTEGER, protocol TEXT DEFAULT 'tcp',
    service TEXT DEFAULT '', service_raw TEXT DEFAULT '', product TEXT DEFAULT '',
    product_key TEXT DEFAULT '', version TEXT DEFAULT '', identity_confidence TEXT DEFAULT 'low',
    banner TEXT DEFAULT '', cpe TEXT DEFAULT '[]', state TEXT DEFAULT 'open',
    first_seen TEXT, last_seen TEXT, UNIQUE(asset_id, port, protocol)
);
CREATE TABLE IF NOT EXISTS inventory_feeds (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    zone TEXT NOT NULL, name TEXT NOT NULL, observed TEXT NOT NULL, digest TEXT NOT NULL,
    complete INTEGER NOT NULL, due TEXT NOT NULL, state TEXT NOT NULL,
    PRIMARY KEY(project_id,zone,name)
);
CREATE TABLE IF NOT EXISTS inventory_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    zone TEXT NOT NULL, name TEXT NOT NULL, host TEXT NOT NULL,
    kind TEXT NOT NULL, detail TEXT NOT NULL, observed TEXT NOT NULL, acknowledged TEXT
);
CREATE INDEX IF NOT EXISTS inventory_events_project ON inventory_events(project_id,id);
CREATE TABLE IF NOT EXISTS inventory_policies (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind TEXT NOT NULL, payload TEXT NOT NULL, digest TEXT NOT NULL,
    PRIMARY KEY(project_id,kind)
);
CREATE TABLE IF NOT EXISTS inventory_history (
    id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, source TEXT NOT NULL, observed TEXT NOT NULL,
    scan_id TEXT, digest TEXT NOT NULL, payload TEXT NOT NULL, UNIQUE(asset_id,scan_id)
);
CREATE INDEX IF NOT EXISTS idx_inventory_history ON inventory_history(asset_id,source,observed DESC);
CREATE INDEX IF NOT EXISTS idx_inventory_scan ON inventory_history(scan_id);
CREATE TRIGGER IF NOT EXISTS purge_asset_history AFTER DELETE ON assets
BEGIN
    DELETE FROM inventory_history WHERE asset_id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS purge_scan_history AFTER DELETE ON scans
BEGIN
    DELETE FROM inventory_history WHERE scan_id=OLD.id;
END;
CREATE TABLE IF NOT EXISTS credentials (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, name TEXT, protocol TEXT DEFAULT 'ssh',
    username TEXT, auth_type TEXT DEFAULT 'password', secret_enc TEXT DEFAULT '',
    passphrase_enc TEXT DEFAULT '', target TEXT DEFAULT '', port INTEGER DEFAULT 22,
    created_by TEXT DEFAULT 'operator', created_at TEXT, updated_at TEXT, last_used_at TEXT
);
CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, name TEXT, profile TEXT DEFAULT 'standard',
    target_ids TEXT DEFAULT '[]', tools TEXT DEFAULT '[]', options TEXT DEFAULT '{}',
    interval_hours INTEGER DEFAULT 24, enabled INTEGER DEFAULT 1,
    last_run_at TEXT, next_run_at TEXT, last_scan_id TEXT,
    created_at TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS intel_cache (key TEXT PRIMARY KEY, fetched_at TEXT, payload TEXT);

-- ---------------------------------------------------------------------------
-- Assessment assurance (engineering prompt 01). Additive: the legacy
-- findings/inventory tables keep working; these records carry the defensible
-- provenance the review workflow needs.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS authorizations (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL,
    purpose TEXT DEFAULT '', approver TEXT DEFAULT '',
    asset_digest TEXT NOT NULL, asset_count INTEGER DEFAULT 0,
    effective_from TEXT, effective_to TEXT, revoked_at TEXT,
    limitations TEXT DEFAULT '', created_at TEXT
);
CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, authorization_id TEXT,
    provider TEXT NOT NULL, external_ref TEXT NOT NULL,
    declared_scope TEXT DEFAULT '[]', outcome TEXT DEFAULT 'received',
    authentication TEXT DEFAULT 'unverified', privilege TEXT DEFAULT 'unknown',
    coverage TEXT DEFAULT '{}', observed_at TEXT, received_at TEXT,
    cancellation_ack INTEGER DEFAULT 0,
    UNIQUE(project_id, provider, external_ref)
);
CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL,
    content_type TEXT DEFAULT '', sha256 TEXT NOT NULL, size INTEGER DEFAULT 0,
    source TEXT DEFAULT '', schema_version TEXT DEFAULT '',
    verification TEXT DEFAULT 'unverified', retention_class TEXT DEFAULT 'standard',
    redacted INTEGER DEFAULT 0, received_at TEXT,
    UNIQUE(assessment_id, sha256)
);
CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY, artifact_id TEXT NOT NULL, asset_id TEXT DEFAULT '',
    component TEXT DEFAULT '', domain TEXT DEFAULT '', fact TEXT DEFAULT '{}',
    units TEXT DEFAULT '', evidence_ref TEXT DEFAULT '', limitations TEXT DEFAULT '[]',
    observed_at TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS evaluations (
    id TEXT PRIMARY KEY, observation_id TEXT NOT NULL,
    policy_digest TEXT DEFAULT '', policy_revision TEXT DEFAULT '',
    engine_version TEXT DEFAULT '', result TEXT NOT NULL,
    rationale TEXT DEFAULT '', reviewer TEXT DEFAULT 'system', decided_at TEXT
);
CREATE TABLE IF NOT EXISTS issues (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, key_version INTEGER DEFAULT 1,
    canonical_key TEXT NOT NULL, title TEXT DEFAULT '', severity TEXT DEFAULT 'info',
    status TEXT DEFAULT 'open', owner TEXT DEFAULT '', due_date TEXT DEFAULT '',
    created_at TEXT, updated_at TEXT,
    UNIQUE(project_id, canonical_key)
);
CREATE TABLE IF NOT EXISTS issue_aliases (
    issue_id TEXT NOT NULL, alias TEXT NOT NULL, source TEXT DEFAULT '',
    first_seen TEXT, PRIMARY KEY(issue_id, alias)
);
CREATE TABLE IF NOT EXISTS content_registry (
    id TEXT PRIMARY KEY, platform TEXT NOT NULL, product TEXT NOT NULL,
    edition TEXT DEFAULT '', release TEXT DEFAULT '', profile TEXT DEFAULT '',
    benchmark TEXT NOT NULL, revision TEXT NOT NULL, title TEXT DEFAULT '',
    checksum TEXT DEFAULT '', license_status TEXT DEFAULT 'unknown',
    source_url TEXT DEFAULT '', reviewer TEXT DEFAULT '', reviewed_at TEXT,
    status TEXT DEFAULT 'draft', notes TEXT DEFAULT '', created_at TEXT,
    UNIQUE(platform, product, release, benchmark, revision, profile)
);
CREATE INDEX IF NOT EXISTS idx_content_registry ON content_registry(product, status);
CREATE TABLE IF NOT EXISTS finding_reviews (
    id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, actor TEXT DEFAULT 'operator',
    decision TEXT NOT NULL, rationale TEXT DEFAULT '', status_before TEXT DEFAULT '',
    status_after TEXT DEFAULT '', created_at TEXT, expires_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_finding_reviews ON finding_reviews(finding_id, created_at);
CREATE TABLE IF NOT EXISTS report_snapshots (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, scope TEXT DEFAULT '{}',
    filters TEXT DEFAULT '{}', template_revision TEXT DEFAULT '',
    evidence_digest TEXT DEFAULT '', audience TEXT DEFAULT 'technical',
    created_at TEXT, path TEXT DEFAULT '', sha256 TEXT DEFAULT '',
    payload TEXT DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_authorizations_project ON authorizations(project_id, effective_to);
CREATE INDEX IF NOT EXISTS idx_assessments_project ON assessments(project_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_artifacts_assessment ON artifacts(assessment_id);
CREATE INDEX IF NOT EXISTS idx_observations_artifact ON observations(artifact_id);
CREATE INDEX IF NOT EXISTS idx_observations_asset ON observations(asset_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_evaluations_observation ON evaluations(observation_id, decided_at);
CREATE INDEX IF NOT EXISTS idx_issues_project ON issues(project_id, status);
CREATE INDEX IF NOT EXISTS idx_snapshots_project ON report_snapshots(project_id, created_at);

-- Evaluations are append-only: a later decision must never rewrite an earlier
-- one (prompt 01 section 4). Deletion stays possible for retention/GDPR.
CREATE TRIGGER IF NOT EXISTS evaluations_no_update
BEFORE UPDATE ON evaluations
BEGIN SELECT RAISE(ABORT, 'evaluations are append-only'); END;


CREATE INDEX IF NOT EXISTS idx_targets_project ON targets(project_id);
CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
CREATE INDEX IF NOT EXISTS idx_steps_scan ON scan_steps(scan_id, ord);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_reports_scan ON reports(scan_id);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS idx_assets_project ON assets(project_id);
CREATE INDEX IF NOT EXISTS idx_asset_services_asset ON asset_services(asset_id);
CREATE INDEX IF NOT EXISTS idx_credentials_project ON credentials(project_id);
CREATE INDEX IF NOT EXISTS idx_schedules_project ON schedules(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_project_status ON findings(project_id, status);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(project_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_scans_project_created ON scans(project_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_schedules_due ON schedules(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_assets_last_seen ON assets(project_id, last_seen);
"""

# v3 lifecycle. Legacy v2 values are normalized on write and on read:
# `accepted` -> `accepted_risk`, `confirmed` -> `triaged`.
LIFECYCLE_STATUSES = ["open", "triaged", "assigned", "accepted_risk", "mitigated",
                      "verified_fixed", "false_positive"]
STATUS_ALIASES = {"accepted": "accepted_risk", "confirmed": "triaged"}


def normalize_status(value: Any, default: str = "open") -> str:
    text = str(value or "").strip().lower()
    text = STATUS_ALIASES.get(text, text)
    return text if text in LIFECYCLE_STATUSES else default


def status_template() -> dict[str, int]:
    return {status: 0 for status in LIFECYCLE_STATUSES}


def parse_flag(value: Any) -> int | None:
    """Parse a 0/1 style query flag; unknown input is ignored (None)."""
    text = str(value or "").strip().lower()
    if text in {"1", "true", "yes", "on", "y"}:
        return 1
    if text in {"0", "false", "no", "off", "n"}:
        return 0
    return None


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def uid(prefix: str = "") -> str:
    token = secrets.token_hex(8)
    return f"{prefix}{token}" if prefix else token


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(config.DB_PATH), timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    # WAL is persistent per database file; only switch when needed so short
    # API reads/writes never wait on a journal-mode lock under bursts.
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        if str(mode or "").lower() != "wal":
            conn.execute("PRAGMA journal_mode=WAL")
    except sqlite3.Error:  # pragma: no cover - defensive
        pass
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    """Yield a thread-local connection.

    Opening/closing SQLite connections for every query causes severe POSIX lock
    contention on macOS under a burst of API reads/writes. One connection per
    worker thread is safe (WAL) and removes that failure mode.
    """
    conn = getattr(_local, "conn", None)
    if conn is None:
        conn = _connect()
        _local.conn = conn
    if getattr(_local, "transaction", False):
        yield conn
        return
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


@contextmanager
def transaction():
    """Join helper calls on this thread in one atomic write transaction."""
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _local.transaction = True
        try:
            yield conn
        finally:
            _local.transaction = False


def init_db() -> None:
    global _initialized
    with _init_lock:
        if _initialized:
            return
        config.ensure_dirs()
        with get_conn() as conn:
            conn.executescript(SCHEMA)
            _migrate(conn)
        _initialized = True


def _migrate(conn: sqlite3.Connection) -> None:
    """Additive migrations for databases created by earlier versions."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
    for column in ("expires_at", "weekdays"):
        if column not in {r[1] for r in conn.execute("PRAGMA table_info(schedules)")}:
            conn.execute(f"ALTER TABLE schedules ADD COLUMN {column} TEXT")
    review_cols = {r[1] for r in conn.execute("PRAGMA table_info(finding_reviews)")}
    if review_cols and "expires_at" not in review_cols:
        conn.execute("ALTER TABLE finding_reviews ADD COLUMN expires_at TEXT DEFAULT ''")
    assessment_cols = {r[1] for r in conn.execute("PRAGMA table_info(assessments)")}
    if assessment_cols and "cancellation_ack" not in assessment_cols:
        conn.execute("ALTER TABLE assessments ADD COLUMN cancellation_ack INTEGER DEFAULT 0")
    snapshot_cols = {r[1] for r in conn.execute("PRAGMA table_info(report_snapshots)")}
    if snapshot_cols and "payload" not in snapshot_cols:
        conn.execute("ALTER TABLE report_snapshots ADD COLUMN payload TEXT DEFAULT '{}'")
    scan_cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
    if "authorization_id" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN authorization_id TEXT DEFAULT ''")
    if "scan_type" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN scan_type TEXT DEFAULT 'vulnerability'")
    if "approval" not in {r[1] for r in conn.execute("PRAGMA table_info(schedules)")}:
        conn.execute("ALTER TABLE schedules ADD COLUMN approval TEXT")
        conn.execute("UPDATE schedules SET enabled=0, next_run_at=NULL")
    scan_target_cols = {r[1] for r in conn.execute("PRAGMA table_info(scan_targets)")}
    for column, ddl in (("snapshot_value", "TEXT DEFAULT ''"),
                        ("snapshot_kind", "TEXT DEFAULT ''"),
                        ("snapshot_label", "TEXT DEFAULT ''")):
        if column not in scan_target_cols:
            conn.execute(f"ALTER TABLE scan_targets ADD COLUMN {column} {ddl}")
    conn.execute("UPDATE scan_targets SET snapshot_value = COALESCE(NULLIF(snapshot_value, ''), "
                 "(SELECT value FROM targets WHERE targets.id = scan_targets.target_id)) "
                 "WHERE snapshot_value IS NULL OR snapshot_value = ''")
    conn.execute("UPDATE scan_targets SET snapshot_kind = COALESCE(NULLIF(snapshot_kind, ''), "
                 "(SELECT kind FROM targets WHERE targets.id = scan_targets.target_id)) "
                 "WHERE snapshot_kind IS NULL OR snapshot_kind = ''")
    conn.execute("UPDATE scan_targets SET snapshot_label = COALESCE(NULLIF(snapshot_label, ''), "
                 "(SELECT label FROM targets WHERE targets.id = scan_targets.target_id)) "
                 "WHERE snapshot_label IS NULL OR snapshot_label = ''")
    if "confidence" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN confidence TEXT DEFAULT 'likely'")
        conn.execute("UPDATE findings SET confidence = 'informational' "
                     "WHERE severity = 'info' AND tool IN ('whatweb', 'nmap', 'ffuf')")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_confidence ON findings(confidence)")

    finding_cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
    for column, ddl in (
        ("owner", "TEXT DEFAULT ''"),
        ("due_date", "TEXT DEFAULT ''"),
        ("asset_id", "TEXT DEFAULT ''"),
        ("kev", "INTEGER DEFAULT 0"),
        ("epss", "REAL"),
        ("risk_score", "REAL"),
        ("cvss_vector", "TEXT DEFAULT ''"),
        ("fixed_version", "TEXT DEFAULT ''"),
        ("eol", "INTEGER DEFAULT 0"),
        ("first_seen", "TEXT DEFAULT ''"),
        ("last_seen", "TEXT DEFAULT ''"),
        ("scan_count", "INTEGER DEFAULT 1"),
        ("is_new", "INTEGER DEFAULT 1"),
        ("patch_status", "TEXT DEFAULT ''"),
        ("ticket_ref", "TEXT DEFAULT ''"),
        ("triage_reason", "TEXT DEFAULT ''"),
        ("acceptance_ref", "TEXT DEFAULT ''"),
        ("acceptance_expires", "TEXT DEFAULT ''"),
        ("acceptance_approved_by", "TEXT DEFAULT ''"),
        ("validation_status", "TEXT DEFAULT 'observed'"),
        ("validation_method", "TEXT DEFAULT ''"),
    ):
        if column not in finding_cols:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {column} {ddl}")
    conn.execute("UPDATE findings SET first_seen = created_at WHERE first_seen IS NULL OR first_seen = ''")
    conn.execute("UPDATE findings SET last_seen = created_at WHERE last_seen IS NULL OR last_seen = ''")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id)")

    service_cols = {r[1] for r in conn.execute("PRAGMA table_info(asset_services)")}
    for column, ddl in (
        ("service_raw", "TEXT DEFAULT ''"),
        ("product_key", "TEXT DEFAULT ''"),
        ("identity_confidence", "TEXT DEFAULT 'low'"),
    ):
        if column not in service_cols:
            conn.execute(f"ALTER TABLE asset_services ADD COLUMN {column} {ddl}")

    project_cols = {r[1] for r in conn.execute("PRAGMA table_info(projects)")}
    for column, ddl in (("owner", "TEXT DEFAULT ''"),
                        ("criticality", "TEXT DEFAULT 'medium'"),
                        ("tenant_id", "TEXT DEFAULT 'default'"),
                        ("exposure", "TEXT DEFAULT 'external'")):
        if column not in project_cols:
            conn.execute(f"ALTER TABLE projects ADD COLUMN {column} {ddl}")


def query(sql: str, params: Iterable[Any] = ()) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(sql, tuple(params)).fetchall()
    return [dict(r) for r in rows]


def query_one(sql: str, params: Iterable[Any] = ()) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(sql, tuple(params)).fetchone()
    return dict(row) if row else None


def execute(sql: str, params: Iterable[Any] = ()) -> int:
    with get_conn() as conn:
        cur = conn.execute(sql, tuple(params))
        return cur.rowcount


def executemany(sql: str, seq: Iterable[Iterable[Any]]) -> None:
    with get_conn() as conn:
        conn.executemany(sql, seq)


def insert(table: str, data: dict) -> dict:
    cols = ", ".join(data.keys())
    marks = ", ".join("?" for _ in data)
    with get_conn() as conn:
        conn.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", tuple(data.values()))
    return data


def update(table: str, row_id: str, data: dict, id_col: str = "id") -> None:
    if not data:
        return
    sets = ", ".join(f"{k} = ?" for k in data)
    with get_conn() as conn:
        conn.execute(f"UPDATE {table} SET {sets} WHERE {id_col} = ?",
                     (*data.values(), row_id))


def audit(action: str, detail: str = "", scan_id: str | None = None,
          project_id: str | None = None, actor: str = "operator") -> None:
    insert("audit", {"id": uid("aud_"), "ts": now(), "actor": actor, "action": action,
                     "detail": detail, "scan_id": scan_id, "project_id": project_id})


def loads(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


# ------------------------------------------------------------------ query helpers

def parse_csv(value: Any) -> list[str]:
    """Split a comma/space separated filter value into unique tokens."""
    if not value:
        return []
    tokens = [token.strip() for token in re.split(r"[,\s]+", str(value)) if token.strip()]
    return list(dict.fromkeys(tokens))


def iso_bound(value: Any, end: bool = False) -> str | None:
    """Normalize an ISO date/datetime bound for lexical comparison with `now()`.

    Date-only values expand to the start (or the inclusive end) of that day so
    `date_to=2026-12-01` includes rows recorded during 2026-12-01. Invalid input
    is ignored instead of breaking the query.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        if len(text) == 10:
            datetime.strptime(text, "%Y-%m-%d")
            return f"{text}T23:59:59.999999" if end else f"{text}T00:00:00"
        datetime.fromisoformat(text)
    except ValueError:
        return None
    return text


def build_where(conditions: list[tuple[str, str, list]], exclude: str | None = None
                ) -> tuple[str, list]:
    """Compose `WHERE` from (key, sql, params) conditions, optionally skipping a key."""
    parts: list[str] = []
    params: list = []
    for key, sql, values in conditions:
        if exclude and key == exclude:
            continue
        parts.append(sql)
        params.extend(values)
    clause = f"WHERE {' AND '.join(parts)}" if parts else ""
    return clause, params
