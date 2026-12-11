"""Threat-intel enrichment: CISA KEV and FIRST EPSS.

Outbound endpoints (the only network calls Assay makes for enrichment):

* KEV  — https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
* EPSS — https://api.first.org/data/v1/epss

KEV is cached on disk (``data/intel/kev.json``) and in the ``intel_cache`` table
with a 24 hour TTL. EPSS is optional, cached per CVE for 24 hours and capped at
:data:`MAX_EPSS_CALLS` requests per enrichment. Every failure is non-fatal: the
caller keeps ``NULL``/previous values instead of guessing. No telemetry.
"""
from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from .. import config, db

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_CACHE_KEY = "kev"
CACHE_TTL_SECONDS = 24 * 3600
EPSS_CACHE_TTL_SECONDS = 24 * 3600
MAX_EPSS_CALLS = 50
EPSS_BATCH = 100
HTTP_TIMEOUT = 20.0
USER_AGENT = "Assay/1.1 (+authorized vulnerability assessment)"

_KEV_LOCK = threading.Lock()
_KEV_CACHE: dict[str, dict] | None = None


# --------------------------------------------------------------------- helpers

def kev_path() -> Path:
    return config.DATA_DIR / "intel" / "kev.json"


def _now_ts() -> float:
    return time.time()


def _iso_to_ts(value: Any) -> float:
    text = str(value or "").strip()
    if not text:
        return 0.0
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _http_get_json(url: str, params: dict | None = None,
                   timeout: float = HTTP_TIMEOUT) -> Any:
    """Small seam so tests can monkeypatch a single function."""
    import httpx

    response = httpx.get(url, params=params, timeout=timeout, follow_redirects=True,
                         headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    response.raise_for_status()
    return response.json()


# ------------------------------------------------------------------------- KEV

def refresh_kev(force: bool = False,
                fetcher: Callable[[str], Any] | None = None) -> dict:
    """Download/refresh the CISA KEV catalogue.

    Returns ``{ok, cves, updated, cached, path, source, reason}``. On failure the
    previous cache (if any) is kept and ``ok`` is False.
    """
    current = status()
    if not force and current["present"] and not current["stale"]:
        return {"ok": True, "cves": current["cves"], "updated": current["updated"],
                "cached": True, "path": current["path"], "source": KEV_URL,
                "reason": None}
    try:
        payload = (fetcher or _http_get_json)(KEV_URL)
        records = parse_kev(payload)
        if not records:
            raise ValueError("KEV feed contained no vulnerabilities")
        stamp = db.now()
        _write_kev_cache(records, stamp)
        _persist_intel_cache(KEV_CACHE_KEY, {
            "cves": sorted(records), "count": len(records), "source": KEV_URL,
            "fetched_at": stamp, "vulnerabilities": list(records.values())})
        with _KEV_LOCK:
            global _KEV_CACHE
            _KEV_CACHE = records
        return {"ok": True, "cves": len(records), "updated": stamp, "cached": False,
                "path": str(kev_path()), "source": KEV_URL, "reason": None}
    except Exception as exc:  # noqa: BLE001 - feed outages must not break scans
        fallback = status()
        return {"ok": False, "cves": fallback.get("cves", 0),
                "updated": fallback.get("updated"), "cached": True,
                "path": str(kev_path()), "source": KEV_URL,
                "reason": f"{type(exc).__name__}: {exc}"[:300]}


def parse_kev(payload: Any) -> dict[str, dict]:
    """Convert the CISA JSON into ``{cve: {name, product, date_added, ...}}``."""
    if not isinstance(payload, dict):
        raise ValueError("unexpected KEV payload")
    records: dict[str, dict] = {}
    for item in payload.get("vulnerabilities") or []:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or "").strip().upper()
        if not cve:
            continue
        records[cve] = {
            "cve": cve,
            "vendor": str(item.get("vendorProject") or "")[:120],
            "product": str(item.get("product") or "")[:160],
            "name": str(item.get("vulnerabilityName") or "")[:300],
            "date_added": str(item.get("dateAdded") or "")[:20],
            "due_date": str(item.get("dueDate") or "")[:20],
            "ransomware": str(item.get("knownRansomwareCampaignUse") or "")[:40],
        }
    return records


def _write_kev_cache(records: dict[str, dict], stamp: str) -> None:
    path = kev_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {"fetched_at": stamp, "source": KEV_URL, "count": len(records),
            "vulnerabilities": list(records.values())}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def _read_kev_cache() -> tuple[dict[str, dict], str]:
    """Return ``(records, fetched_at)`` from the SQLite cache or the JSON file."""
    try:
        db.init_db()
        row = db.query_one("SELECT payload, fetched_at FROM intel_cache WHERE key = ?",
                           (KEV_CACHE_KEY,))
    except Exception:
        row = None
    if row:
        payload = db.loads(row.get("payload"), None)
        if isinstance(payload, dict):
            stored = {}
            for item in payload.get("vulnerabilities") or []:
                if isinstance(item, dict) and item.get("cve"):
                    stored[str(item["cve"]).upper()] = item
            for cve in payload.get("cves") or []:
                if cve:
                    stored.setdefault(str(cve).upper(), {"cve": str(cve).upper()})
            if stored:
                return stored, str(row.get("fetched_at") or "")
    try:
        body = json.loads(kev_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}, ""
    records: dict[str, dict] = {}
    for item in body.get("vulnerabilities") or []:
        if isinstance(item, dict) and item.get("cve"):
            records[str(item["cve"]).upper()] = item
    return records, str(body.get("fetched_at") or "")


def _load_kev() -> dict[str, dict]:
    global _KEV_CACHE
    with _KEV_LOCK:
        if _KEV_CACHE is not None:
            return _KEV_CACHE
        records, _stamp = _read_kev_cache()
        _KEV_CACHE = records
        return _KEV_CACHE


def kev_lookup(cve: Any) -> dict | None:
    """Return the KEV record for a CVE, or ``None`` when it is not known/loaded."""
    key = str(cve or "").strip().upper()
    if not key.startswith("CVE-"):
        return None
    return _load_kev().get(key)


def is_kev(cve: Any) -> bool:
    return kev_lookup(cve) is not None


def status() -> dict:
    """Feed health for ``/api/status``: presence, age and CVE count."""
    records, fetched = _read_kev_cache()
    updated_ts = _iso_to_ts(fetched)
    if not updated_ts:
        try:
            updated_ts = kev_path().stat().st_mtime
            fetched = datetime.fromtimestamp(updated_ts, timezone.utc).isoformat(
                timespec="seconds")
        except OSError:
            updated_ts = 0.0
    present = bool(records)
    stale = (not present) or (_now_ts() - updated_ts) > CACHE_TTL_SECONDS
    summary = {"present": present, "updated": fetched or None, "cves": len(records),
               "stale": bool(stale), "source": KEV_URL, "path": str(kev_path()),
               "ttl_hours": CACHE_TTL_SECONDS // 3600}
    # Nested shape consumed by `/api/status` (feeds.kev.*), flat keys kept for
    # internal callers and backwards compatibility.
    summary["kev"] = {"present": present, "updated": fetched or None,
                      "cves": len(records), "stale": bool(stale)}
    summary["epss"] = {"mode": "on-demand", "cache": _count_epss_cache()}
    return summary


# ------------------------------------------------------------------------- EPSS

def epss_lookup(cves: Iterable[Any]) -> dict[str, dict]:
    """Return ``{cve: {epss, percentile}}``; missing CVEs are simply absent."""
    wanted: list[str] = []
    for cve in cves:
        key = str(cve or "").strip().upper()
        if key.startswith("CVE-") and key not in wanted:
            wanted.append(key)
    if not wanted:
        return {}
    out: dict[str, dict] = {}
    pending: list[str] = []
    for cve in wanted:
        cached = _epss_cache_get(cve)
        if cached is not None:
            out[cve] = cached
        else:
            pending.append(cve)
    calls = 0
    for start in range(0, len(pending), EPSS_BATCH):
        if calls >= MAX_EPSS_CALLS:
            break
        batch = pending[start:start + EPSS_BATCH]
        calls += 1
        try:
            payload = _http_get_json(EPSS_URL, params={"cve": ",".join(batch)},
                                     timeout=15.0)
        except Exception:
            continue
        for item in (payload or {}).get("data") or []:
            if not isinstance(item, dict):
                continue
            cve = str(item.get("cve") or "").strip().upper()
            try:
                score = float(item.get("epss"))
            except (TypeError, ValueError):
                continue
            record = {"epss": max(0.0, min(1.0, score)),
                      "percentile": _float_or_none(item.get("percentile"))}
            out[cve] = record
            _epss_cache_put(cve, record)
    return out


def _epss_cache_get(cve: str) -> dict | None:
    try:
        db.init_db()
        row = db.query_one("SELECT payload, fetched_at FROM intel_cache WHERE key = ?",
                           (f"epss:{cve}",))
    except Exception:
        return None
    if not row:
        return None
    if (_now_ts() - _iso_to_ts(row.get("fetched_at"))) > EPSS_CACHE_TTL_SECONDS:
        return None
    payload = db.loads(row.get("payload"), None)
    return payload if isinstance(payload, dict) else None


def _epss_cache_put(cve: str, record: dict) -> None:
    try:
        db.init_db()
        db.execute("INSERT OR REPLACE INTO intel_cache (key, fetched_at, payload) "
                   "VALUES (?, ?, ?)",
                   (f"epss:{cve}", db.now(), db.dumps(record)))
    except Exception:
        pass


def _persist_intel_cache(key: str, payload: dict) -> bool:
    try:
        db.init_db()
        db.execute("INSERT OR REPLACE INTO intel_cache (key, fetched_at, payload) "
                   "VALUES (?, ?, ?)", (key, db.now(), db.dumps(payload)))
        return True
    except Exception:
        return False


def _float_or_none(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


# -------------------------------------------------------------------- scoring

CRITICALITY_BONUS = {"critical": 7.0, "high": 4.0, "medium": 0.0, "low": -2.0}
EXPOSURE_BONUS = {"external": 4.0, "dmz": 3.0, "partner": 2.0, "internal": 0.0}
CONFIDENCE_BONUS = {"confirmed": 5.0, "likely": 0.0, "informational": -12.0}


def risk_score(cvss: Any, kev: Any = 0, epss: Any = None,
               criticality: str | None = None,
               exposure: str | None = None,
               confidence: str | None = None) -> float | None:
    """Composite 0–100 priority: CVSS, KEV, EPSS, asset context and confidence.

    ``cvss*7 + kev*18 + epss*15 + context + confidence``. No CVSS means no
    invented score. Confidence is a calibration signal, not a substitute for
    evidence: likely findings are not inflated, informational observations are
    discounted, and confirmed evidence receives a small uplift.
    """
    try:
        base = float(cvss)
    except (TypeError, ValueError):
        return None
    base = max(0.0, min(10.0, base))
    score = base * 7.0
    if int(kev or 0):
        score += 18.0
    try:
        probability = float(epss)
    except (TypeError, ValueError):
        probability = None
    if probability is not None:
        score += max(0.0, min(1.0, probability)) * 15.0
    score += CRITICALITY_BONUS.get(str(criticality or "").lower(), 0.0)
    score += EXPOSURE_BONUS.get(str(exposure or "").lower(), 0.0)
    score += CONFIDENCE_BONUS.get(str(confidence or "").lower(), 0.0)
    return round(max(0.0, min(100.0, score)), 2)


def enrich_findings(rows: list[dict]) -> list[dict]:
    """Set ``kev``/``epss``/``risk_score`` on finding dicts (mutates and returns)."""
    if not rows:
        return rows
    feed = status()
    if feed["stale"]:
        # Best effort: never let a feed outage slow a scan finalize beyond one
        # attempt, and only when a usable cache is missing.
        try:
            refresh_kev(force=False)
            feed = status()
        except Exception:
            pass
    known: dict[str, dict] = _load_kev() if feed["present"] else {}
    cves = [str(row.get("cve") or "").strip().upper()
            for row in rows if str(row.get("cve") or "").strip().startswith("CVE-")]
    epss = epss_lookup(cves) if cves else {}
    for row in rows:
        cve = str(row.get("cve") or "").strip().upper()
        record = known.get(cve) if cve else None
        if feed["present"]:
            row["kev"] = 1 if record else 0
        elif "kev" not in row:
            row["kev"] = 0
        probability = epss.get(cve)
        if probability is not None:
            row["epss"] = probability["epss"]
        row["risk_score"] = risk_score(row.get("cvss"), row.get("kev"),
                                       row.get("epss"), row.get("criticality"),
                                       row.get("exposure"), row.get("confidence"))
    return rows


def enrich_scan(scan_id: str) -> dict:
    """Persist KEV/EPSS/risk for one scan's findings. Safe to call repeatedly."""
    result = {"scan_id": scan_id, "updated": 0, "kev": 0, "epss": 0,
              "risk_scored": 0, "errors": []}
    try:
        db.init_db()
        rows = db.query(
            "SELECT f.id, f.cve, f.cvss, f.kev, f.epss, f.risk_score, "
            "f.confidence, a.criticality, a.exposure FROM findings f "
            "LEFT JOIN assets a ON a.id = f.asset_id WHERE f.scan_id = ?",
            (scan_id,))
    except Exception as exc:
        result["errors"].append(f"database: {type(exc).__name__}")
        return result
    if not rows:
        return result
    enriched = enrich_findings([dict(row) for row in rows])
    for row in enriched:
        updates: dict[str, Any] = {}
        if row.get("kev") is not None:
            updates["kev"] = int(row.get("kev") or 0)
            result["kev"] += 1 if updates["kev"] else 0
        if row.get("epss") is not None:
            updates["epss"] = float(row["epss"])
            result["epss"] += 1
        if row.get("risk_score") is not None:
            updates["risk_score"] = float(row["risk_score"])
            result["risk_scored"] += 1
        if not updates:
            continue
        try:
            db.update("findings", row["id"], updates)
            result["updated"] += 1
        except Exception as exc:
            result["errors"].append(f"{row.get('id')}: {type(exc).__name__}")
    return result


def refresh_all(force: bool = False) -> dict:
    """Refresh every feed that can be refreshed from a public endpoint."""
    kev = refresh_kev(force=force)
    return {"kev": kev, "epss": {"mode": "on-demand",
                                 "cached": _count_epss_cache()},
            "time": db.now()}


def _count_epss_cache() -> int:
    try:
        db.init_db()
        row = db.query_one("SELECT COUNT(*) AS n FROM intel_cache "
                           "WHERE key LIKE 'epss:CVE-%'")
        return int((row or {}).get("n") or 0)
    except Exception:
        return 0
