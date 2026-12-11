"""OSV.dev package vulnerability lookup (https://api.osv.dev/v1/query).

Only the package/version pairs that were actually observed are queried; the
API's answer is cached in ``intel_cache`` for seven days so repeated scans do
not hammer the public service. Network failures, HTTP errors and malformed
payloads return an empty result plus a human readable reason — a failed lookup
must never turn into a finding.

Outbound endpoint (documented in README/CONTRACT): ``https://api.osv.dev/v1/query``.
"""
from __future__ import annotations

import json
import math
import re
import threading
import time
from typing import Any

from .. import db

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
CACHE_TTL_SECONDS = 7 * 24 * 3600
MAX_PER_SECOND = 5
MAX_RESULTS = 100
USER_AGENT = "Assay/1.1 (+authorized vulnerability assessment)"

# /etc/os-release ID -> OSV ecosystem. OSV expects a release suffix for
# Ubuntu/Debian/Rocky Linux/Alpine so a version from one release is not matched
# against advisories from another.
_ECOSYSTEMS = {
    "ubuntu": "Ubuntu",
    "debian": "Debian",
    "rocky": "Rocky Linux",
    "rockylinux": "Rocky Linux",
    "almalinux": "AlmaLinux",
    "alpine": "Alpine",
}
# Red Hat/CentOS are intentionally absent: OSV's Red Hat ecosystem expects full
# NEVRA strings and querying it with a bare package version produces noise.

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_LIMITER = threading.Lock()
_LAST_CALL = 0.0


def ecosystem_for(os_id: Any, release: Any = None) -> str:
    """Map an ``/etc/os-release`` ID to an OSV ecosystem (with release suffix)."""
    key = re.sub(r"[^a-z]", "", str(os_id or "").strip().lower())
    base = _ECOSYSTEMS.get(key)
    if not base:
        return ""
    version = str(release or "").strip()
    suffix = ""
    if version:
        # Ubuntu "22.04", Debian "11", Rocky "8.9", Alpine "3.18.4" -> "v3.18".
        match = re.match(r"v?(\d+)(?:\.(\d+))?", version)
        if match:
            if base == "Ubuntu":
                suffix = f"{match.group(1)}.{match.group(2) or '04'}"
            elif base == "Debian":
                suffix = match.group(1)
            elif base == "Rocky Linux" or base == "AlmaLinux":
                suffix = match.group(1)
            elif base == "Alpine":
                suffix = f"v{match.group(1)}.{match.group(2) or '0'}"
    return f"{base}:{suffix}" if suffix else base


def query_package(name: str, version: str, ecosystem: str, *, client: Any = None,
                  timeout: float = 15.0, use_cache: bool = True) -> list[dict]:
    """Normalized OSV vulns for one installed package/version (never raises)."""
    return query_package_detailed(name, version, ecosystem, client=client,
                                  timeout=timeout, use_cache=use_cache)["vulns"]


def query_package_detailed(name: str, version: str, ecosystem: str, *,
                           client: Any = None, timeout: float = 15.0,
                           use_cache: bool = True) -> dict:
    """Like :func:`query_package` but also reports ``reason``/``cached``/``count``."""
    package = str(name or "").strip()
    installed = str(version or "").strip()
    eco = str(ecosystem or "").strip()
    result: dict[str, Any] = {"package": package, "version": installed,
                              "ecosystem": eco, "vulns": [], "reason": None,
                              "cached": False, "count": 0}
    if not package or not installed:
        result["reason"] = "package name and version are required"
        return result
    if not eco:
        result["reason"] = "unsupported OS ecosystem for OSV"
        return result

    cache_key = f"osv:{eco}:{package}:{installed}"
    if use_cache:
        cached = _cache_get(cache_key)
        if cached is not None:
            result.update({"vulns": cached, "cached": True, "count": len(cached)})
            return result

    payload = {"package": {"name": package, "ecosystem": eco}, "version": installed}
    try:
        _throttle()
        response = _post(payload, client=client, timeout=timeout)
        if getattr(response, "status_code", 0) >= 400:
            result["reason"] = f"OSV returned HTTP {response.status_code}"
            return result
        data = response.json()
    except Exception as exc:  # noqa: BLE001 - network failures are non-fatal
        result["reason"] = f"OSV query failed: {type(exc).__name__}"
        return result

    try:
        vulns = normalize_vulns(data.get("vulns") or [], package=package,
                                ecosystem=eco)
    except Exception as exc:  # noqa: BLE001 - never guess on bad payloads
        result["reason"] = f"OSV response could not be parsed: {type(exc).__name__}"
        return result
    result["vulns"] = vulns
    result["count"] = len(vulns)
    if use_cache:
        _cache_put(cache_key, vulns)
    return result


# ------------------------------------------------------------------ transport

def _post(payload: dict, *, client: Any = None, timeout: float = 15.0) -> Any:
    if client is not None:
        return client.post(OSV_QUERY_URL, json=payload, timeout=timeout)
    import httpx

    return httpx.post(OSV_QUERY_URL, json=payload, timeout=timeout,
                      headers={"User-Agent": USER_AGENT, "Accept": "application/json"})


def _throttle() -> None:
    """Keep outbound requests at or below ``MAX_PER_SECOND``."""
    global _LAST_CALL
    interval = 1.0 / max(1, MAX_PER_SECOND)
    with _LIMITER:
        wait = _LAST_CALL + interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _LAST_CALL = time.monotonic()


# ---------------------------------------------------------------------- cache

def _cache_get(key: str) -> list[dict] | None:
    try:
        db.init_db()
        row = db.query_one("SELECT payload, fetched_at FROM intel_cache WHERE key = ?", (key,))
    except Exception:
        return None
    if not row:
        return None
    fetched = _parse_iso(row.get("fetched_at"))
    if fetched is None or (time.time() - fetched) > CACHE_TTL_SECONDS:
        return None
    payload = db.loads(row.get("payload"), None)
    if not isinstance(payload, dict):
        return None
    vulns = payload.get("vulns")
    return vulns if isinstance(vulns, list) else None


def _cache_put(key: str, vulns: list[dict]) -> None:
    try:
        db.init_db()
        db.execute("INSERT OR REPLACE INTO intel_cache (key, fetched_at, payload) "
                   "VALUES (?, ?, ?)",
                   (key, db.now(), db.dumps({"vulns": vulns})))
    except Exception:
        pass


def _parse_iso(value: Any) -> float | None:
    from datetime import datetime, timezone

    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


# ------------------------------------------------------------------- normalize

def normalize_vulns(raw: list[dict], *, package: str = "",
                    ecosystem: str = "") -> list[dict]:
    """Convert raw OSV objects into the finding-friendly shape."""
    out: list[dict] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        if str(item.get("withdrawn") or "").strip():
            continue
        osv_id = str(item.get("id") or "").strip()
        if not osv_id or osv_id in seen:
            continue
        seen.add(osv_id)
        aliases = [str(a) for a in (item.get("aliases") or []) if a]
        cve = _pick_cve(osv_id, aliases)
        cvss, vector, severity = _severity(item)
        fixed = _fixed_version(item, package=package, ecosystem=ecosystem)
        out.append({
            "id": osv_id,
            "cve": cve,
            "aliases": aliases[:10],
            "summary": str(item.get("summary") or "").strip()[:500],
            "details": str(item.get("details") or "").strip()[:3000],
            "severity": severity,
            "cvss": cvss,
            "vector": vector,
            "fixed_version": fixed,
            "ecosystem": ecosystem,
            "package": package,
            "published": str(item.get("published") or "")[:40],
            "modified": str(item.get("modified") or "")[:40],
            "refs": _refs(item),
        })
        if len(out) >= MAX_RESULTS:
            break
    return out


def _refs(item: dict) -> list[str]:
    refs: list[str] = []
    for ref in item.get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            refs.append(str(ref["url"]))
        elif isinstance(ref, str):
            refs.append(ref)
    return refs[:10]


def _pick_cve(osv_id: str, aliases: list[str]) -> str:
    if _CVE_RE.fullmatch(osv_id):
        return osv_id.upper()
    for alias in aliases:
        match = _CVE_RE.search(alias)
        if match:
            return match.group(0).upper()
    return ""


def _severity(item: dict) -> tuple[float | None, str, str]:
    """Return ``(cvss, vector, label)`` from an OSV object."""
    best_score: float | None = None
    best_vector = ""
    for severity in item.get("severity") or []:
        if not isinstance(severity, dict):
            continue
        vector = str(severity.get("score") or "").strip()
        if not vector:
            continue
        score = cvss_base_score(vector)
        if score is not None and (best_score is None or score > best_score):
            best_score, best_vector = score, vector
    database = item.get("database_specific") or {}
    label = str(database.get("severity") or "").strip().lower()
    if best_score is not None:
        return best_score, best_vector, _label(best_score)
    if label in {"critical", "high", "moderate", "medium", "low"}:
        return None, best_vector, _label_from_name(label)
    return None, best_vector, "unknown"


def _label(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _label_from_name(name: str) -> str:
    return {"moderate": "medium"}.get(name, name)


def _fixed_version(item: dict, *, package: str, ecosystem: str) -> str:
    """First ``fixed`` event for the queried package (lowest version wins)."""
    candidates: list[str] = []
    wanted_package = package.strip().lower()
    for affected in item.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        name = str(pkg.get("name") or "").strip().lower()
        if wanted_package and name and name != wanted_package:
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events") or []:
                if isinstance(event, dict) and event.get("fixed"):
                    candidates.append(str(event["fixed"]).strip())
    if not candidates:
        return ""
    return min(candidates, key=_version_sort_key)


def _version_sort_key(value: str) -> tuple:
    tokens = re.split(r"[.\-+~:]", str(value))
    return tuple((0, int(tok)) if tok.isdigit() else (1, tok) for tok in tokens)


# --------------------------------------------------------------- CVSS scoring

_CVSS_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"U": {"N": 0.85, "L": 0.62, "H": 0.27},
           "C": {"N": 0.85, "L": 0.68, "H": 0.5}},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def cvss_base_score(vector: str) -> float | None:
    """Compute a CVSS v3.0/v3.1 base score from a vector string.

    Returns ``None`` for CVSS v2 or unparsable vectors instead of guessing.
    """
    text = str(vector or "").strip()
    match = re.match(r"CVSS:3\.[01]/(.+)$", text, re.I)
    if not match:
        return None
    metrics: dict[str, str] = {}
    for chunk in match.group(1).split("/"):
        if ":" not in chunk:
            return None
        key, value = chunk.split(":", 1)
        metrics[key.strip().upper()] = value.strip().upper()
    try:
        scope = metrics.get("S", "U")
        if scope not in {"U", "C"}:
            return None
        av = _CVSS_WEIGHTS["AV"][metrics["AV"]]
        ac = _CVSS_WEIGHTS["AC"][metrics["AC"]]
        pr = _CVSS_WEIGHTS["PR"][scope][metrics["PR"]]
        ui = _CVSS_WEIGHTS["UI"][metrics["UI"]]
        conf = _CVSS_WEIGHTS["CIA"][metrics["C"]]
        integ = _CVSS_WEIGHTS["CIA"][metrics["I"]]
        avail = _CVSS_WEIGHTS["CIA"][metrics["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - conf) * (1 - integ) * (1 - avail)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "U":
        raw = min(impact + exploitability, 10.0)
    else:
        raw = min(1.08 * (impact + exploitability), 10.0)
    return math.ceil(raw * 10) / 10


def severity_from_score(score: float | None) -> str:
    """CVSS -> Assay severity (>=9 critical, >=7 high, >=4 medium, else low)."""
    if score is None:
        return "medium"
    return _label(float(score))
