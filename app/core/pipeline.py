"""PTES-style scan orchestration.

Phases: pre-engagement (scope) -> discovery -> enumeration -> vulnerability
analysis -> verification/exploitation -> reporting.
"""
from __future__ import annotations

import hashlib
import re
import time
import traceback
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from .. import config, db
from . import delta, runtime
from .evaluation import evaluate_finding
from .scanning import (CONFIDENCES, cancel_event, confidence_counts,
                       discovered_paths_count, load_scan_targets, severity_counts)
from .targets import build_urls, parse_target
from .urlutils import dedupe_urls
from .tools.base import ToolContext, ToolTarget, make_finding, normalize_severity
from .tools.registry import get_tool

PHASE_ORDER = {key: idx for idx, (key, _) in enumerate(config.PHASES)}
PROFILE_TOOL_TIMEOUT = {"quick": 240, "standard": 720, "deep": 1800, "custom": 900}
TOOL_ORDER = {
    "subfinder": 10, "amass": 12, "dnsx": 20, "naabu": 30,
    "nmap": 40, "nmap_vuln": 45, "whatweb": 50, "ffuf": 55,
    "zap": 60, "nuclei": 65, "nikto": 68, "param_fuzz": 70,
    "wapiti": 75, "searchsploit": 80, "sqlmap": 90, "hydra": 100,
}


class StepLogger:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = path.open("a", encoding="utf-8", errors="replace")
        self.size = path.stat().st_size if path.exists() else 0
        self.capped = False

    def write(self, message: str) -> None:
        if self.capped:
            return
        line = f"[{time.strftime('%H:%M:%S')}] {message}\n"
        try:
            self.handle.write(line)
            self.handle.flush()
            self.size += len(line)
            if self.size > 8_000_000:
                self.handle.write("... log truncated ...\n")
                self.capped = True
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.handle.close()
        except Exception:
            pass


def _sha(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:20]


def _fingerprint(finding: dict) -> str:
    if finding.get("fingerprint"):
        return finding["fingerprint"][:120]
    raw = "|".join([
        finding.get("tool", ""), finding.get("name", ""), finding.get("host", ""),
        str(finding.get("port") or ""), finding.get("template_id", ""),
        finding.get("cve", ""),
    ])
    return _sha(raw)


def _load_targets(scan_id: str, max_hosts: int) -> tuple[list[ToolTarget], list[str], int]:
    records = load_scan_targets(scan_id)
    targets: list[ToolTarget] = []
    skipped: list[str] = []
    seen: set[str] = set()
    expanded_count = 0
    for rec in records:
        parsed = parse_target(rec["value"], max_hosts)
        if not parsed.valid:
            skipped.append(f"{rec['value']}: {parsed.error}")
            continue
        if parsed.kind in {"cidr", "range"}:
            for host in parsed.hosts:
                expanded_count += 1
                if host in seen:
                    continue
                if len(targets) >= max_hosts:
                    raise ValueError(f"scope expansion exceeds host limit of {max_hosts}")
                seen.add(host)
                targets.append(ToolTarget(host=host, kind="ip", label=rec.get("label") or ""))
        elif parsed.kind == "url":
            key = parsed.url or parsed.host
            if key in seen:
                continue
            seen.add(key)
            targets.append(ToolTarget(host=parsed.host, kind="url", url=parsed.url,
                                      port=parsed.port, scheme=parsed.scheme,
                                      label=rec.get("label") or ""))
        else:
            if parsed.host in seen:
                continue
            if len(targets) >= max_hosts:
                raise ValueError(f"scope expansion exceeds host limit of {max_hosts}")
            seen.add(parsed.host)
            targets.append(ToolTarget(host=parsed.host, kind=parsed.kind,
                                      label=rec.get("label") or ""))
    if skipped:
        raise ValueError("scope validation failed: " + "; ".join(skipped[:5]))
    return targets, skipped, expanded_count


def _canonical_web_urls(urls: list[str]) -> list[str]:
    """Canonicalize + dedupe shared URLs, keeping only http(s) schemes.

    Collapses `host` and `host:443` (see docs/FALSE-POSITIVE-REVIEW.md) without
    changing target expansion semantics.
    """
    clean: list[str] = []
    for url in urls or []:
        text = str(url or "").strip()
        if not text:
            continue
        try:
            scheme = urlsplit(text).scheme.lower()
        except ValueError:
            continue
        if scheme in {"http", "https"}:
            clean.append(text)
    return dedupe_urls(clean)


def _probe_web_urls(targets: list[ToolTarget], options: dict, logger: StepLogger,
                    should_cancel=None, shared: dict | None = None) -> list[str]:
    """Best-effort liveness probe from the Assay host (not the scan container)."""
    candidates: list[str] = []
    for target in targets:
        if target.url:
            candidates.append(target.url)
        elif target.kind == "domain" and not target.url:
            candidates.extend([f"https://{target.host}/", f"http://{target.host}/"])
    candidates = _canonical_web_urls(candidates)[:200]
    if not candidates:
        return []
    urls: list[str] = []
    discovered: list[dict] = []
    endpoints: list[str] = []
    try:
        import httpx
        headers = {"User-Agent": options.get("user_agent", "Assay/1.0")}
        for raw_header in options.get("extra_headers") or []:
            text = str(raw_header or "")
            if ":" not in text:
                continue
            name, value = text.split(":", 1)
            name = name.strip()
            if name.lower() in {"authorization", "cookie", "x-api-key", "x-auth-token"}:
                headers[name] = value.strip()[:2000]
        with httpx.Client(verify=False, follow_redirects=True, timeout=6.0,
                          headers=headers) as client:
            for url in candidates:
                if should_cancel and should_cancel():
                    logger.write("web probe cancelled")
                    break
                try:
                    resp = client.get(url)
                    final = str(resp.url)
                    urls.append(final)
                    logger.write(f"web probe: {url} -> {resp.status_code} {final}")
                    content_type = resp.headers.get("content-type", "").lower()
                    if "html" in content_type and shared is not None:
                        origin = urlsplit(final)
                        body = resp.text[:256_000]
                        raw_links = re.findall(
                            r"(?:href|src|action)\s*=\s*[\"']([^\"'#]+)", body,
                            flags=re.I)
                        raw_links.extend(re.findall(
                            r"(?:fetch|axios\.(?:get|post|put|delete)|XMLHttpRequest|url\s*:?)\s*"
                            r"(?:\(|=|:)\s*[\"']([^\"']+)", body, flags=re.I))
                        parameter_matches = re.findall(
                            r"(?:<input[^>]+name\s*=\s*[\"']([^\"']+)|"
                            r"[?&]([A-Za-z_][A-Za-z0-9_.-]*)=|"
                            r"(?:params|query|searchParams)\.append\s*\(\s*[\"']"
                            r"([A-Za-z_][A-Za-z0-9_.-]*)",
                            body, flags=re.I)
                        params = shared.setdefault("web_parameters", [])
                        for match in parameter_matches:
                            for value in match:
                                if value and value not in params and len(params) < 300:
                                    params.append(value[:120])
                        for raw in raw_links:
                            candidate = urljoin(final, raw.strip())
                            parsed = urlsplit(candidate)
                            if parsed.scheme not in {"http", "https"}:
                                continue
                            if parsed.hostname != origin.hostname or parsed.port != origin.port:
                                continue
                            canonical = candidate.split("#", 1)[0]
                            if canonical not in endpoints and len(endpoints) < 200:
                                endpoints.append(canonical)
                                discovered.append({
                                    "host": origin.hostname or "", "path": parsed.path or "/",
                                    "url": canonical, "kind": "link-or-form",
                                })
                        # API documentation and GraphQL discovery is GET-only and
                        # bounded. Never submit queries or mutate application state.
                        if (origin.path or "/") in {"", "/"} and len(endpoints) < 200:
                            common_api_paths = (
                                "/openapi.json", "/swagger.json", "/api-docs",
                                "/v3/api-docs", "/graphql",
                            )
                            for api_path in common_api_paths:
                                api_url = urljoin(final, api_path)
                                try:
                                    api_resp = client.get(api_url)
                                except Exception:
                                    continue
                                if api_resp.status_code >= 400:
                                    continue
                                api_record = {"url": api_url, "status": api_resp.status_code,
                                              "kind": "api-candidate", "paths": []}
                                try:
                                    document = api_resp.json()
                                except (ValueError, TypeError):
                                    document = None
                                if isinstance(document, dict) and isinstance(document.get("paths"), dict):
                                    for path in list(document["paths"])[:300]:
                                        if not str(path).startswith("/"):
                                            continue
                                        endpoint = urljoin(api_url, str(path))
                                        if endpoint not in endpoints and len(endpoints) < 400:
                                            endpoints.append(endpoint)
                                        api_record["paths"].append(str(path)[:500])
                                if api_url not in endpoints and len(endpoints) < 400:
                                    endpoints.append(api_url)
                                shared.setdefault("api_specs", []).append(api_record)
                except Exception as exc:
                    logger.write(f"web probe: {url} unreachable ({type(exc).__name__})")
    except ImportError:  # pragma: no cover
        logger.write("httpx not installed; skipping active web probe")
        urls = candidates[:50]
    except Exception as exc:  # pragma: no cover
        logger.write(f"web probe failed: {exc}")
    if not urls:
        for target in targets:
            if target.kind == "domain":
                urls.extend([f"https://{target.host}/", f"http://{target.host}/"])
    if shared is not None:
        shared_urls = shared.setdefault("urls", [])
        if isinstance(shared_urls, list):
            for endpoint in endpoints:
                if endpoint not in shared_urls:
                    shared_urls.append(endpoint)
        shared["web_endpoints"] = discovered[:200]
        shared.setdefault("api_endpoints", [])
        for endpoint in endpoints:
            if any(token in endpoint.lower() for token in ("openapi", "swagger", "api-docs",
                                                            "graphql", "/api/")):
                if endpoint not in shared["api_endpoints"]:
                    shared["api_endpoints"].append(endpoint)
    return _canonical_web_urls(urls + endpoints)


def _propagate_discoveries(targets: list[ToolTarget], shared: dict,
                           max_hosts: int, logger: StepLogger) -> list[ToolTarget]:
    """Extend the immutable stage snapshot with validated discovery results.

    Passive tools are not trusted merely because they produced output. A
    subdomain must belong to an in-scope DNS suffix and every resolved address
    is parsed through the same blocked-address policy as user supplied targets.
    """
    existing = {t.host.lower() for t in targets}
    roots = {t.host.lower().rstrip(".") for t in targets if t.kind == "domain"}
    added: list[ToolTarget] = []
    for value in shared.get("subdomains") or []:
        host = str(value or "").strip().lower().rstrip(".")
        if not host or host in existing or not any(host == root or host.endswith("." + root)
                                                  for root in roots):
            continue
        parsed = parse_target(host, max_hosts=1)
        if parsed.valid:
            added.append(ToolTarget(host=host, kind="domain"))
            existing.add(host)
    for item in shared.get("resolved_hosts") or []:
        if not isinstance(item, dict):
            continue
        alias = str(item.get("host") or "").strip().lower().rstrip(".")
        if roots and alias and not any(alias == root or alias.endswith("." + root) for root in roots):
            continue
        addresses = []
        for key in ("a", "aaaa"):
            values = item.get(key) or []
            addresses.extend(values if isinstance(values, list) else [values])
        for address in addresses:
            parsed = parse_target(str(address), max_hosts=1)
            if parsed.valid and parsed.host not in existing:
                added.append(ToolTarget(host=parsed.host, kind="ip", label=alias))
                existing.add(parsed.host)
    if added:
        logger.write(f"validated discovery propagation: {len(added)} new asset(s)")
    return (targets + added)[:max_hosts]


def _nmap_port_seed(shared: dict) -> str:
    ports = sorted({int(s.get("port")) for s in shared.get("services") or []
                    if isinstance(s, dict) and str(s.get("port") or "").isdigit()
                    and 1 <= int(s.get("port")) <= 65535})
    return ",".join(str(port) for port in ports)


def _prepare_steps(scan_id: str, tools: list[str]) -> list[dict]:
    order = sorted(tools, key=lambda t: (PHASE_ORDER.get(
        (get_tool(t).phase if get_tool(t) else "vulnerability-analysis"), 9),
        TOOL_ORDER.get(t, 500), t))
    steps = [{
        "id": db.uid("stp_"), "scan_id": scan_id, "key": "scope", "phase": "pre-engagement",
        "tool": "assay", "name": "Scope validation & target expansion", "ord": 0,
        "status": "pending", "summary": db.dumps({}),
    }]
    for idx, tool_name in enumerate(order, start=1):
        tool = get_tool(tool_name)
        steps.append({
            "id": db.uid("stp_"), "scan_id": scan_id, "key": tool_name,
            "phase": tool.phase if tool else "vulnerability-analysis", "tool": tool_name,
            "name": tool.label if tool else tool_name, "ord": idx,
            "status": "pending", "summary": db.dumps({}),
        })
    steps.append({
        "id": db.uid("stp_"), "scan_id": scan_id, "key": "report", "phase": "reporting",
        "tool": "assay", "name": "Generate HTML & CSV reports", "ord": len(steps),
        "status": "pending", "summary": db.dumps({}),
    })
    for step in steps:
        db.insert("scan_steps", {
            **step, "started_at": None, "finished_at": None, "exit_code": None,
            "command": "", "output_file": "", "findings_count": 0, "error": "",
        })
    return steps


def _persist_findings(scan_id: str, project_id: str, findings: list[dict],
                      existing: set[str], logger: StepLogger,
                      history: dict | None = None) -> int:
    """Persist normalized findings, carrying v3 lifecycle/risk columns.

    ``history`` maps fingerprint -> {first_seen, scan_count} from the previous
    completed scan of the project and drives is_new/scan_count/first_seen.
    """
    inserted = 0
    now = db.now()
    history = history if history is not None else {}
    try:
        from .finding_content import enrich_finding
    except Exception:
        enrich_finding = None
    for raw in findings or []:
        try:
            finding = dict(raw)
            try:
                from .classification import classify
                finding = classify(finding)
            except Exception:
                pass
            if enrich_finding is not None:
                finding = enrich_finding(finding)
            finding["severity"] = normalize_severity(finding.get("severity"))
            tool_name = str(finding.get("tool") or "").lower()
            if not finding.get("validation_status") or (
                    finding.get("validation_status") == "observed" and tool_name in {
                        "ffuf", "sqlmap", "ssh_inventory", "nmap", "nmap_vuln", "nuclei",
                        "searchsploit", "zap", "nikto"}):
                finding["validation_status"] = (
                    "validated" if tool_name in {"ffuf", "sqlmap", "ssh_inventory"}
                    else "correlated" if tool_name in {"nmap", "nmap_vuln", "nuclei",
                                                       "searchsploit", "zap", "nikto"}
                    else "observed"
                )
                finding["validation_method"] = {
                    "ffuf": "HTTP response body and baseline comparison",
                    "sqlmap": "sqlmap confirmation output",
                    "ssh_inventory": "authenticated read-only package inventory",
                    "nmap": "Nmap version/NSE observation",
                    "nmap_vuln": "Nmap NSE vulnerability correlation",
                    "nuclei": "Nuclei matcher and extracted evidence",
                    "zap": "OWASP ZAP alert evidence",
                    "nikto": "Nikto response observation",
                    "searchsploit": "ExploitDB correlation only",
                }.get(tool_name, "")
            evaluated = evaluate_finding(finding)
            # Preserve an upstream intel score; otherwise persist the
            # explainable evidence-based evaluation score.
            if finding.get("risk_score") in (None, ""):
                finding["risk_score"] = evaluated["risk_score"]
            fingerprint = _fingerprint(finding)
            if fingerprint in existing:
                continue
            existing.add(fingerprint)
            host = (finding.get("host") or finding.get("target") or "")[:300]
            previous = history.get(fingerprint) or {}
            if previous:
                is_new = 0
                scan_count = int(previous.get("scan_count") or 0) + 1
                first_seen = previous.get("first_seen") or now
            else:
                is_new = 1
                scan_count = 1
                first_seen = now
            history[fingerprint] = {"first_seen": first_seen, "scan_count": scan_count}
            row = {
                "id": db.uid("fnd_"), "scan_id": scan_id, "project_id": project_id,
                "target": (finding.get("target") or host)[:300], "host": host,
                "port": int(finding["port"]) if str(finding.get("port") or "").isdigit() else None,
                "service": (finding.get("service") or "")[:120], "tool": finding.get("tool") or "",
                "phase": finding.get("phase") or "", "template_id": (finding.get("template_id") or "")[:160],
                "name": (finding.get("name") or "Unnamed finding")[:300],
                "severity": finding["severity"],
                "cvss": _float_or_none(finding.get("cvss")),
                "cve": (finding.get("cve") or "")[:120], "cwe": (finding.get("cwe") or "")[:120],
                "owasp": (finding.get("owasp") or "")[:120],
                "description": (finding.get("description") or "")[:8000],
                "evidence": (finding.get("evidence") or "")[:8000],
                "remediation": (finding.get("remediation") or "")[:4000],
                "refs": db.dumps(finding.get("refs") or []), "status": "open",
                "fingerprint": fingerprint, "confidence": finding.get("confidence") or "likely",
                "validation_status": str(finding.get("validation_status") or "observed")[:30],
                "validation_method": str(finding.get("validation_method") or "")[:160],
                "created_at": now,
                # ---- v3 columns supplied by nmap / ssh_inventory / assets ----
                "asset_id": str(finding.get("asset_id") or "")[:80],
                "cvss_vector": str(finding.get("cvss_vector") or "")[:200],
                "fixed_version": str(finding.get("fixed_version") or "")[:160],
                "patch_status": str(finding.get("patch_status") or "")[:80],
                "eol": 1 if finding.get("eol") else 0,
                "kev": 1 if finding.get("kev") else 0,
                "epss": _bounded(finding.get("epss"), 0.0, 1.0),
                "risk_score": _bounded(finding.get("risk_score"), 0.0, 100.0),
                "first_seen": first_seen, "last_seen": now,
                "scan_count": scan_count, "is_new": is_new,
            }
            db.insert("findings", row)
            inserted += 1
        except Exception as exc:  # pragma: no cover - defensive
            logger.write(f"failed to persist finding: {exc}")
    return inserted


def _bounded(value, low: float, high: float) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return max(low, min(high, number))


def _float_or_none(value) -> float | None:
    try:
        num = float(value)
        return max(0.0, min(10.0, num))
    except (TypeError, ValueError):
        return None


def _existing_fingerprints(scan_id: str) -> set[str]:
    rows = db.query("SELECT fingerprint FROM findings WHERE scan_id = ?", (scan_id,))
    return {r["fingerprint"] for r in rows if r["fingerprint"]}


def _step_summaries(scan_id: str) -> list[dict]:
    summaries: list[dict] = []
    for row in db.query("SELECT summary FROM scan_steps WHERE scan_id = ? ORDER BY ord",
                        (scan_id,)):
        summary = db.loads(row.get("summary"), {})
        if isinstance(summary, dict) and summary:
            summaries.append(summary)
    return summaries


def _restore_shared_from_summaries(shared: dict, summaries: list[dict], logger: StepLogger) -> None:
    """Restore bounded discovery context after a worker/process restart."""
    services = shared.setdefault("services", [])
    assets = shared.setdefault("assets", [])
    urls = shared.setdefault("urls", [])
    endpoints = shared.setdefault("web_endpoints", [])
    api_endpoints = shared.setdefault("api_endpoints", [])
    api_specs = shared.setdefault("api_specs", [])
    seen_services = {(str(row.get("host")), int(row.get("port") or 0),
                      str(row.get("protocol") or "tcp"))
                     for row in services if isinstance(row, dict)}
    seen_assets = {str(row.get("host") or row.get("ip") or "").lower()
                   for row in assets if isinstance(row, dict)}
    restored_services = restored_assets = 0
    for summary in summaries:
        if not isinstance(summary, dict):
            continue
        for row in summary.get("ports") or []:
            if not isinstance(row, dict) or not row.get("host") or not row.get("port"):
                continue
            try:
                port = int(row["port"])
            except (TypeError, ValueError):
                continue
            key = (str(row["host"]), port, str(row.get("protocol") or "tcp"))
            if key in seen_services:
                continue
            services.append({**row, "port": port})
            seen_services.add(key)
            restored_services += 1
        for row in summary.get("assets") or []:
            if not isinstance(row, dict):
                continue
            key = str(row.get("host") or row.get("ip") or "").lower()
            if not key or key in seen_assets:
                continue
            assets.append(row)
            seen_assets.add(key)
            restored_assets += 1
        for row in summary.get("web_endpoints") or []:
            if not isinstance(row, dict):
                continue
            url = str(row.get("url") or "").strip()
            if not url:
                continue
            if url not in urls and len(urls) < 400:
                urls.append(url)
            if not any(isinstance(item, dict) and item.get("url") == url
                       for item in endpoints) and len(endpoints) < 200:
                endpoints.append(row)
        for row in summary.get("api_specs") or []:
            if isinstance(row, dict) and row.get("url") not in api_specs:
                api_specs.append(row)
        for url in summary.get("api_endpoints") or []:
            if isinstance(url, str) and url not in api_endpoints:
                api_endpoints.append(url)
    if restored_services or restored_assets:
        logger.write(f"restored durable discovery context: {restored_assets} asset(s), "
                     f"{restored_services} service(s)")


def _observed_asset_hosts(scan_id: str, shared: dict,
                          summaries: list[dict]) -> set[str]:
    """Distinct hosts observed by the scan (tool summaries, services, findings)."""
    hosts: set[str] = set()
    for record in shared.get("assets") or []:
        if isinstance(record, dict) and (record.get("host") or record.get("ip")):
            hosts.add(str(record.get("host") or record.get("ip")).strip().lower())
    for summary in summaries:
        for record in summary.get("assets") or []:
            if isinstance(record, dict) and record.get("host"):
                hosts.add(str(record["host"]).strip().lower())
        for key in ("hosts", "targets"):
            values = summary.get(key)
            if isinstance(values, (list, tuple)):
                for value in values:
                    if isinstance(value, str) and value.strip():
                        hosts.add(value.strip().lower())
    for service in shared.get("services") or []:
        if isinstance(service, dict) and service.get("host"):
            hosts.add(str(service["host"]).strip().lower())
    for row in db.query("SELECT DISTINCT host FROM findings WHERE scan_id = ?", (scan_id,)):
        if row.get("host"):
            hosts.add(str(row["host"]).strip().lower())
    hosts.discard("")
    return hosts


def _run_integrations(scan_id: str, project_id: str, shared: dict,
                      summaries: list[dict], logger: StepLogger) -> dict:
    """Asset inventory ingest + intel enrichment, both optional and non-fatal.

    ``app.core.assets`` and ``app.core.intel`` are owned by the infra agent and
    may be absent (ImportError) or broken; a scan must still finish.
    """
    result: dict = {"assets": None, "intel": None, "errors": []}
    try:
        from .assets import ingest_scan_assets
    except ImportError:
        logger.write("assets module not installed; skipping inventory ingest")
    else:
        try:
            result["assets"] = ingest_scan_assets(project_id, scan_id, shared, summaries)
            logger.write("asset inventory ingested")
        except Exception as exc:  # noqa: BLE001 - integrations must not fail scans
            result["errors"].append(f"assets: {exc}")
            logger.write(f"asset ingest failed: {exc}")
    try:
        from .intel import enrich_scan
    except ImportError:
        logger.write("intel module not installed; skipping KEV/EPSS enrichment")
    else:
        try:
            result["intel"] = enrich_scan(scan_id)
            logger.write("intel enrichment completed")
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(f"intel: {exc}")
            logger.write(f"intel enrichment failed: {exc}")
    return result


def _update_progress(scan_id: str, steps: list[dict]) -> None:
    done = sum(1 for s in steps if s["status"] in
               {"completed", "partial", "failed", "skipped", "cancelled"})
    total = max(1, len(steps))
    progress = int(min(99, round(done / total * 100)))
    db.update("scans", scan_id, {"progress": progress})


def execute_scan(scan_id: str) -> None:
    scan = db.query_one("SELECT * FROM scans WHERE id = ?", (scan_id,))
    if not scan:
        return
    project = db.query_one("SELECT * FROM projects WHERE id = ?", (scan["project_id"],))
    if not project:
        db.update("scans", scan_id, {"status": "failed", "error": "project removed",
                                     "finished_at": db.now(), "progress": 100})
        return
    tools = db.loads(scan.get("enabled_tools"), [])
    options = db.loads(scan.get("options"), {})
    workroot = config.SCANS_DIR / scan_id
    workroot.mkdir(parents=True, exist_ok=True)
    existing = _existing_fingerprints(scan_id)
    history = delta.persist_history(scan["project_id"], scan_id)["fingerprints"]
    steps = [dict(s) for s in db.query(
        "SELECT * FROM scan_steps WHERE scan_id = ? ORDER BY ord", (scan_id,))]
    if not steps:
        steps = _prepare_steps(scan_id, tools)
        steps = [dict(s) for s in db.query(
            "SELECT * FROM scan_steps WHERE scan_id = ? ORDER BY ord", (scan_id,))]

    executor = runtime.get_executor()
    started = time.monotonic()
    deadline = started + int(options.get("scan_timeout", config.SCAN_TIMEOUT))
    shared: dict = {"urls": [], "services": [], "technologies": [], "subdomains": [],
                    "resolved_hosts": [], "web_endpoints": [], "web_parameters": [],
                    "api_endpoints": [],
                    "api_specs": []}
    targets: list[ToolTarget] = []
    cancel = cancel_event(scan_id)

    # Claim the queued state atomically. Cancellation can race with executor
    # dequeue; a cancelled scan must never be resurrected as running.
    claimed = db.execute(
        "UPDATE scans SET status = 'running', started_at = ?, progress = 1, error = NULL "
        "WHERE id = ? AND status = 'queued'", (db.now(), scan_id))
    if not claimed:
        return
    db.audit("scan.started", f"tools={','.join(tools)}", scan_id=scan_id,
             project_id=scan["project_id"])

    # Credentialed SSH: decrypt only for in-process tool injection. The secret
    # stays in `options["_credential"]` (never persisted, logged or returned).
    credential_id = str(options.get("credential_id") or "").strip()
    credential_error = ""
    if credential_id:
        try:
            from .credentials import get_scan_credential, mark_used

            options["_credential"] = get_scan_credential(scan["project_id"], credential_id)
            options["credential_id"] = credential_id
            mark_used(credential_id, project_id=scan["project_id"], scan_id=scan_id)
            db.audit("scan.credential_bound", f"credential_id={credential_id}",
                     scan_id=scan_id, project_id=scan["project_id"])
        except Exception as exc:  # CredentialError or storage failure
            options.pop("_credential", None)
            credential_error = f"{type(exc).__name__}: {exc}"[:300]
            db.audit("scan.credential_failed",
                     f"credential_id={credential_id} error={credential_error[:200]}",
                     scan_id=scan_id, project_id=scan["project_id"])

    tools_run = 0
    tools_failed = 0
    tools_partial = 0
    tools_skipped = 0
    credential_skips = 0
    cancelled = False
    integration_result: dict = {}

    def finish_step(step: dict, status: str, *, summary: dict | None = None,
                    error: str = "", findings: int = 0, command: str = "",
                    log: StepLogger | None = None) -> None:
        step["status"] = status
        db.update("scan_steps", step["id"], {
            "status": status, "finished_at": db.now(),
            "summary": db.dumps(summary or {}), "error": error[:2000],
            "findings_count": findings, "command": command[:2000],
            "output_file": str(log.path) if log else step.get("output_file") or "",
        })
        if log:
            log.close()
        _update_progress(scan_id, steps)

    try:
        # ------------------------------------------------------------ scope step
        scope_step = steps[0]
        scope_log = StepLogger(workroot / "00-scope.log")
        db.update("scan_steps", scope_step["id"], {"status": "running", "started_at": db.now(),
                                                   "output_file": str(scope_log.path)})
        max_hosts = int(options.get("max_hosts", config.MAX_HOSTS))
        targets, skipped_targets, expanded = _load_targets(scan_id, max_hosts)
        scope_log.write(f"loaded {len(load_scan_targets(scan_id))} target spec(s), "
                        f"expanded to {len(targets)} scannable host(s)")
        for item in skipped_targets:
            scope_log.write(f"skipped target: {item}")
        if not targets:
            finish_step(scope_step, "failed", error="no valid targets after expansion",
                        log=scope_log)
            raise RuntimeError("no valid targets after expansion")
        shared["urls"] = _probe_web_urls(targets, options, scope_log, cancel.is_set, shared)
        if shared["urls"]:
            scope_log.write(f"live web endpoints: {len(shared['urls'])}")
        summary = {"target_specs": len(load_scan_targets(scan_id)), "hosts": len(targets),
                   "expanded": expanded, "web_urls": len(shared["urls"]),
                   "web_endpoints": (shared.get("web_endpoints") or [])[:200],
                   "web_endpoint_count": len(shared.get("web_endpoints") or []),
                   "api_endpoints": (shared.get("api_endpoints") or [])[:200],
                   "api_specs": (shared.get("api_specs") or [])[:50],
                   "web_parameter_count": len(shared.get("web_parameters") or []),
                   "skipped": skipped_targets}
        # Canonicalize once more before tools consume the shared URL list.
        shared["urls"] = _canonical_web_urls(shared.get("urls") or [])
        scope_log.write(f"canonical web endpoints: {len(shared['urls'])}")
        # A restarted worker keeps completed step summaries but loses its
        # in-memory shared context. Rehydrate it before later tools run.
        _restore_shared_from_summaries(shared, _step_summaries(scan_id), scope_log)
        finish_step(scope_step, "completed", summary=summary, log=scope_log)

        # ------------------------------------------------------------ tool steps
        for step in steps[1:-1]:
            if cancel.is_set():
                cancelled = True
                finish_step(step, "skipped", error="cancelled")
                continue
            if time.monotonic() > deadline:
                finish_step(step, "skipped", error="scan time budget exhausted")
                tools_skipped += 1
                continue
            tool = get_tool(step["tool"])
            tool_log = StepLogger(workroot / f"{step['ord']:02d}-{step['tool']}.log")
            if tool is None:
                finish_step(step, "skipped", error="adapter not found", log=tool_log)
                tools_skipped += 1
                continue
            if step["tool"] == "ssh_inventory" and credential_id and "_credential" not in options:
                tool_log.write(f"credential unavailable: {credential_error}")
                finish_step(step, "skipped",
                            error=f"credential unavailable: {credential_error}"[:500],
                            summary={"available": True, "credential_error": credential_error},
                            log=tool_log)
                tools_skipped += 1
                credential_skips += 1
                continue
            ok, detail = tool.preflight(executor)
            if not ok:
                finish_step(step, "skipped", error=f"tool unavailable: {detail}",
                            summary={"available": False, "backend": detail}, log=tool_log)
                tool_log.write(f"preflight failed: {detail}")
                tools_skipped += 1
                continue

            db.update("scan_steps", step["id"], {"status": "running", "started_at": db.now(),
                                                 "output_file": str(tool_log.path)})
            tool_log.write(f"tool={tool.name} backend={detail} targets={len(targets)}")
            merged_options = {**tool.default_options, **options}
            if step["tool"] in {"nmap", "nmap_vuln"}:
                discovered_ports = _nmap_port_seed(shared)
                if discovered_ports:
                    configured = str(merged_options.get("nmap_ports") or
                                     merged_options.get("ports") or "")
                    merged_options["nmap_ports"] = ",".join(
                        part for part in (configured, discovered_ports) if part)
            profile_cap = PROFILE_TOOL_TIMEOUT.get(scan.get("profile") or "custom", 900)
            try:
                merged_options["tool_timeout"] = min(
                    profile_cap, int(merged_options.get("tool_timeout") or profile_cap))
            except (TypeError, ValueError):
                merged_options["tool_timeout"] = profile_cap
            ctx = ToolContext(
                scan_id=scan_id, project_id=scan["project_id"], tool=tool.name,
                binary=tool.binary, executor=executor, targets=targets,
                workdir=workroot / f"{step['ord']:02d}-{tool.name}",
                remote_dir=f"{executor.remote_tmp(scan_id)}/{tool.name}",
                options=merged_options, profile=scan.get("profile") or "standard",
                shared=shared, _log=lambda line: tool_log.write(line),
                _cancel=cancel.is_set,
            )
            ctx.workdir.mkdir(parents=True, exist_ok=True)
            tool_started = time.monotonic()
            try:
                outcome = tool.run(ctx)
                duration = round(time.monotonic() - tool_started, 2)
                inserted = _persist_findings(scan_id, scan["project_id"], outcome.findings,
                                             existing, tool_log, history)
                summary = {**(outcome.summary or {}), "findings": inserted,
                           "findings_raw": len(outcome.findings or []), "duration_s": duration,
                           "backend": detail, "targets": len(targets)}
                targets = _propagate_discoveries(targets, shared, max_hosts, tool_log)
                command = " ; ".join(ctx.command_log[-4:]) if ctx.command_log else ""
                outcome_status = outcome.status or ("completed" if outcome.ok else "failed")
                if outcome_status not in {"completed", "partial", "failed", "skipped", "cancelled"}:
                    outcome_status = "failed"
                if outcome_status == "cancelled":
                    cancelled = True
                if outcome_status in {"completed", "partial"}:
                    tool_log.write(f"{outcome_status} in {duration}s with {inserted} new finding(s)")
                    finish_step(step, outcome_status, summary=summary, findings=inserted,
                                command=command, log=tool_log)
                    tools_run += 1
                    if outcome_status == "partial":
                        tools_partial += 1
                else:
                    tool_log.write(f"{outcome_status}: {outcome.error}")
                    finish_step(step, outcome_status, summary=summary,
                                error=outcome.error or "tool reported failure",
                                findings=inserted, command=command, log=tool_log)
                    if outcome_status == "failed":
                        tools_failed += 1
                    else:
                        tools_skipped += 1
            except Exception as exc:
                duration = round(time.monotonic() - tool_started, 2)
                tool_log.write(f"exception: {exc}\n{traceback.format_exc()[:4000]}")
                finish_step(step, "failed", error=str(exc), summary={"duration_s": duration},
                            command=" ; ".join(ctx.command_log[-4:]), log=tool_log)
                tools_failed += 1

        # Cancellation is cooperative inside tools, but orchestration must also
        # stop between phases. Do not perform enrichment or report generation
        # after the operator has requested cancellation.
        if cancel.is_set():
            cancelled = True
            for pending in steps[1:]:
                if pending.get("status") in {"pending", "running"}:
                    finish_step(pending, "skipped", error="cancelled")
            return

        # ----------------------------------------------- inventory + intel step
        # Ingest assets and enrich findings after every tool persisted results and
        # before reports are built, so reports include OS/services/KEV/EPSS.
        integration_log = StepLogger(workroot / "98-integrations.log")
        integration_log.write("asset inventory + intel enrichment")
        integration_result = _run_integrations(scan_id, scan["project_id"], shared,
                                               _step_summaries(scan_id), integration_log)
        integration_log.close()

        # ----------------------------------------------------------- report step
        report_step = steps[-1]
        if cancel.is_set():
            cancelled = True
            finish_step(report_step, "skipped", error="cancelled")
            return
        report_log = StepLogger(workroot / "99-report.log")
        db.update("scan_steps", report_step["id"], {"status": "running", "started_at": db.now(),
                                                    "output_file": str(report_log.path)})
        report_summary: dict = {}
        report_error = ""
        produced: list[str] = []
        try:
            from .reports import generate_report
            for fmt in ("html", "csv"):
                try:
                    record = generate_report(scan_id, fmt)
                    produced.append(record.get("format", fmt))
                    report_log.write(f"generated {fmt}: {record.get('path')}")
                except Exception as exc:
                    report_log.write(f"{fmt} report failed: {exc}")
                    report_error = f"{fmt}: {exc}"
        except Exception as exc:  # pragma: no cover
            report_error = f"report engine unavailable: {exc}"
            report_log.write(report_error)
        report_summary = {"formats": produced, "count": len(produced)}
        finish_step(report_step, "completed" if produced else "failed",
                    summary=report_summary, error=report_error if not produced else "",
                    log=report_log)

    except Exception as exc:
        db.update("scans", scan_id, {"error": str(exc)[:2000]})
        for step in steps:
            if step.get("status") in {"pending", "running"}:
                try:
                    db.update("scan_steps", step["id"], {
                        "status": "skipped", "error": f"aborted: {exc}"[:1000],
                        "finished_at": db.now()})
                except Exception:
                    pass
    finally:
        # ------------------------------------------------------------- finalize
        counts = severity_counts([scan_id]).get(scan_id) or {s: 0 for s in config.SEVERITIES}
        total_findings = sum(counts.values())
        duration = round(time.monotonic() - started, 1)
        if cancelled or cancel.is_set():
            status = "cancelled"
            error = "scan cancelled by operator"
        elif tools_run == 0 and tools_failed == 0 and credential_skips:
            # Credentialed tool skipped on purpose: the scan itself is not a
            # failure, but it produced no authenticated coverage.
            status = "partial"
            error = "credentialed tool skipped: credential unavailable"
        elif tools_run == 0 and tools_failed == 0:
            status = "failed"
            error = "no tools could run; check tool availability"
        elif tools_failed > 0 or tools_partial > 0:
            status = "partial"
            error = f"{tools_failed} tool run(s) failed; {tools_partial} partial"
        else:
            status = "completed"
            error = ""
        confidence = (confidence_counts([scan_id]).get(scan_id)
                      or {conf: 0 for conf in CONFIDENCES})
        false_positive_row = db.query_one(
            "SELECT COUNT(*) AS c FROM findings WHERE scan_id = ? AND status = 'false_positive'",
            (scan_id,))
        asset_hosts = _observed_asset_hosts(scan_id, shared, _step_summaries(scan_id))
        # Status must be committed before the delta is computed: only a completed
        # scan may turn a missing baseline finding into `resolved`.
        db.update("scans", scan_id, {
            "status": status, "progress": 100, "finished_at": db.now(),
            "error": error[:2000],
        })
        try:
            delta_counts = delta.counts(scan_id)
        except Exception:  # pragma: no cover - delta must never fail finalize
            delta_counts = {"new": 0, "recurring": 0, "resolved": 0,
                            "untested": 0, "total": 0}
        flag_row = db.query_one(
            "SELECT SUM(kev) AS kev, SUM(eol) AS eol, "
            "SUM(patch_status != '') AS patchable, "
            "SUM(status = 'verified_fixed') AS verified_fixed, "
            "COUNT(DISTINCT CASE WHEN asset_id != '' THEN asset_id END) AS asset_count "
            "FROM findings WHERE scan_id = ?", (scan_id,)) or {}
        authenticated = False
        for row in db.query("SELECT summary FROM scan_steps WHERE scan_id = ? AND tool = 'ssh_inventory'",
                            (scan_id,)):
            if (db.loads(row.get("summary"), {}) or {}).get("authenticated"):
                authenticated = True
                break
        stats = {
            "findings": total_findings, "by_severity": counts,
            "kev": int(flag_row.get("kev") or 0), "eol": int(flag_row.get("eol") or 0),
            "patchable": int(flag_row.get("patchable") or 0),
            "verified_fixed": int(flag_row.get("verified_fixed") or 0),
            "authenticated": authenticated,
            "authenticated_hosts": 1 if authenticated else 0,
            "confidence": confidence,
            "false_positive": int((false_positive_row or {}).get("c") or 0),
            "asset_count": int(flag_row.get("asset_count") or len(asset_hosts)),
            "delta": delta_counts,
            "discovered_paths": discovered_paths_count(scan_id),
            "hosts": len(targets),
            "web_urls": len(shared.get("urls") or []),
            "services": len(shared.get("services") or []),
            "tools_run": tools_run, "tools_failed": tools_failed,
            "tools_partial": tools_partial, "tools_skipped": tools_skipped,
            "duration_s": duration,
            "integrations": {"assets": integration_result.get("assets") is not None,
                             "intel": integration_result.get("intel") is not None,
                             "errors": integration_result.get("errors") or []},
        }
        db.update("scans", scan_id, {"stats": db.dumps(stats)})
        db.audit(f"scan.{status}",
                 f"findings={total_findings} run={tools_run} failed={tools_failed} "
                 f"skipped={tools_skipped} assets={len(asset_hosts)} "
                 f"new={delta_counts.get('new', 0)} resolved={delta_counts.get('resolved', 0)} "
                 f"duration={duration}s",
                 scan_id=scan_id, project_id=scan["project_id"])
        try:
            if executor.docker.running():
                executor.docker.run(["rm", "-rf", executor.remote_tmp(scan_id)], timeout=30)
        except Exception:
            pass
