"""sqlmap adapter: bounded, non-destructive SQL injection verification.

Only URLs that already carry a query string are tested unless forms mode is
explicitly enabled. sqlmap always runs with ``--batch`` at level/risk 1 and the
adapter never requests data dumps or OS shells.
"""
from __future__ import annotations

import csv
import io
import re
import time
from typing import Any, Sequence
from urllib.parse import urlsplit

from ..executor import ExecResult
from .base import BaseTool, ToolContext, ToolOutcome, make_finding, quote, web_urls
from .registry import register

MAX_FINDINGS = 250
MAX_URLS = 12
MAX_EVIDENCE = 8000

_PARAM_RE = re.compile(r"^[ \t]*Parameter:[ \t]*(?P<param>.+?)[ \t]*\((?P<place>[A-Za-z]+)\)[ \t]*$",
                       re.M)
_TYPE_RE = re.compile(r"^[ \t]*Type:[ \t]*(?P<value>.+?)[ \t]*$", re.M)
_TITLE_RE = re.compile(r"^[ \t]*Title:[ \t]*(?P<value>.+?)[ \t]*$", re.M)
_PAYLOAD_RE = re.compile(r"^[ \t]*Payload:[ \t]*(?P<value>.+?)[ \t]*$", re.M)
_INJECTABLE_RE = re.compile(
    r"(?:GET|POST|Cookie|URI|Referer|User-Agent|Headers?)?[ \t]*parameter[ \t]+"
    r"'(?P<param>[^']+)'[ \t]+(?:is|appears to be)[^\n']*?'(?P<type>[^']*)'[ \t]+injectable",
    re.I)
_VULN_RE = re.compile(r"parameter[ \t]+'(?P<param>[^']+)'[ \t]+is[ \t]+vulnerable", re.I)
_DBMS_RE = re.compile(r"back-end DBMS:[ \t]*(?P<dbms>.+)", re.I)


def _exec(ctx: ToolContext, args: Sequence[str], timeout: int,
          on_line=None) -> ExecResult:
    argv = [ctx.binary or "sqlmap", *args]
    ctx.log("$ " + " ".join(quote(a) for a in argv))
    return ctx.run(argv, timeout=timeout, on_line=on_line)


def _candidate_urls(ctx: ToolContext) -> list[str]:
    urls: list[str] = []
    for url in web_urls(ctx):
        url = (url or "").strip()
        if not url.startswith(("http://", "https://")):
            continue
        if url not in urls:
            urls.append(url)
    return urls


def _has_query(url: str) -> bool:
    try:
        return bool(urlsplit(url).query)
    except ValueError:
        return False


def _parse_injection_points(output: str) -> list[dict[str, Any]]:
    """Extract one record per sqlmap ``Parameter:`` block."""
    matches = list(_PARAM_RE.finditer(output))
    points: list[dict[str, Any]] = []
    for index, match in enumerate(matches):
        start = match.start()
        end = matches[index + 1].start() if index + 1 < len(matches) else min(len(output),
                                                                             start + 4000)
        block = output[start:end].strip()
        points.append({
            "param": match.group("param").strip(),
            "place": match.group("place").strip().upper(),
            "types": [m.group("value").strip() for m in _TYPE_RE.finditer(block)],
            "titles": [m.group("value").strip() for m in _TITLE_RE.finditer(block)],
            "payloads": [m.group("value").strip() for m in _PAYLOAD_RE.finditer(block)],
            "block": block[:MAX_EVIDENCE],
        })
    return points


def _fallback_points(output: str) -> list[dict[str, Any]]:
    """Recover findings when sqlmap prints injectable lines but no parameter block."""
    points: dict[str, dict[str, Any]] = {}
    for match in _INJECTABLE_RE.finditer(output):
        param = match.group("param")
        points.setdefault(param, {"param": param, "place": "GET", "types": [],
                                  "titles": [], "payloads": [],
                                  "block": output[max(0, match.start() - 200):
                                                  match.end() + 300].strip()})
        if match.group("type"):
            points[param]["types"].append(match.group("type"))
    for match in _VULN_RE.finditer(output):
        param = match.group("param")
        points.setdefault(param, {"param": param, "place": "GET", "types": [],
                                  "titles": [], "payloads": [],
                                  "block": output[max(0, match.start() - 200):
                                                  match.end() + 300].strip()})
    return list(points.values())


def _confirmed_params(output: str) -> set[str]:
    """Parameters sqlmap explicitly marked vulnerable (not merely 'injectable')."""
    return {m.group("param") for m in _VULN_RE.finditer(output or "")}


def _not_injectable_params(output: str) -> set[str]:
    pattern = re.compile(r"parameter\s+'([^']+)'\s+does not seem to be injectable", re.I)
    return {m.group(1) for m in pattern.finditer(output or "")}


def _heuristic_skip(output: str) -> bool:
    """True when sqlmap's --smart mode skipped a parameter on a weak heuristic."""
    low = (output or "").lower()
    return ("skipping get parameter" in low
            or "does not appear to be dynamic" in low
            or "might not be sql injectable" in low)


def _parse_confirmed_csvs(text: str) -> list[dict[str, Any]]:
    """Parse sqlmap results CSV rows, dropping false-positive/unexploitable notes.

    sqlmap writes a row for every point it *tried*, including ones it later
    rejected. Only rows without a negative Note(s) are confirmation evidence.
    """
    if not (text or "").strip():
        return []
    cleaned = text.lstrip("\ufeff").strip()
    try:
        reader = csv.DictReader(io.StringIO(cleaned))
        if not reader.fieldnames or not any("param" in (f or "").lower()
                                            for f in reader.fieldnames):
            return []
        out: list[dict[str, Any]] = []
        for row in reader:
            note = " ".join(str(v or "") for k, v in row.items()
                            if k and "note" in k.lower()).strip()
            low = note.lower()
            if ("false positive" in low or "not injectable" in low
                    or "unexploitable" in low or "not vulnerable" in low):
                continue
            param = str(row.get("Parameter") or "").strip()
            if not param:
                continue
            place = str(row.get("Place") or "GET").strip().upper()
            technique = str(row.get("Technique(s)") or row.get("Technique") or "").strip()
            url = str(row.get("Target URL") or "").strip()
            block = "sqlmap results CSV row: " + ", ".join(
                f"{k}={row[k]}" for k in reader.fieldnames if row.get(k))
            out.append({
                "param": param, "place": place,
                "types": [technique] if technique else [],
                "titles": [], "payloads": [], "block": block[:MAX_EVIDENCE],
                "url": url,
            })
        return out
    except (csv.Error, UnicodeError):
        return []


def _read_result_csvs(ctx: ToolContext, outdir: str) -> str:
    """Read sqlmap's results-*.csv files, which only exist for confirmed points."""
    try:
        shell = "/bin/sh"
        script = ("find " + quote(outdir)
                  + " -type f -name 'results-*.csv' -exec cat {} + 2>/dev/null")
        result = ctx.executor.run(shell, [shell, "-c", script], timeout=30)
    except Exception:
        return ""
    return result.output or ""


@register
class SqlmapTool(BaseTool):
    name = "sqlmap"
    label = "sqlmap"
    phase = "verification-exploitation"
    description = ("Confirms SQL injection on discovered parameters with a bounded, "
                   "batch-mode sqlmap run (no data extraction).")
    binary = "sqlmap"
    intrusive = True
    default_options = {
        "forms": False,
        "url_timeout": 240,
        "timeout": 600,
        "level": 1,
        "risk": 1,
    }

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        findings: list[dict[str, Any]] = []
        try:
            forms = bool(ctx.tool_opt("forms", False))
            urls = _candidate_urls(ctx)
            considered = len(urls)
            if not forms:
                urls = [u for u in urls if _has_query(u)]
            urls = urls[:MAX_URLS]
            if not urls:
                return ToolOutcome(ok=True, summary={
                    "urls_considered": considered, "urls_tested": 0, "findings": 0,
                    "duration_s": 0.0,
                    "note": "no URLs with query strings" + ("" if forms else
                                                            " (enable forms to test HTML forms)")})

            budget = ctx.timeout(600)
            per_url = int(ctx.tool_opt("url_timeout", 240) or 240)
            level = max(1, min(5, int(ctx.tool_opt("level", 1) or 1)))
            risk = max(1, min(3, int(ctx.tool_opt("risk", 1) or 1)))
            tested = 0
            vulnerable_urls: set[str] = set()
            seen_findings: set[tuple[str, str, str]] = set()
            injectable_hints = 0

            for index, original_url in enumerate(urls):
                if ctx.cancel():
                    ctx.log("sqlmap: cancelled")
                    break
                elapsed = time.monotonic() - started
                if elapsed >= budget - 10:
                    ctx.log("sqlmap: time budget exhausted")
                    break
                remaining = max(20, min(per_url, int(budget - elapsed)))
                mapped = ctx.map_url(original_url)
                outdir_name = f"sqlmap-{index:02d}"
                output_dir = ctx.remote_path(outdir_name)
                try:
                    ctx.write_remote(f"{outdir_name}/.keep", "")
                except Exception:
                    pass
                args = [
                    "-u", mapped, "--batch", "--smart",
                    f"--level={level}", f"--risk={risk}",
                    "--technique=BEUSTQ", "--flush-session",
                    "--timeout=15", "--retries=1", "--threads=1",
                    "--no-cast", "--disable-coloring",
                    "--output-dir", output_dir,
                ]
                if forms:
                    args += ["--forms", "--crawl=1"]
                result = _exec(ctx, args, remaining, on_line=ctx.on_line("sqlmap: "))
                tested += 1
                if self._is_missing(result):
                    return ToolOutcome(ok=False, error="sqlmap is not available",
                                       findings=findings,
                                       summary={"urls_considered": considered, "urls_tested": tested,
                                                "findings": len(findings),
                                                "duration_s": round(time.monotonic() - started, 2)})

                output = result.output or ""
                confirmed = _confirmed_params(output)
                not_injectable = _not_injectable_params(output)
                csv_rows = _read_result_csvs(ctx, output_dir)
                csv_points = _parse_confirmed_csvs(csv_rows)
                confirmed = set(confirmed) | {p["param"] for p in csv_points}
                injectable_hints += len(_INJECTABLE_RE.findall(output))
                if not confirmed and _heuristic_skip(output):
                    # --smart stops on a negative heuristic; rerun once without it
                    # so a real injection point is not silently missed.
                    elapsed = time.monotonic() - started
                    retry_budget = max(0, min(per_url, int(budget - elapsed)))
                    if retry_budget > 20 and not ctx.cancel():
                        ctx.log("sqlmap: --smart skipped a parameter; retrying without it")
                        retry_args = [arg for arg in args if arg != "--smart"]
                        retry = _exec(ctx, retry_args, retry_budget,
                                      on_line=ctx.on_line("sqlmap: "))
                        output += "\n" + (retry.output or "")
                        confirmed = _confirmed_params(output) | {p["param"] for p in csv_points}
                        not_injectable = _not_injectable_params(output)
                        if not csv_rows.strip():
                            csv_rows = _read_result_csvs(ctx, output_dir)
                            csv_points = _parse_confirmed_csvs(csv_rows)
                            confirmed |= {p["param"] for p in csv_points}
                        injectable_hints += len(_INJECTABLE_RE.findall(retry.output or ""))
                if not confirmed:
                    if "false positive" in output.lower() or not_injectable:
                        ctx.log(f"sqlmap: no confirmed injection on {original_url} "
                                "(injectable hints were rejected as false positives)")
                    continue

                points = _parse_injection_points(output) or _fallback_points(output)
                present = {p["param"] for p in points}
                for cp in csv_points:
                    if cp["param"] not in present:
                        points.append(cp)
                        present.add(cp["param"])
                chosen = [p for p in points if p["param"] in confirmed
                          and p["param"] not in not_injectable]
                if not chosen:
                    chosen = [{"param": "", "place": "GET", "types": [],
                               "titles": [], "payloads": [],
                               "block": csv_rows[:2000]}]

                dbms_match = _DBMS_RE.search(output)
                dbms = " ".join(dbms_match.group("dbms").split()) if dbms_match else ""
                parts = urlsplit(original_url)
                host = parts.hostname or original_url
                for point in chosen:
                    param = str(point["param"] or "")
                    place = str(point["place"] or "GET").upper()
                    # Dedupe crawled and directly requested URLs by host/param/place.
                    key = (host.lower(), param.lower(), place.lower())
                    if key in seen_findings:
                        continue
                    seen_findings.add(key)
                    text = " ".join([point["block"], *point["types"], *point["titles"]]).lower()
                    critical = "stacked queries" in text or "os shell" in text
                    severity = "critical" if critical else "high"
                    type_list = "; ".join(dict.fromkeys(point["types"])) or "injection confirmed"
                    if param:
                        title = f"SQL injection in '{param}' parameter"
                        description = (f"sqlmap confirmed SQL injection in the {place} "
                                       f"parameter '{param}' of {original_url} ({type_list}).")
                    else:
                        title = "SQL injection confirmed by sqlmap"
                        description = (f"sqlmap confirmed SQL injection on {original_url} "
                                       f"({type_list}).")
                    if dbms:
                        description += f" Back-end DBMS: {dbms}."
                    if critical:
                        description += (" Stacked queries/OS-shell potential was reported, "
                                        "so full database and possibly host compromise is "
                                        "feasible.")
                    evidence_lines = [f"Target: {original_url}"]
                    if param:
                        evidence_lines.append(f"Parameter: {param} ({place})")
                    evidence_lines.append(f"Types: {type_list}")
                    if point["payloads"]:
                        evidence_lines.append("Payloads: " + " | ".join(point["payloads"][:5]))
                    if csv_points:
                        evidence_lines.append("sqlmap results CSV confirms the injection point.")
                    evidence_lines.append("")
                    evidence_lines.append(point["block"] or csv_rows[:MAX_EVIDENCE])
                    findings.append(make_finding(
                        name=title,
                        severity=severity,
                        target=original_url,
                        host=host,
                        port=parts.port,
                        service="http" if parts.scheme == "http" else "https",
                        tool=self.name,
                        phase=self.phase,
                        template_id=f"sqlmap-{place.lower()}",
                        cvss=9.8 if critical else 8.8,
                        cwe="CWE-89",
                        owasp="A03:2021",
                        description=description,
                        evidence="\n".join(evidence_lines)[:MAX_EVIDENCE],
                        remediation=("Use parameterised queries / prepared statements, "
                                     "validate and cast input, remove detailed database "
                                     "errors and apply least-privilege database accounts."),
                        refs=["https://owasp.org/www-community/attacks/SQL_Injection",
                              "https://cwe.mitre.org/data/definitions/89.html"],
                        fingerprint=f"sqlmap:{host}:{param or 'url'}:{place}",
                        # Only sqlmap-confirmed injection points reach this branch.
                        confidence="confirmed",
                    ))
                    vulnerable_urls.add(original_url)

            duration = round(time.monotonic() - started, 2)
            summary = {
                "urls_considered": considered,
                "urls_tested": tested,
                "vulnerable_urls": len(vulnerable_urls),
                "findings": min(len(findings), MAX_FINDINGS),
                "duration_s": duration,
            }
            if len(findings) > MAX_FINDINGS:
                summary["findings_truncated"] = len(findings) - MAX_FINDINGS
                findings = findings[:MAX_FINDINGS]
            return ToolOutcome(findings=findings, summary=summary)
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"sqlmap adapter error: {exc}")
            return ToolOutcome(ok=False, error=f"sqlmap adapter failed: {exc}",
                               findings=findings,
                               summary={"duration_s": round(time.monotonic() - started, 2)})

    @staticmethod
    def _is_missing(result: ExecResult) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        return result.exit_code == 127 or "not installed" in text or "binary not found" in text
