"""OWASP ZAP adapter: passive baseline assessment of in-scope web URLs.

Uses the headless ZAP quick scan (XML report) unless an official baseline/full
scan script is installed, in which case that script is preferred. The adapter
never calls the active-scan API directly and never attacks hosts outside the
targets handed to it.
"""
from __future__ import annotations

import html
import re
import time
import xml.etree.ElementTree as ET
from typing import Any, Sequence
from urllib.parse import urlsplit

from ..executor import ExecResult
from .base import (BaseTool, ToolContext, ToolOutcome, make_finding, normalize_severity,
                   quote, session_headers, web_urls)
from .registry import register

MAX_FINDINGS = 250
MAX_INSTANCES = 12
MAX_URLS = 3
DEFAULT_TIMEOUT = 300
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_URL_RE = re.compile(r"https?://[^\s<>\"']+")
_TAG_RE = re.compile(r"<[^>]+>")

_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}


def _clean_text(value: Any) -> str:
    text = html.unescape(str(value or ""))
    text = _TAG_RE.sub(" ", text)
    return " ".join(text.split())


def _auth_config_args(credential) -> list[str]:
    """ZAP replacer rules that attach session headers to every request.

    Values travel as separate argv elements (never a shell string) and are
    redacted from the command log by ToolContext.run.
    """
    args: list[str] = []
    for index, (name, value) in enumerate(session_headers(credential)):
        args += ["-config", f"replacer.full_list({index}).description=assay-session",
                 "-config", f"replacer.full_list({index}).enabled=true",
                 "-config", f"replacer.full_list({index}).matchtype=REQ_HEADER",
                 "-config", f"replacer.full_list({index}).matchstr={name}",
                 "-config", f"replacer.full_list({index}).replacement={value}"]
    return args


def _exec_quick(ctx: ToolContext, args: Sequence[str], timeout: int) -> ExecResult:
    argv = [ctx.binary or "zaproxy", *args]
    ctx.log("$ " + " ".join(quote(a) for a in argv))
    return ctx.run(argv, timeout=timeout, on_line=ctx.on_line("zap: "))


def _rewrite_hosts(text: str, mapped_url: str, original_url: str) -> str:
    """Replace the Docker-mapped origin with the user-supplied origin."""
    if not text or not mapped_url or not original_url:
        return text
    try:
        mapped, original = urlsplit(mapped_url), urlsplit(original_url)
    except ValueError:
        return text
    if not mapped.netloc or mapped.netloc == original.netloc:
        return text
    return text.replace(mapped.netloc, original.netloc)


def _extract_xml(text: str) -> str:
    start = text.find("<OWASPZAPReport")
    end = text.rfind("</OWASPZAPReport>")
    if start >= 0 and end > start:
        return text[start:end + len("</OWASPZAPReport>")]
    return ""


def _parse_report(xml_text: str, ctx: ToolContext, mapped_url: str,
                  original_url: str) -> list[dict[str, Any]]:
    root = ET.fromstring(xml_text)
    findings: list[dict[str, Any]] = []
    try:
        orig_parts = urlsplit(original_url)
        orig_host = orig_parts.hostname or ""
        orig_port = orig_parts.port
    except ValueError:
        orig_host, orig_port = "", None

    for item in root.iter("alertitem"):
        def text_of(tag: str) -> str:
            node = item.find(tag)
            return _clean_text(node.text if node is not None else "")

        plugin = text_of("pluginid")
        alert = text_of("alert") or text_of("name") or "ZAP alert"
        riskcode = text_of("riskcode")
        severity = _RISK.get(riskcode, normalize_severity(text_of("riskdesc")))
        desc = text_of("desc")
        solution = text_of("solution")
        reference = text_of("reference")
        confidence = text_of("confidencedesc") or text_of("confidence")
        cweid = text_of("cweid")
        wascid = text_of("wascid")

        instances: list[dict[str, str]] = []
        for inst in item.findall("instances/instance"):
            def inst_text(tag: str) -> str:
                node = inst.find(tag)
                return _clean_text(node.text if node is not None else "")
            instances.append({
                "uri": _rewrite_hosts(inst_text("uri"), mapped_url, original_url),
                "method": inst_text("method"),
                "param": inst_text("param"),
                "attack": inst_text("attack"),
                "evidence": inst_text("evidence"),
                "otherinfo": inst_text("otherinfo"),
            })

        refs: list[str] = []
        for url in _URL_RE.findall(reference):
            url = url.rstrip(".,;)")
            if url not in refs:
                refs.append(url)
        cwe = ""
        if cweid and cweid not in {"0", "-1"}:
            cwe = f"CWE-{cweid}"
            link = f"https://cwe.mitre.org/data/definitions/{cweid}.html"
            if link not in refs:
                refs.append(link)
        if wascid and wascid not in {"0", "-1"}:
            refs.append(f"https://owasp.org/www-project-web-security-testing-guide/")

        evidence_lines = [f"Plugin: {plugin} · Confidence: {confidence}"]
        for inst in instances[:MAX_INSTANCES]:
            line = f"{inst['method'] or 'GET'} {inst['uri']}"
            if inst["param"]:
                line += f" (param: {inst['param']})"
            if inst["evidence"]:
                line += f" — {inst['evidence'][:300]}"
            if inst["attack"]:
                line += f" [attack: {inst['attack'][:200]}]"
            if inst["otherinfo"]:
                line += f" [{inst['otherinfo'][:200]}]"
            evidence_lines.append(line)
        if len(instances) > MAX_INSTANCES:
            evidence_lines.append(f"… {len(instances) - MAX_INSTANCES} more instances")

        cves = [c.upper() for c in _CVE_RE.findall(f"{alert} {desc} {reference}")]
        # Concrete instances/evidence confirm the alert; header-only and
        # "Authentication Request Identified" (plugin 10111) style alerts are
        # informational observations.
        informational = (normalize_severity(severity) == "info"
                         or "authentication request identified" in alert.lower()
                         or plugin == "10111")
        has_concrete = any(inst.get("attack") or inst.get("evidence") for inst in instances)
        zap_confirmed = str(confidence).strip().lower() in {"high", "confirmed"}
        evidence_confidence = ("confirmed" if (not informational and zap_confirmed and has_concrete)
                               else ("informational" if informational else "likely"))
        shared_urls = ctx.shared.setdefault("urls", [])
        if isinstance(shared_urls, list):
            for inst in instances:
                uri = str(inst.get("uri") or "")
                if uri.startswith(("http://", "https://")) and uri not in shared_urls:
                    shared_urls.append(uri)
        findings.append(make_finding(
            name=alert,
            severity=severity,
            target=original_url,
            host=orig_host or original_url,
            port=orig_port,
            service="http" if original_url.startswith("http://") else "https",
            tool="zap",
            phase="vulnerability-analysis",
            template_id=plugin,
            cve=cves[0] if cves else "",
            cwe=cwe,
            description=desc + (f" Confidence: {confidence}." if confidence else ""),
            evidence="\n".join(evidence_lines),
            remediation=solution,
            refs=refs,
            fingerprint=f"zap:{plugin}:{orig_host}:{alert}",
            confidence=evidence_confidence,
        ))
    return findings


@register
class ZapTool(BaseTool):
    name = "zap"
    label = "OWASP ZAP"
    phase = "vulnerability-analysis"
    description = ("Passive baseline web application assessment using ZAP's headless "
                   "quick scan; alerts are normalised into findings.")
    binary = "zaproxy"
    intrusive = False
    default_options = {
        "mode": "baseline",
        "max_urls": MAX_URLS,
        "timeout": DEFAULT_TIMEOUT,
        "script": "",
    }

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        """Run baseline and/or active ZAP passes.

        ``baseline+active`` runs the quick 90-second baseline first, then the
        full/active policy, so SearchSploit can correlate CVEs from both.
        """
        mode = str(ctx.tool_opt("mode", "baseline") or "baseline").lower()
        if mode not in {"both", "two-pass", "baseline+active"}:
            return self._run_once(ctx)
        original = dict(ctx.options)
        outcomes: list[ToolOutcome] = []
        try:
            for pass_mode in ("baseline", "active"):
                ctx.options["zap_mode"] = pass_mode
                ctx.options["mode"] = pass_mode
                outcome = self._run_once(ctx)
                outcomes.append(outcome)
                if not outcome.ok and pass_mode == "baseline":
                    break
        finally:
            ctx.options.clear()
            ctx.options.update(original)
        findings: list[dict[str, Any]] = []
        artifacts: list[str] = []
        seen: set[tuple] = set()
        summaries: list[dict] = []
        for outcome in outcomes:
            artifacts.extend(outcome.artifacts or [])
            summaries.append(outcome.summary or {})
            for finding in outcome.findings or []:
                key = (finding.get("template_id"), finding.get("name"),
                       finding.get("host"))
                if key in seen:
                    continue
                seen.add(key)
                findings.append(finding)
        summary = {
            "mode": "baseline+active",
            "passes": summaries,
            "urls": max((int(s.get("urls") or 0) for s in summaries), default=0),
            "alerts": sum(int(s.get("alerts") or 0) for s in summaries),
            "findings": len(findings),
            "duration_s": round(sum(float(s.get("duration_s") or 0) for s in summaries), 2),
        }
        ok = any(outcome.ok for outcome in outcomes)
        partial = ok and any(not outcome.ok for outcome in outcomes)
        if partial:
            summary["partial"] = True
        error = "; ".join(outcome.error for outcome in outcomes if outcome.error)
        return ToolOutcome(ok=ok, status="partial" if partial else ("completed" if ok else "failed"),
                           findings=findings, artifacts=artifacts,
                           summary=summary, error=error if not ok else "")

    def _run_once(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        findings: list[dict[str, Any]] = []
        artifacts: list[str] = []
        seen: set[tuple[str, str, str]] = set()
        urls = [u for u in web_urls(ctx) if u.startswith(("http://", "https://"))]
        try:
            limit = int(ctx.tool_opt("max_urls", MAX_URLS) or MAX_URLS)
        except (TypeError, ValueError):
            limit = MAX_URLS
        urls = urls[:max(1, limit)]
        if not urls:
            return ToolOutcome(ok=True, summary={
                "urls": 0, "alerts": 0, "findings": 0, "duration_s": 0.0,
                "mode": "baseline", "note": "no web URLs supplied"})

        mode_opt = str(ctx.tool_opt("mode", "baseline") or "baseline").lower()
        script = str(ctx.tool_opt("script", "") or "").strip()
        if not script and mode_opt != "quick":
            script = self._find_script(ctx, mode_opt)
        if mode_opt in {"active", "full"} and not script:
            ctx.log("zap: active mode requested but zap-full-scan.py is unavailable")
            return ToolOutcome(ok=False, summary={
                "mode": "active", "urls": len(urls), "findings": 0,
                "note": "zap-full-scan.py not installed; active pass skipped",
                "duration_s": round(time.monotonic() - started, 2)},
                error="zap-full-scan.py is not available")
        engine = "zap-script" if script else "zap-quick"
        budget = ctx.timeout(DEFAULT_TIMEOUT)
        timeout = max(60, min(int(ctx.tool_opt("timeout", DEFAULT_TIMEOUT) or DEFAULT_TIMEOUT),
                              budget))
        total_alerts = 0
        failures = 0

        try:
            ctx.write_remote(".zap-keep", "")
        except Exception:
            pass

        for index, original_url in enumerate(urls):
            if ctx.cancel():
                ctx.log("zap: cancelled")
                break
            elapsed = time.monotonic() - started
            if elapsed >= budget - 10:
                ctx.log("zap: time budget exhausted")
                break
            per_timeout = max(30, min(timeout, int(budget - elapsed)))
            mapped_url = ctx.map_url(original_url)
            out_name = f"zap-{index:02d}.xml"
            out_path = ctx.remote_path(out_name)
            try:
                if script:
                    argv = [script, "-t", mapped_url, "-x", out_path, "-I",
                            "-m", str(max(1, per_timeout // 60))]
                    ctx.log("$ " + " ".join(quote(a) for a in argv))
                    result = ctx.executor.run(script, argv, timeout=per_timeout,
                                              on_line=ctx.on_line("zap: "))
                else:
                    result = _exec_quick(ctx, [
                        "-cmd", "-quickurl", mapped_url, "-quickout", out_path,
                        "-quickprogress", "-silent",
                        *_auth_config_args(ctx.options.get("_credential")),
                    ], per_timeout)
            except Exception as exc:
                ctx.log(f"zap: {original_url} failed to launch: {exc}")
                failures += 1
                continue

            if self._is_missing(result):
                return ToolOutcome(ok=False, error="zap is not available",
                                   summary={"urls": len(urls), "findings": 0,
                                            "duration_s": round(time.monotonic() - started, 2)})
            try:
                xml_text = ctx.read_remote(out_name)
            except Exception:
                xml_text = ""
            if not xml_text.strip():
                failures += 1
                ctx.log(f"zap: no report for {original_url} "
                        f"(exit {result.exit_code}{', timeout' if result.timed_out else ''})")
                continue
            local = ctx.copy_out(out_name, out_name)
            if local:
                artifacts.append(str(local))
            report = _extract_xml(xml_text) or xml_text
            try:
                parsed = _parse_report(report, ctx, mapped_url, original_url)
            except ET.ParseError as exc:
                failures += 1
                ctx.log(f"zap: unparseable XML report for {original_url}: {exc}")
                continue
            for finding in parsed:
                key = (finding.get("template_id", ""), finding.get("name", ""),
                       finding.get("host", ""))
                if key in seen:
                    continue
                seen.add(key)
                findings.append(finding)
                total_alerts += 1

        duration = round(time.monotonic() - started, 2)
        summary = {
            "mode": ("active" if mode_opt in {"active", "full"} else "baseline"),
            "engine": engine,
            "urls": len(urls),
            "alerts": total_alerts,
            "findings": min(len(findings), MAX_FINDINGS),
            "duration_s": duration,
        }
        if failures:
            summary["failures"] = failures
        if len(findings) > MAX_FINDINGS:
            summary["findings_truncated"] = len(findings) - MAX_FINDINGS
            findings = findings[:MAX_FINDINGS]
        if not findings and failures == len(urls):
            return ToolOutcome(ok=False, findings=[], summary=summary,
                               artifacts=artifacts,
                               error="ZAP produced no report for any URL")
        return ToolOutcome(status="partial" if failures else "completed",
                           findings=findings, summary=summary, artifacts=artifacts,
                           error=f"{failures} URL(s) failed" if failures else None)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _find_script(ctx: ToolContext, mode: str = "baseline") -> str:
        names = (("zap-full-scan.py",)
                 if str(mode).lower() in {"active", "full"} else
                 ("zap-baseline.py", "zap-full-scan.py"))
        for name in names:
            try:
                if ctx.executor.available(name):
                    return name
            except Exception:
                continue
        return ""

    @staticmethod
    def _is_missing(result: ExecResult) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        return result.exit_code == 127 or "not installed" in text or "no such file" in text
