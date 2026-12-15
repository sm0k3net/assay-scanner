"""Nuclei adapter: template-driven vulnerability detection.

Nuclei emits one JSON object per line. The adapter streams those lines through
``ctx.on_line`` (so cancellation is honoured), then parses them into findings.
When no template path is configured it probes the conventional template
directories; a run without templates is treated as a successful zero-result
scan rather than a failure.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Sequence
from urllib.parse import urlsplit

from ... import config
from ..executor import ExecResult
from .base import (BaseTool, ToolContext, ToolOutcome, make_finding, normalize_severity,
                   quote, session_headers, web_urls)
from .registry import register

MAX_FINDINGS = 250
MAX_TARGETS = 200
TEMPLATE_DIRS = ("/root/nuclei-templates", "/usr/share/nuclei-templates", "/opt/nuclei-templates")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _exec(ctx: ToolContext, args: Sequence[str], timeout: int,
          on_line=None) -> ExecResult:
    argv = [ctx.binary or "nuclei", *args]
    ctx.log("$ " + " ".join(quote(a) for a in argv))
    return ctx.run(argv, timeout=timeout, on_line=on_line)


def _collect_targets(ctx: ToolContext) -> list[tuple[str, str]]:
    """Return (original, backend-mapped) target pairs for the current runtime."""
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(value: str, is_url: bool) -> None:
        value = (value or "").strip()
        if not value or value in seen:
            return
        seen.add(value)
        try:
            mapped = ctx.map_url(value) if is_url else ctx.map_host(value)
        except Exception:
            mapped = value
        pairs.append((value, mapped))

    for url in web_urls(ctx):
        add(url, True)
    for target in ctx.targets:
        if target.url:
            add(target.url, True)
        else:
            add(target.host, False)
    return pairs[:MAX_TARGETS]


def _origin_map(pairs: list[tuple[str, str]]) -> dict[str, str]:
    """Map backend-visible host/netloc back to the user-supplied origin."""
    mapping: dict[str, str] = {}
    for original, mapped in pairs:
        if original == mapped:
            continue
        try:
            orig_parts = urlsplit(original if "://" in original else f"//{original}")
            mapped_parts = urlsplit(mapped if "://" in mapped else f"//{mapped}")
        except ValueError:
            continue
        if mapped_parts.netloc and orig_parts.netloc:
            mapping[mapped_parts.netloc] = orig_parts.netloc
        if mapped_parts.hostname and orig_parts.hostname:
            mapping[mapped_parts.hostname] = orig_parts.hostname
    return mapping


def _rewrite_origin(text: str, mapping: dict[str, str]) -> str:
    if not text or not mapping:
        return text
    for old in sorted(mapping, key=len, reverse=True):
        new = mapping[old]
        if old and old != new:
            text = text.replace(old, new)
    return text


def _normalize_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = re.split(r"[\s,;]+", value.strip())
        return [p for p in parts if p]
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            out.extend(_normalize_list(item))
        return out
    return [str(value)]


def _as_text(value: Any) -> str:
    if isinstance(value, (list, tuple, set)):
        return ", ".join(str(v) for v in value if v)
    return str(value or "")


def _parse_event(line: str) -> dict[str, Any] | None:
    """Parse one JSONL nuclei event, tolerating log prefixes / ANSI colours."""
    text = _ANSI_RE.sub("", line).strip()
    if not text:
        return None
    start = text.find("{")
    if start < 0:
        return None
    try:
        obj = json.loads(text[start:])
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _event_to_finding(event: dict[str, Any], tool: str, phase: str,
                      origin_map: dict[str, str] | None = None) -> dict[str, Any] | None:
    info = event.get("info") if isinstance(event.get("info"), dict) else {}
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    template_id = str(event.get("template-id") or event.get("templateID") or "").strip()
    matched = str(event.get("matched-at") or event.get("matched") or event.get("host") or "").strip()
    host_field = str(event.get("host") or matched)
    if origin_map:
        matched = _rewrite_origin(matched, origin_map)
        host_field = _rewrite_origin(host_field, origin_map)
    name = str(info.get("name") or template_id or "Nuclei match").strip()
    severity = str(info.get("severity") or "info").strip().lower()
    cves = _normalize_list(classification.get("cve-id") or event.get("cve-id"))
    cwes = _normalize_list(classification.get("cwe-id"))
    cvss_raw = classification.get("cvss-score") or event.get("cvss-score")
    cvss: float | None = None
    try:
        if cvss_raw not in (None, ""):
            cvss = float(cvss_raw)
    except (TypeError, ValueError):
        cvss = None

    refs: list[str] = []
    for ref in _normalize_list(info.get("reference")):
        ref = ref.strip()
        if ref.startswith(("http://", "https://")) and ref not in refs:
            refs.append(ref)
    for cve in cves:
        url = f"https://nvd.nist.gov/vuln/detail/{cve.upper()}"
        if url not in refs:
            refs.append(url)

    description = " ".join(str(info.get("description") or "").split())
    remediation = " ".join(str(info.get("remediation") or "").split())
    tags = _normalize_list(info.get("tags"))

    evidence_lines = [
        f"Template: {template_id or 'unknown'}",
        f"Matched at: {matched}",
    ]
    matcher = event.get("matcher-name")
    if matcher:
        evidence_lines.append(f"Matcher: {matcher}")
    extracted = event.get("extracted-results")
    if extracted:
        evidence_lines.append(f"Extracted: {_as_text(extracted)}")
    if tags:
        evidence_lines.append(f"Tags: {', '.join(tags)}")
    curl = event.get("curl-command")
    if curl:
        evidence_lines.append(f"Request: {str(curl)[:3000]}")

    host = ""
    port: int | None = None
    try:
        parts = urlsplit(host_field if "://" in host_field else f"//{host_field}")
        host = parts.hostname or host_field
        port = parts.port
    except ValueError:
        host = host_field
    if port is None:
        try:
            port = int(event.get("port")) if event.get("port") not in (None, "") else None
        except (TypeError, ValueError):
            port = None

    return make_finding(
        name=name,
        severity=severity,
        target=matched or host_field,
        host=host,
        port=port,
        service="http" if "://" in matched else "",
        tool=tool,
        phase=phase,
        template_id=template_id,
        cvss=cvss,
        cve=cves[0].upper() if cves else "",
        cwe=", ".join(c.upper() if c.upper().startswith("CWE-") else f"CWE-{c}" for c in cwes),
        description=description,
        evidence="\n".join(evidence_lines),
        remediation=remediation,
        refs=refs,
        fingerprint=f"nuclei:{template_id}:{matched}",
        # A template match is a confirmed observation; informational templates
        # (tech detection, exposure notices) stay informational.
        # A template match proves the matcher condition, not exploitability.
        # Only an explicit matcher + extracted evidence is treated as confirmed;
        # CVE/version templates remain "likely" until validated.
        confidence=("informational" if normalize_severity(severity) == "info"
                    else ("confirmed" if (matcher and extracted) else "likely")),
    )


@register
class NucleiTool(BaseTool):
    name = "nuclei"
    label = "Nuclei"
    phase = "vulnerability-analysis"
    description = ("Template-driven CVE, misconfiguration and exposure detection with "
                   "rate-limited, non-destructive checks.")
    binary = "nuclei"
    intrusive = False
    default_options = {
        "rate_limit": config.DEFAULT_RATE,
        "severity": "critical,high,medium,low",
        "templates": "",
        "tags": "",
        "exclude_tags": "",
        "timeout": 600,
        "retries": 1,
        "dast": False,
    }

    # ------------------------------------------------------------------ command
    def _argv(self, ctx: ToolContext, targets_path: str, update_flag: str,
              template_dir: str | None) -> list[str]:
        severity = ",".join(
            s for s in (str(ctx.tool_opt("severity", "critical,high,medium,low") or "")
                        .lower().replace(" ", "").split(",")) if s)
        rate = int(ctx.tool_opt("rate_limit", config.DEFAULT_RATE) or config.DEFAULT_RATE)
        argv = ["-jsonl", "-silent", "-no-color", update_flag,
                "-rate-limit", str(rate), "-l", targets_path]
        if severity:
            argv += ["-severity", severity]
        # `nuclei_tags` is normalized to a list by scanning.sanitize_options, so
        # str() would send a Python list repr ("['cve', 'xss']") and nuclei would
        # match no templates. Flatten either representation to a tag list.
        tags = ",".join(_normalize_list(ctx.tool_opt("tags", "") or ""))
        if tags:
            argv += ["-tags", tags]
        elif ctx.profile == "quick":
            argv += ["-tags", "cve,exposure,misconfig,tech"]
        exclude: list[str] = []
        if ctx.profile == "quick":
            exclude += ["dos", "fuzz", "intrusive", "brute-force"]
        exclude += _normalize_list(ctx.tool_opt("exclude_tags", ""))
        exclude = list(dict.fromkeys(tag.lower() for tag in exclude if tag))
        if exclude:
            argv += ["-etags", ",".join(exclude)]
        try:
            req_timeout = max(3, min(30, int(ctx.tool_opt("request_timeout", 8))))
        except (TypeError, ValueError):
            req_timeout = 8
        try:
            retries = max(0, min(3, int(ctx.tool_opt("retries", 1) or 0)))
        except (TypeError, ValueError):
            retries = 1
        argv += ["-timeout", str(req_timeout), "-retries", str(retries)]
        # Session material is operator-supplied and only used for this scan.
        # Keep values out of command logs and accept only the headers needed by
        # authenticated web/API assessment.
        # Session material from a project HTTP credential (never logged).
        for name, value in session_headers(ctx.options.get("_credential")):
            argv += ["-H", f"{name}: {value}"]
        for raw_header in ctx.tool_opt("extra_headers", []) or []:
            text = str(raw_header or "")
            if ":" not in text:
                continue
            name, value = text.split(":", 1)
            name = name.strip()
            if name.lower() not in {"authorization", "cookie", "x-api-key", "x-auth-token"}:
                continue
            value = value.strip()[:2000]
            if value:
                argv += ["-H", f"{name}: {value}"]
        if str(ctx.tool_opt("dast", "") or "").strip().lower() in {"1", "true", "yes", "on"}:
            argv.append("-dast")
        if template_dir:
            argv += ["-t", template_dir]
        return argv

    # ---------------------------------------------------------------------- run
    def run(self, ctx: ToolContext) -> ToolOutcome:
        started = time.monotonic()
        try:
            target_pairs = _collect_targets(ctx)
            if not target_pairs:
                return ToolOutcome(ok=True, summary={
                    "targets": 0, "matches": 0, "findings": 0, "duration_s": 0.0,
                    "note": "no targets supplied"})
            origin_map = _origin_map(target_pairs)
            targets = [mapped for _original, mapped in target_pairs]

            try:
                targets_path = ctx.write_remote(
                    "nuclei-targets.txt", "\n".join(targets) + "\n")
            except Exception as exc:
                return ToolOutcome(ok=False, error=f"could not stage nuclei targets: {exc}")

            explicit = str(ctx.tool_opt("templates", "") or "").strip()
            budget = ctx.timeout(600)
            result = ExecResult()
            template_choices: list[str | None] = ([explicit] if explicit
                                                else ["/root/nuclei-templates", *TEMPLATE_DIRS, None])
            last_output = ""

            # nuclei v3 rejects -no-update-check; fall back to -disable-update-check.
            for update_flag in ("-disable-update-check", "-no-update-check"):
                flag_supported = True
                for template_dir in template_choices:
                    remaining = int(budget - (time.monotonic() - started))
                    if remaining <= 5:
                        break
                    argv = self._argv(ctx, targets_path, update_flag, template_dir)
                    result = _exec(ctx, argv, remaining, on_line=ctx.on_line("nuclei: "))
                    last_output += result.output or ""
                    low = (result.output or "").lower()
                    if "flag provided but not defined" in low:
                        flag_supported = False
                        break
                    if self._no_templates(low):
                        ctx.log(f"nuclei: no templates at {template_dir or 'default path'}")
                        continue
                    # usable run (with or without matches) - stop retrying
                    return self._finish(ctx, started, last_output, targets, result, origin_map)
                if not flag_supported:
                    continue
                break

            # Templates are absent/unusable: zero results is still a successful run.
            ctx.log("nuclei: no usable templates; continuing with zero results")
            summary = {
                "targets": len(targets), "matches": 0, "findings": 0,
                "duration_s": round(time.monotonic() - started, 2),
                "note": "no nuclei templates available",
            }
            if self._is_missing(result):
                return ToolOutcome(ok=False,
                                   error=f"nuclei is not available: {last_output[-500:]}",
                                   summary=summary)
            return ToolOutcome(summary=summary)
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"nuclei adapter error: {exc}")
            return ToolOutcome(ok=False, error=f"nuclei adapter failed: {exc}",
                               summary={"duration_s": round(time.monotonic() - started, 2)})

    # ------------------------------------------------------------------ helpers
    def _finish(self, ctx: ToolContext, started: float, output: str,
                targets: list[str], result: ExecResult,
                origin_map: dict[str, str] | None = None) -> ToolOutcome:
        findings: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        events = 0
        shared_urls = ctx.shared.setdefault("urls", [])
        if not isinstance(shared_urls, list):
            shared_urls = []
            ctx.shared["urls"] = shared_urls

        for line in output.splitlines():
            event = _parse_event(line)
            if not event:
                continue
            events += 1
            finding = _event_to_finding(event, self.name, self.phase, origin_map)
            if not finding:
                continue
            key = (finding.get("template_id", ""), finding.get("target", ""))
            if key in seen:
                continue
            seen.add(key)
            findings.append(finding)
            matched = str(finding.get("target") or "")
            if matched.startswith(("http://", "https://")) and matched not in shared_urls:
                shared_urls.append(matched)

        summary = {
            "targets": len(targets),
            "matches": events,
            "findings": min(len(findings), MAX_FINDINGS),
            "duration_s": round(time.monotonic() - started, 2),
        }
        truncated = max(0, len(findings) - MAX_FINDINGS)
        if truncated:
            summary["findings_truncated"] = truncated
            findings = findings[:MAX_FINDINGS]
        if result.timed_out:
            summary["timed_out"] = True
        if result.error:
            summary["error"] = result.error[:300]
        if self._is_missing(result):
            return ToolOutcome(ok=False, error=f"nuclei is not available: {result.error or result.output[:300]}",
                               summary=summary)
        return ToolOutcome(findings=findings, summary=summary)

    @staticmethod
    def _no_templates(low: str) -> bool:
        return ("no templates provided" in low or "no templates found" in low
                or "could not find template" in low or "no templates were found" in low)

    @staticmethod
    def _is_missing(result: ExecResult) -> bool:
        text = f"{result.error or ''} {result.output or ''}".lower()
        return result.exit_code == 127 or "not installed" in text or "binary not found" in text
