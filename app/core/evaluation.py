"""Evidence-backed finding evaluation.

This module deliberately does not claim exploitability. It converts the scanner's
observation/validation metadata into a consistent triage score that reports can
explain. The score is a prioritization aid, not CVSS and never replaces analyst
review.
"""
from __future__ import annotations

from typing import Any

VALIDATION_RANK = {
    "not_applicable": 0.10,
    "observed": 0.45,
    "correlated": 0.70,
    "validated": 1.00,
}
CONFIDENCE_FACTOR = {
    "informational": 0.35,
    "likely": 0.75,
    "confirmed": 1.00,
}
SEVERITY_WEIGHT = {
    "info": 5.0,
    "low": 20.0,
    "medium": 45.0,
    "high": 70.0,
    "critical": 90.0,
}


def _text(value: Any, limit: int = 8000) -> str:
    return str(value or "")[:limit].lower()


def evidence_quality(finding: dict[str, Any]) -> tuple[float, str]:
    """Return an explainable evidence multiplier and short reason."""
    evidence = _text(finding.get("evidence")).strip()
    method = _text(finding.get("validation_method"), 500)
    status = str(finding.get("validation_status") or "observed")
    direct_markers = ("read-only", "safe nmap", "http response", "matcher",
                      "confirmation output", "package inventory", "direct probe")
    if status == "validated" and evidence and any(marker in method
                                     for marker in direct_markers):
        return 1.0, "direct safe verification evidence"
    if status == "validated":
        return 0.90, "adapter marked validated; direct evidence should be reviewed"
    if status == "correlated" and (finding.get("cve") or finding.get("cvss")):
        return 0.78, "version/template correlation with vulnerability metadata"
    if evidence:
        return 0.60, "tool observation with retained evidence"
    return 0.30, "finding has little retained evidence"


def evaluate_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Annotate a finding with bounded evaluation metadata and risk_score.

    Validation requires retained evidence and an explicit method. Correlation
    and unsubstantiated adapter assertions cannot establish confirmation.
    """
    result = dict(finding)
    status = result.get("validation_status")
    if status not in VALIDATION_RANK:
        status = "observed"
    confidence = result.get("confidence")
    if confidence not in CONFIDENCE_FACTOR:
        confidence = "likely"
    if status == "validated" and not (str(result.get("evidence") or "").strip()
                                      and str(result.get("validation_method") or "").strip()):
        status = "observed"
    if status != "validated" and confidence == "confirmed":
        confidence = "likely"
    result.update(validation_status=status, confidence=confidence)
    severity = str(result.get("severity") or "info").lower()
    base = SEVERITY_WEIGHT.get(severity, SEVERITY_WEIGHT["info"])
    quality, reason = evidence_quality(result)
    score = round(max(0.0, min(100.0, base * (0.45 + 0.55 * VALIDATION_RANK[status])
                                      * CONFIDENCE_FACTOR[confidence] * quality)), 1)
    result["risk_score"] = score
    result["evaluation_reason"] = reason
    result["evaluation_version"] = "evidence-v2"
    return result


def evaluate_summary(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize validation/evaluation coverage for scan reports."""
    statuses = {key: 0 for key in VALIDATION_RANK}
    confidence = {key: 0 for key in CONFIDENCE_FACTOR}
    scores: list[float] = []
    for finding in findings or []:
        item = evaluate_finding(finding)
        statuses[item["validation_status"]] += 1
        confidence[item["confidence"]] += 1
        scores.append(float(item["risk_score"]))
    return {
        "version": "evidence-v2",
        "validation_counts": statuses,
        "confidence_counts": confidence,
        "evaluated_findings": len(scores),
        "mean_risk_score": round(sum(scores) / len(scores), 1) if scores else 0.0,
        "max_risk_score": max(scores) if scores else 0.0,
    }
