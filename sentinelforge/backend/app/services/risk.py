"""Transparent triage priority; not measured exploitability or business impact."""
from app.models.scan import Finding

SEVERITY = {"NONE": 0, "LOW": 25, "MEDIUM": 50, "HIGH": 75, "CRITICAL": 95, "UNKNOWN": 50}
RANK = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
ACTIVE = {"OPEN", "ACKNOWLEDGED"}


def priority(finding: Finding) -> dict:
    advisory = finding.advisory or {}
    cvss = advisory.get("cvss_score")
    published = isinstance(cvss, (int, float)) and not isinstance(cvss, bool) and 0 <= cvss <= 10
    base = round(cvss * 10, 1) if published else SEVERITY.get(finding.severity, 50)
    return {
        "score": base,
        "severity": finding.severity,
        "basis": "Published CVSS × 10" if published else (
            "Unknown severity: review priority, not a severity estimate" if finding.severity not in RANK
            else "Rule severity mapped to triage priority"),
        "active": finding.status in ACTIVE,
        "confidence": "published advisory" if published else "unrated" if finding.severity not in RANK else "heuristic",
        "unmeasured": ["exploitability", "exposure", "business impact", "reachability"],
    }


def posture(findings):
    counts = {s: 0 for s in SEVERITY}
    active = [f for f in findings if f.status in ACTIVE]
    for f in active:
        counts[f.severity if f.severity in counts else "UNKNOWN"] += 1
    # Worst active priority, not an arbitrary sum inflated by duplicates.
    return {"priority": max((priority(f)["score"] for f in active), default=0),
            "severity_counts": counts, "active": len(active),
            "closed": len(findings) - len(active), "total": len(findings)}


DEFAULT_POLICY = {"min_severity": "HIGH", "require_complete_intelligence": True}


def evaluate_gate(scan, findings, policy=None):
    policy = policy or DEFAULT_POLICY
    active = [f for f in findings if f.status in ACTIVE]
    threshold = RANK[policy["min_severity"]]
    violations = [str(f.id) for f in active if RANK.get(f.severity, -1) >= threshold]
    reasons = []
    metadata = scan.summary or {}
    coverage = metadata.get("vulnerability_intelligence") or {}
    if scan.status != "COMPLETED":
        reasons.append("Scan has not completed successfully")
    if metadata.get("demo"):
        reasons.append("Synthetic demo evidence cannot authorize deployment")
    if violations:
        reasons.append(f"{len(violations)} active findings meet the configured threshold")
    if any(f.severity not in RANK for f in active):
        reasons.append("One or more active findings require severity review")
    if metadata.get("archive_truncated") or metadata.get("findings_truncated"):
        reasons.append("Scan limits reached; scan evidence is incomplete")
    if policy["require_complete_intelligence"] and (
        coverage.get("status") not in {"COMPLETE", "NOT_APPLICABLE"}
        or coverage.get("unresolved_entries", 0) or coverage.get("ignored_option_lines", 0)
        or metadata.get("skipped_files_or_parse_errors", 0)
        or metadata.get("inventory_truncated", False)
    ):
        reasons.append("Scan coverage is incomplete or contains unsupported entries")
    return {"decision": "BLOCK" if reasons else "PASS", "reasons": reasons,
            "violation_ids": violations, "policy": policy,
            "scope": "Supported static rules and declared PyPI pins only"}
