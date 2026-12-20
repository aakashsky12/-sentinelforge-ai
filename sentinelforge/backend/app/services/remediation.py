"""Human-reviewed remediation, with optional opt-in hosted AI.

No repository source, paths, credentials, or arbitrary user prompt are transmitted.
AI output is text only, never executed or applied.
"""
import json
import httpx
from app.core.config import settings

GUIDANCE = {
    "SECRET": ["Rotate or revoke a confirmed exposed credential immediately.", "Replace hardcoded values with a secret manager or environment variable.", "Review repository history and access logs; rescan after remediation."],
    "CODE": ["Review the flagged call and trace whether untrusted data can reach it.", "Use a safe parser or explicit argument list instead of dynamic execution where possible.", "Write regression tests and rerun the scanner."],
    "DEPENDENCY": ["Review the advisory and compatibility constraints.", "Update or pin a supported package version; test the resolved environment.", "Rescan; a candidate fixed version only addresses the cited advisory."],
    "CONTAINER": ["Review the image and Dockerfile configuration.", "Pin a reviewed image digest and use a non-root runtime.", "Rebuild and verify the runtime security configuration."],
    "IAC": ["Review the flagged resource and intended access boundary.", "Use least privilege and restrict public exposure.", "Validate configuration and rescan before deployment."],
    "API": ["Review the affected endpoint or API definition.", "Require appropriate authentication and authorization; use HTTPS.", "Add negative authorization tests and rescan."],
}


def recommendation(finding, use_ai=False):
    steps = list(GUIDANCE.get(finding.type, ["Review the finding and verify the proposed change."]))
    advisory = finding.advisory or {}
    if advisory.get("fixed_versions"):
        steps.insert(0, "Advisory fixed-version candidates: " + ", ".join(advisory["fixed_versions"][:10]) + ". Verify compatibility and other advisories.")
    result = {"mode": "rules", "steps": steps,
              "disclaimer": "Suggestion only. No code was modified. Review evidence, test and rescan."}
    if not use_ai:
        return result
    if not settings.OPENAI_API_KEY or not settings.OPENAI_MODEL:
        return {**result, "ai_status": "not_configured"}
    # Do not include untrusted repository text. Only enumerated fields and numeric values.
    category = finding.type if finding.type in GUIDANCE else "CODE"
    severity = finding.severity if finding.severity in {"NONE","LOW","MEDIUM","HIGH","CRITICAL","UNKNOWN"} else "UNKNOWN"
    context = {"category": category, "severity": severity, "known_advisory": bool(advisory)}
    try:
        with httpx.Client(timeout=18, follow_redirects=False) as client:
            response = client.post("https://api.openai.com/v1/responses",
                headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"},
                json={"model": settings.OPENAI_MODEL, "store": False, "max_output_tokens": 400,
                      "instructions": "You are a defensive software security reviewer. Give concise safe remediation and validation steps for the given category. Do not invent a CVE, file, version, exploit, proof, or patch. Distinguish uncertainty. Never request credentials or run commands.",
                      "input": json.dumps(context)})
            response.raise_for_status()
            body = response.json()
        parts = [part["text"] for item in body.get("output", []) if item.get("type") == "message"
                 for part in item.get("content", []) if part.get("type") == "output_text" and isinstance(part.get("text"), str)]
        note = "\n".join(parts).strip()[:4000]
        if not note:
            raise ValueError("Empty AI response")
        return {**result, "mode": "ai-assisted", "ai_status": "generated", "ai_note": note}
    except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError):
        return {**result, "ai_status": "unavailable"}
