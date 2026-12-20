"""Project-scoped posture, triage, audit, policy, reports and remediation."""
import csv
import io
import json
import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit.service import record_audit_event
from app.database import get_db
from app.models.audit import AuditLog, Notification
from app.models.project import Branch, Project, Repository
from app.models.risk import RemediationSuggestion, SecurityPolicy
from app.models.scan import Finding, Scan
from app.models.user import RoleName, User
from app.schemas.repository import FindingResponse
from app.security.ownership import get_owned_project_or_404
from app.security.rbac import get_current_user
from app.services.risk import DEFAULT_POLICY, evaluate_gate, posture, priority
from app.services.remediation import recommendation
from .projects import CAN_MANAGE_PROJECTS
from .scans import get_scan

router = APIRouter(tags=["security workspace"])


def findings_for(db, scan_id):
    return db.query(Finding).filter(Finding.scan_id == scan_id).order_by(Finding.id).all()


def finding_for(db, finding_id, user):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    get_scan(finding.scan_id, db, user)
    return finding


def policy_for(db, project_id):
    row = db.query(SecurityPolicy).filter_by(project_id=project_id).order_by(SecurityPolicy.id).first()
    return row.rule_definition if row else dict(DEFAULT_POLICY)


def scan_policy(db, scan):
    branch = db.get(Branch, scan.branch_id)
    return policy_for(db, branch.repository.project_id)


def serialize(f):
    return {**FindingResponse.model_validate(f).model_dump(mode="json"), "risk": priority(f)}


@router.get("/workspace")
def workspace(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    projects = db.query(Project)
    if user.role.name != RoleName.ADMIN.value:
        projects = projects.filter(Project.owner_id == user.id)
    rows = projects.order_by(Project.created_at.desc()).all()
    output, all_findings = [], []
    for project in rows:
        repositories = []
        for repo in project.repositories:
            branches = []
            for branch in repo.branches:
                scans = db.query(Scan).filter_by(branch_id=branch.id)
                latest = scans.order_by(Scan.created_at.desc(), Scan.id.desc()).first()
                complete = scans.filter_by(status="COMPLETED").order_by(Scan.created_at.desc(), Scan.id.desc()).first()
                findings = findings_for(db, complete.id) if complete else []
                all_findings.extend(findings)
                branches.append({"id": str(branch.id), "name": branch.name,
                                 "latest_scan_id": str(latest.id) if latest else None,
                                 "latest_status": latest.status if latest else None,
                                 "evidence_scan_id": str(complete.id) if complete else None,
                                 "posture": posture(findings),
                                 "gate": evaluate_gate(latest, findings_for(db, latest.id), policy_for(db, project.id)) if latest else None})
            repositories.append({"id": str(repo.id), "url": repo.url, "provider": repo.provider,
                                 "default_branch": repo.default_branch, "branches": branches})
        output.append({"id": str(project.id), "name": project.name, "repositories": repositories,
                       "policy": policy_for(db, project.id)})
    return {"projects": output, "posture": posture(all_findings), "scope": "Latest completed scan per branch; historical results excluded"}


@router.get("/scans/{scan_id}/posture")
def scan_posture(scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = get_scan(scan_id, db, user)
    findings = findings_for(db, scan.id)
    return {**posture(findings), "gate": evaluate_gate(scan, findings, scan_policy(db, scan)), "coverage": scan.summary}


@router.get("/scans/{scan_id}/gate")
def gate(scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = get_scan(scan_id, db, user)
    return evaluate_gate(scan, findings_for(db, scan.id), scan_policy(db, scan))


class PolicyInput(BaseModel):
    min_severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
    require_complete_intelligence: bool = True


@router.put("/projects/{project_id}/policy")
def set_policy(project_id: uuid.UUID, body: PolicyInput, db: Session = Depends(get_db), user: User = Depends(CAN_MANAGE_PROJECTS)):
    get_owned_project_or_404(db, project_id, user)
    row = db.query(SecurityPolicy).filter_by(project_id=project_id).order_by(SecurityPolicy.id).first()
    if not row:
        row = SecurityPolicy(project_id=project_id, action="block", rule_definition=body.model_dump())
        db.add(row)
    else:
        row.rule_definition = body.model_dump()
    record_audit_event(db, user_id=user.id, action="policy.update", entity_type="project", entity_id=project_id,
                       metadata=body.model_dump())
    db.commit()
    return body.model_dump()


class TriageInput(BaseModel):
    status: Literal["OPEN", "ACKNOWLEDGED", "FIXED", "DISMISSED"]
    reason: str = Field(min_length=5, max_length=500)


@router.patch("/findings/{finding_id}")
def triage(finding_id: uuid.UUID, body: TriageInput, db: Session = Depends(get_db), user: User = Depends(CAN_MANAGE_PROJECTS)):
    finding = finding_for(db, finding_id, user)
    old = finding.status
    finding.status = body.status
    record_audit_event(db, user_id=user.id, action="finding.triage", entity_type="finding", entity_id=finding.id,
                       metadata={"from": old, "to": body.status, "reason": body.reason})
    db.commit()
    return serialize(finding)


class SuggestInput(BaseModel):
    use_ai: bool = False


def suggestion_response(row):
    try:
        content = json.loads(row.proposed_patch)
    except (TypeError, ValueError):
        content = {"mode": "legacy", "steps": [row.proposed_patch]}
    return {"id": str(row.id), "finding_id": str(row.finding_id), "status": row.status,
            "content": content, "reviewed_at": row.reviewed_at, "reviewed_by": str(row.reviewed_by) if row.reviewed_by else None}


@router.get("/findings/{finding_id}/suggestions")
def suggestions(finding_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    finding_for(db, finding_id, user)
    return [suggestion_response(s) for s in db.query(RemediationSuggestion).filter_by(finding_id=finding_id).all()]


@router.post("/findings/{finding_id}/suggestions", status_code=201)
def suggest(finding_id: uuid.UUID, body: SuggestInput, db: Session = Depends(get_db), user: User = Depends(CAN_MANAGE_PROJECTS)):
    finding = finding_for(db, finding_id, user)
    if db.query(RemediationSuggestion).filter_by(finding_id=finding_id).count() >= 10:
        raise HTTPException(409, "Suggestion limit reached")
    result = recommendation(finding, body.use_ai)
    row = RemediationSuggestion(finding_id=finding.id, proposed_patch=json.dumps(result), status="pending")
    db.add(row)
    db.flush()
    record_audit_event(db, user_id=user.id, action="remediation.propose", entity_type="finding", entity_id=finding.id,
                       metadata={"mode": result["mode"]})
    db.commit()
    return suggestion_response(row)


class ReviewInput(BaseModel):
    decision: Literal["approved", "rejected"]


@router.patch("/suggestions/{suggestion_id}")
def review(suggestion_id: uuid.UUID, body: ReviewInput, db: Session = Depends(get_db), user: User = Depends(CAN_MANAGE_PROJECTS)):
    row = db.get(RemediationSuggestion, suggestion_id)
    if not row:
        raise HTTPException(404, "Suggestion not found")
    finding_for(db, row.finding_id, user)
    changed = db.query(RemediationSuggestion).filter_by(id=row.id, status="pending").update(
        {"status": body.decision, "reviewed_by": user.id, "reviewed_at": datetime.now(timezone.utc)})
    if not changed:
        raise HTTPException(409, "Suggestion already reviewed")
    record_audit_event(db, user_id=user.id, action="remediation.review", entity_type="finding", entity_id=row.finding_id,
                       metadata={"decision": body.decision, "suggestion_id": str(row.id)})
    db.commit()
    db.refresh(row)
    return suggestion_response(row)


@router.get("/scans/{scan_id}/report")
def report(scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = get_scan(scan_id, db, user)
    findings = findings_for(db, scan_id)
    return {"scan_id": str(scan.id), "status": scan.status, "commit_sha": scan.commit_sha, "coverage": scan.summary,
            "posture": posture(findings), "gate": evaluate_gate(scan, findings, scan_policy(db, scan)),
            "findings": [serialize(f) for f in findings]}


def csv_cell(value):
    s = "" if value is None else str(value)
    return "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) or s.startswith(("\t", "\r", "\n")) else s


@router.get("/scans/{scan_id}/report.csv")
def report_csv(scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    get_scan(scan_id, db, user)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Severity", "Category", "Title", "File", "Line", "Status", "Priority", "Advisory", "Candidate fixed versions"])
    for f in findings_for(db, scan_id):
        a = f.advisory or {}
        writer.writerow([csv_cell(x) for x in (f.severity, f.type, f.title, f.file_path, f.line_number, f.status,
                                               priority(f)["score"], a.get("id"), ", ".join(a.get("fixed_versions") or []))])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="sentinelforge-findings.csv"'})


@router.get("/scans/{scan_id}/sbom")
def sbom(scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = get_scan(scan_id, db, user)
    summary = scan.summary or {}
    if "package_inventory" not in summary:
        raise HTTPException(409, "No dependency inventory for this historical or incomplete scan; rescan")
    return {"scan_id": str(scan.id), "format": "SentinelForge declared-dependency inventory v1",
            "scope": "Declared exact pins, not installed or complete transitive components",
            "components": summary["package_inventory"], "truncated": summary.get("inventory_truncated", False)}


@router.get("/audit")
def audit(limit: int = Query(100, ge=1, le=200), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    query = db.query(AuditLog)
    if user.role.name != RoleName.ADMIN.value:
        query = query.filter(AuditLog.user_id == user.id)
    return [{"action": r.action, "entity_type": r.entity_type, "entity_id": r.entity_id,
             "created_at": r.created_at, "metadata": r.metadata_}
            for r in query.order_by(AuditLog.created_at.desc()).limit(limit)]


@router.get("/notifications")
def notifications(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return [{"id": str(n.id), "message": n.message, "is_read": n.is_read, "created_at": n.created_at}
            for n in db.query(Notification).filter_by(user_id=user.id).order_by(Notification.created_at.desc()).limit(100)]


@router.patch("/notifications/{notification_id}/read")
def read_notification(notification_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    row = db.query(Notification).filter_by(id=notification_id, user_id=user.id).first()
    if not row:
        raise HTTPException(404, "Notification not found")
    row.is_read = True
    db.commit()
    return {"is_read": True}
