import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import case
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit.service import record_audit_event
from app.database import get_db
from app.models.project import Branch, Repository, Project
from app.models.scan import Finding, Scan, ScanStatus
from app.models.user import User, RoleName
from app.schemas.repository import FindingResponse, ScanResponse, ScanTriggerRequest
from app.security.ownership import get_owned_project_or_404
from app.security.rbac import get_current_user

from .projects import CAN_MANAGE_PROJECTS

router = APIRouter(prefix="/scans", tags=["scans"])


def _get_branch_with_ownership_check(db: Session, branch_id: uuid.UUID, current_user: User) -> Branch:
    branch = db.get(Branch, branch_id)
    if branch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Branch not found")
    get_owned_project_or_404(db, branch.repository.project_id, current_user)
    return branch


@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def trigger_scan(
    request: ScanTriggerRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(CAN_MANAGE_PROJECTS),
) -> Scan:
    """Persist a scan for the independent database-backed worker."""
    branch = _get_branch_with_ownership_check(db, request.branch_id, current_user)

    if branch.repository.provider != "github":
        raise HTTPException(400, "Demo repositories cannot be scanned online")

    if db.query(Scan).filter(Scan.branch_id==branch.id,Scan.status.in_(["PENDING","RUNNING"])).first():
        raise HTTPException(409, "A scan is already pending or running for this branch")
    scan = Scan(
        branch_id=branch.id,
        status=ScanStatus.PENDING.value,
        triggered_by=current_user.id,
    )
    try:
        db.add(scan)
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "A scan is already pending or running for this branch") from None

    record_audit_event(
        db, user_id=current_user.id, action="scan.trigger", entity_type="scan", entity_id=scan.id
    )
    db.commit()
    db.refresh(scan)
    return scan


@router.get("", response_model=list[ScanResponse])
def list_scans(
    branch_id: uuid.UUID | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[Scan]:
    query = (db.query(Scan)
             .join(Branch, Scan.branch_id == Branch.id)
             .join(Repository, Branch.repository_id == Repository.id)
             .join(Project, Repository.project_id == Project.id))
    if current_user.role.name != RoleName.ADMIN.value:
        query = query.filter(Project.owner_id == current_user.id)
    if branch_id is not None:
        _get_branch_with_ownership_check(db, branch_id, current_user)
        query = query.filter(Scan.branch_id == branch_id)
    return query.order_by(Scan.created_at.desc()).all()


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    _get_branch_with_ownership_check(db, scan.branch_id, current_user)
    return scan


@router.get("/{scan_id}/findings", response_model=list[FindingResponse])
def list_findings(scan_id: uuid.UUID, offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=200), db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    get_scan(scan_id, db, current_user)
    return db.query(Finding).filter_by(scan_id=scan_id).order_by(case({"CRITICAL":0,"HIGH":1,"MEDIUM":2,"UNKNOWN":3,"LOW":4,"NONE":5},value=Finding.severity,else_=3),Finding.id).offset(offset).limit(limit).all()
