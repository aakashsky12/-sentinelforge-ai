import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.audit.service import record_audit_event
from app.database import get_db
from app.models.project import Branch, Repository, Project
from app.models.scan import Scan, ScanStatus
from app.models.user import User, RoleName
from app.schemas.repository import ScanResponse, ScanTriggerRequest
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
    """Creates a scan record in PENDING status.

    NOTE — Phase boundary: this phase intentionally stops at persisting the
    scan request. Phase 3 introduces the Celery task queue and the actual
    scanner engines (code/dependency/secret/...) that pick up PENDING scans,
    run them asynchronously, move status through RUNNING -> COMPLETED, and
    populate Findings. Creating the record now means the API contract for
    "trigger a scan" is already stable before that engine exists.
    """
    branch = _get_branch_with_ownership_check(db, request.branch_id, current_user)

    scan = Scan(
        branch_id=branch.id,
        status=ScanStatus.PENDING.value,
        triggered_by=current_user.id,
    )
    db.add(scan)
    db.flush()

    branch.last_scanned_at = datetime.now(timezone.utc)
    db.add(branch)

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
