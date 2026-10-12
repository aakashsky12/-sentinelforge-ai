import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.audit.service import record_audit_event
from app.database import get_db
from app.models.project import Project
from app.models.user import RoleName, User
from app.schemas.repository import ProjectCreateRequest, ProjectResponse
from app.security.ownership import get_owned_project_or_404
from app.security.rbac import get_current_user, require_role

router = APIRouter(prefix="/projects", tags=["projects"])

# PROJECT_MANAGER is intentionally excluded here — per the role design,
# managers get read access to posture/dashboards but don't create or
# modify projects/repositories/scans.
CAN_MANAGE_PROJECTS = require_role(RoleName.ADMIN, RoleName.SECURITY_ANALYST, RoleName.DEVELOPER)


@router.post("", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
def create_project(
    request: ProjectCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(CAN_MANAGE_PROJECTS),
) -> Project:
    project = Project(name=request.name, owner_id=current_user.id)
    db.add(project)
    db.flush()
    record_audit_event(
        db, user_id=current_user.id, action="project.create", entity_type="project", entity_id=project.id
    )
    db.commit()
    db.refresh(project)
    return project


@router.get("", response_model=list[ProjectResponse])
def list_projects(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[Project]:
    """ADMIN sees every project; everyone else sees only what they own.
    (Team-based project membership beyond ownership is a natural Phase 2+
    extension, noted in PHASE2_README.md — kept out to avoid over-scoping
    this phase.)"""
    query = db.query(Project)
    if current_user.role.name != RoleName.ADMIN.value:
        query = query.filter(Project.owner_id == current_user.id)
    return query.order_by(Project.created_at.desc()).all()


@router.get("/{project_id}", response_model=ProjectResponse)
def get_project(
    project_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Project:
    return get_owned_project_or_404(db, project_id, current_user)
