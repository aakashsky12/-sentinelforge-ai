import uuid

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.project import Project
from app.models.user import RoleName, User


def get_owned_project_or_404(db: Session, project_id: uuid.UUID, current_user: User) -> Project:
    """Fetch a project, enforcing that only its owner or an ADMIN can see it.

    Returns 404 (not 403) for a project owned by someone else — this avoids
    leaking whether a given project ID exists to users who have no
    relationship to it.
    """
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")

    if project.owner_id != current_user.id and current_user.role.name != RoleName.ADMIN.value:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")

    return project
