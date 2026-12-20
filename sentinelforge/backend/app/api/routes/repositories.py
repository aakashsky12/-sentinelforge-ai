import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.audit.service import record_audit_event
from app.database import get_db
from app.integrations import github
from app.models.project import Branch, Repository
from app.models.user import User
from app.schemas.repository import BranchResponse, RepositoryConnectRequest, RepositoryResponse
from app.security.ownership import get_owned_project_or_404
from app.security.rbac import get_current_user

from .projects import CAN_MANAGE_PROJECTS

router = APIRouter(tags=["repositories"])


async def _sync_branches_from_github(db: Session, repository: Repository, access_token: str | None) -> list[Branch]:
    """Fetch the current branch list from GitHub and upsert it into our DB.
    Branches that exist in our DB but were deleted upstream are left as-is
    (soft — we don't silently delete scan history tied to a branch)."""
    owner, repo_name = github.parse_github_url(repository.url)
    try:
        remote_branches = await github.fetch_branches(owner, repo_name, access_token)
    except github.RepositoryNotAccessible as exc:
        raise github.to_http_exception(exc) from exc

    existing = {b.name: b for b in db.query(Branch).filter(Branch.repository_id == repository.id).all()}
    remote_names = {b["name"] for b in remote_branches}

    for name in remote_names - existing.keys():
        db.add(Branch(repository_id=repository.id, name=name))

    db.flush()
    return db.query(Branch).filter(Branch.repository_id == repository.id).all()


@router.post(
    "/projects/{project_id}/repositories",
    response_model=RepositoryResponse,
    status_code=status.HTTP_201_CREATED,
)
async def connect_repository(
    project_id: uuid.UUID,
    request: RepositoryConnectRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(CAN_MANAGE_PROJECTS),
) -> Repository:
    project = get_owned_project_or_404(db, project_id, current_user)

    try:
        owner, repo_name = github.parse_github_url(request.url)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    canonical_key = f"{owner}/{repo_name}".lower()
    if db.query(Repository).filter_by(project_id=project.id,canonical_key=canonical_key).first():
        raise HTTPException(409, "Repository already connected to this project")
    try:
        metadata = await github.fetch_repository_metadata(owner, repo_name, request.access_token)
    except github.RepositoryNotAccessible as exc:
        raise github.to_http_exception(exc) from exc

    if metadata.get("private") or metadata.get("visibility") in {"private", "internal"}:
        raise HTTPException(400, "Private repository scanning is not supported; connect a public repository")
    repository = Repository(
        project_id=project.id,
        provider="github",
        url=request.url.strip(),
        canonical_key=canonical_key,
        default_branch=metadata.get("default_branch", "main"),
    )
    try:
        db.add(repository)
        db.flush()
        await _sync_branches_from_github(db, repository, request.access_token)
    except IntegrityError:
        db.rollback()
        raise HTTPException(409,"Repository already connected to this project") from None

    record_audit_event(
        db,
        user_id=current_user.id,
        action="repository.connect",
        entity_type="repository",
        entity_id=repository.id,
        metadata={"url": request.url, "project_id": str(project.id)},
    )
    db.commit()
    db.refresh(repository)
    return repository


@router.get("/projects/{project_id}/repositories", response_model=list[RepositoryResponse])
def list_repositories(
    project_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[Repository]:
    get_owned_project_or_404(db, project_id, current_user)  # ownership check, 404s if not permitted
    return db.query(Repository).filter(Repository.project_id == project_id).all()


def _get_repository_or_404(db: Session, repository_id: uuid.UUID, current_user: User) -> Repository:
    repository = db.get(Repository, repository_id)
    if repository is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")
    get_owned_project_or_404(db, repository.project_id, current_user)  # enforces ownership via parent project
    return repository


@router.get("/repositories/{repository_id}/branches", response_model=list[BranchResponse])
def list_branches(
    repository_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[Branch]:
    _get_repository_or_404(db, repository_id, current_user)
    return db.query(Branch).filter(Branch.repository_id == repository_id).all()


@router.post("/repositories/{repository_id}/sync", response_model=list[BranchResponse])
async def sync_repository_branches(
    repository_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(CAN_MANAGE_PROJECTS),
) -> list[Branch]:
    """Re-fetch the branch list from GitHub — call this if branches were
    added/renamed upstream since the repo was connected."""
    repository = _get_repository_or_404(db, repository_id, current_user)
    if repository.provider != "github":
        raise HTTPException(400, "Demo repositories cannot be synchronized")
    branches = await _sync_branches_from_github(db, repository, access_token=None)
    record_audit_event(
        db, user_id=current_user.id, action="repository.sync", entity_type="repository", entity_id=repository.id
    )
    db.commit()
    return branches
