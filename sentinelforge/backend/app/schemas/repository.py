import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ProjectCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)


class ProjectResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    owner_id: uuid.UUID
    created_at: datetime


class RepositoryConnectRequest(BaseModel):
    """Only GitHub is supported in this phase; GitLab follows the same
    shape and can be added as a second `provider` value without an API
    change (see PHASE2_README.md)."""
    url: str = Field(description="e.g. https://github.com/octocat/Hello-World")
    access_token: str | None = Field(
        default=None,
        description="Optional GitHub personal access token, required for private repos "
        "and recommended to avoid the 60 req/hour unauthenticated rate limit. "
        "Never stored — used only for this request.",
    )

    @field_validator("url")
    @classmethod
    def must_be_github_url(cls, value: str) -> str:
        if "github.com" not in value:
            raise ValueError("Only GitHub URLs are supported in this phase")
        return value


class RepositoryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    provider: str
    url: str
    default_branch: str


class BranchResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    repository_id: uuid.UUID
    name: str
    last_scanned_at: datetime | None


class ScanTriggerRequest(BaseModel):
    branch_id: uuid.UUID


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    branch_id: uuid.UUID
    status: str
    triggered_by: uuid.UUID
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime

    commit_sha: str | None = None
    error_message: str | None = None
    summary: dict | None = None


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    scan_id: uuid.UUID
    type: str
    title: str
    description: str | None
    file_path: str | None
    line_number: int | None
    severity: str
    status: str
    rule_id: str | None
    fingerprint: str | None
    advisory: dict | None = None
