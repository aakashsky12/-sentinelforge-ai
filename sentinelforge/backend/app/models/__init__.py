"""
Importing every model here ensures they are all registered on
`Base.metadata` before Alembic autogenerate or `create_all()` runs.
"""
from app.models.audit import AuditLog, Notification  # noqa: F401
from app.models.project import Branch, Project, Repository  # noqa: F401
from app.models.risk import RemediationSuggestion, RiskScore, SecurityPolicy  # noqa: F401
from app.models.scan import Finding, Scan  # noqa: F401
from app.models.supply_chain import (  # noqa: F401
    APIResource,
    Container,
    Dependency,
    DependencyRelationship,
    FindingVulnerability,
    IaCResource,
    Secret,
    Vulnerability,
)
from app.models.user import AuthSession, Role, User  # noqa: F401
