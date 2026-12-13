import uuid

from sqlalchemy import Boolean, Float, ForeignKey, String
from app.db_types import GUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class Vulnerability(Base):
    """Canonical vulnerability intelligence, decoupled from findings so a feed
    update never requires touching the core scanning/application code."""
    __tablename__ = "vulnerabilities"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    cve_id: Mapped[str | None] = mapped_column(String(50), unique=True, nullable=True, index=True)
    cwe_id: Mapped[str | None] = mapped_column(String(50), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    description: Mapped[str | None] = mapped_column(String(4000), nullable=True)
    affected_package: Mapped[str | None] = mapped_column(String(255), nullable=True)
    affected_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    exploit_available: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class FindingVulnerability(Base):
    """Join table: a finding may correlate to one or more known vulnerabilities."""
    __tablename__ = "finding_vulnerabilities"

    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"), primary_key=True)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("vulnerabilities.id"), primary_key=True)


class Dependency(Base):
    __tablename__ = "dependencies"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(100), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(50), nullable=False)  # npm | pypi | maven ...


class DependencyRelationship(Base):
    """Self-referencing edges used to build the supply-chain risk graph
    (Application -> Library A -> Library B -> Vulnerable Library C)."""
    __tablename__ = "dependency_relationships"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    parent_dependency_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("dependencies.id"), nullable=False, index=True)
    child_dependency_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("dependencies.id"), nullable=False, index=True)


class Secret(Base):
    """Never stores the raw secret value — only a masked representation."""
    __tablename__ = "secrets"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"), nullable=False, index=True)
    masked_value: Mapped[str] = mapped_column(String(100), nullable=False)  # e.g. "sk_live_****1234"
    secret_type: Mapped[str] = mapped_column(String(100), nullable=False)  # api_key | password | private_key ...
    is_remediated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class Container(Base):
    __tablename__ = "containers"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"), nullable=False, index=True)
    image_name: Mapped[str] = mapped_column(String(255), nullable=False)
    dockerfile_path: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    security_score: Mapped[float | None] = mapped_column(Float, nullable=True)


class APIResource(Base):
    __tablename__ = "apis"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"), nullable=False, index=True)
    openapi_spec_ref: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    security_score: Mapped[float | None] = mapped_column(Float, nullable=True)


class IaCResource(Base):
    __tablename__ = "iac_resources"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(100), nullable=False)  # terraform | k8s | compose
    file_path: Mapped[str] = mapped_column(String(1000), nullable=False)
    misconfig_summary: Mapped[str | None] = mapped_column(String(2000), nullable=True)
