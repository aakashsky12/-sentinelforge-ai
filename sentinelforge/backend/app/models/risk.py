import uuid
from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.db_types import GUID, PortableJSON


class RiskScore(Base):
    """One-to-one with Finding. `explanation` stores the breakdown so the
    dashboard/AI can show *why* a score is what it is, not just the number."""
    __tablename__ = "risk_scores"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"), unique=True, nullable=False)

    severity_component: Mapped[float] = mapped_column(Float, nullable=False)
    exploitability_component: Mapped[float] = mapped_column(Float, nullable=False)
    exposure_component: Mapped[float] = mapped_column(Float, nullable=False)
    business_impact_component: Mapped[float] = mapped_column(Float, nullable=False)
    reachability_component: Mapped[float] = mapped_column(Float, nullable=False)
    final_score: Mapped[float] = mapped_column(Float, nullable=False, index=True)

    explanation: Mapped[dict] = mapped_column(PortableJSON, nullable=False, default=dict)


class RemediationSuggestion(Base):
    __tablename__ = "remediation_suggestions"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"), nullable=False, index=True)
    proposed_patch: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)  # pending|approved|rejected
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SecurityPolicy(Base):
    """Policy-as-code: e.g. {"min_severity": "CRITICAL", "internet_exposed": true} -> action=block."""
    __tablename__ = "security_policies"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"), nullable=False, index=True)
    rule_definition: Mapped[dict] = mapped_column(PortableJSON, nullable=False)
    action: Mapped[str] = mapped_column(String(20), nullable=False)  # pass | warn | block
