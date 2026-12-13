from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow():
    return datetime.now(UTC)


def new_uuid():
    return str(uuid4())






class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    request_key: Mapped[str | None] = mapped_column(String(80), unique=True, nullable=True)
    title: Mapped[str] = mapped_column(String(200), default="Recruitment message review")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    run_status: Mapped[str] = mapped_column(String(24), default="queued")
    assessment_state: Mapped[str] = mapped_column(String(40), default="insufficient_evidence")
    archived: Mapped[bool] = mapped_column(default=False)
    input_kind: Mapped[str] = mapped_column(String(10), default="text")
    artifacts: Mapped[list["Artifact"]] = relationship(back_populates="investigation", cascade="all, delete-orphan")
    claims: Mapped[list["Claim"]] = relationship(back_populates="investigation", cascade="all, delete-orphan")
    evidence: Mapped[list["Evidence"]] = relationship(back_populates="investigation", cascade="all, delete-orphan")
    signals: Mapped[list["Signal"]] = relationship(back_populates="investigation", cascade="all, delete-orphan")
    assessments: Mapped[list["Assessment"]] = relationship(back_populates="investigation", cascade="all, delete-orphan")
    runs: Mapped[list["CollectionRun"]] = relationship(back_populates="investigation", cascade="all, delete-orphan")
    screenshots: Mapped[list["Screenshot"]] = relationship(back_populates="investigation", cascade="all, delete-orphan")
    ai_verdicts: Mapped[list["AIVerdict"]] = relationship(back_populates="investigation", cascade="all, delete-orphan")
    link_checks: Mapped[list["LinkCheck"]] = relationship(back_populates="investigation", cascade="all, delete-orphan")


class Artifact(Base):
    __tablename__ = "artifacts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(40))
    origin: Mapped[str] = mapped_column(String(24), default="user_provided")
    retained: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    investigation: Mapped[Investigation] = relationship(back_populates="artifacts")
    claims: Mapped[list["Claim"]] = relationship(back_populates="artifact")
    evidence: Mapped[list["Evidence"]] = relationship(back_populates="artifact")


class Claim(Base):
    __tablename__ = "claims"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    artifact_id: Mapped[str | None] = mapped_column(ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True)
    text: Mapped[str] = mapped_column(Text)
    origin: Mapped[str] = mapped_column(String(24), default="user_provided")
    status: Mapped[str] = mapped_column(String(24), default="unresolved")
    investigation: Mapped[Investigation] = relationship(back_populates="claims")
    artifact: Mapped[Artifact | None] = relationship(back_populates="claims")


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    artifact_id: Mapped[str | None] = mapped_column(ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True)
    kind: Mapped[str] = mapped_column(String(60))
    result: Mapped[str] = mapped_column(String(24))
    relation: Mapped[str] = mapped_column(String(24), default="context")
    summary: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(120), default="Local deterministic check")
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    limitations: Mapped[str] = mapped_column(Text, default="")
    claim_ids: Mapped[list] = mapped_column(JSON, default=list)
    metadata_json: Mapped[dict] = mapped_column("metadata", JSON, default=dict)
    investigation: Mapped[Investigation] = relationship(back_populates="evidence")
    artifact: Mapped[Artifact | None] = relationship(back_populates="evidence")


class Signal(Base):
    __tablename__ = "signals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    rule_id: Mapped[str] = mapped_column(String(100))
    rule_version: Mapped[str] = mapped_column(String(40))
    category: Mapped[str] = mapped_column(String(60))
    severity: Mapped[str] = mapped_column(String(24), default="caution")
    explanation: Mapped[str] = mapped_column(Text)
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    investigation: Mapped[Investigation] = relationship(back_populates="signals")


class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    state: Mapped[str] = mapped_column(String(40))
    explanation: Mapped[str] = mapped_column(Text)
    rule_version: Mapped[str] = mapped_column(String(40))
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    signal_ids: Mapped[list] = mapped_column(JSON, default=list)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    investigation: Mapped[Investigation] = relationship(back_populates="assessments")


class CollectionRun(Base):
    __tablename__ = "collection_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(24), default="queued")
    attempt: Mapped[int] = mapped_column(default=0)
    manual_retry_count: Mapped[int] = mapped_column(default=0)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    source_outcomes: Mapped[dict] = mapped_column(JSON, default=dict)
    input_features: Mapped[dict] = mapped_column(JSON, default=dict)
    investigation: Mapped[Investigation] = relationship(back_populates="runs")


class Screenshot(Base):
    __tablename__ = "screenshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    mime: Mapped[str] = mapped_column(String(40))
    data: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    investigation: Mapped[Investigation] = relationship(back_populates="screenshots")


class AIVerdict(Base):
    __tablename__ = "ai_verdicts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    model: Mapped[str] = mapped_column(String(120))
    verdict: Mapped[str] = mapped_column(String(24))
    confidence: Mapped[int | None] = mapped_column(nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    red_flags: Mapped[list] = mapped_column(JSON, default=list)
    green_flags: Mapped[list] = mapped_column(JSON, default=list)
    extracted: Mapped[dict] = mapped_column(JSON, default=dict)
    source_platform: Mapped[str | None] = mapped_column(String(16), nullable=True, default=None)
    x_source_check_unavailable: Mapped[bool] = mapped_column(default=False)
    report: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    risk_score: Mapped[int | None] = mapped_column(nullable=True, default=None)
    primary_threat: Mapped[str | None] = mapped_column(String(200), nullable=True, default=None)
    next_steps: Mapped[list | None] = mapped_column(JSON, nullable=True, default=None)
    # What produced this verdict and what the policy layer changed. `verdict`
    # and `risk_score` above are the FINAL values; the model's own proposal is
    # kept beside them so the two can be compared. Null on verdicts written
    # before the v2 trust boundary.
    schema_version: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    prompt_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    policy_version: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    policy: Mapped[dict | None] = mapped_column(JSON, nullable=True, default=None)
    model_verdict: Mapped[str | None] = mapped_column(String(24), nullable=True, default=None)
    model_risk_score: Mapped[int | None] = mapped_column(nullable=True, default=None)
    citations: Mapped[dict | None] = mapped_column(JSON, nullable=True, default=None)
    structured_output: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    investigation: Mapped[Investigation] = relationship(back_populates="ai_verdicts")


class LinkCheck(Base):
    __tablename__ = "link_checks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(Text)
    final_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    http_status: Mapped[int | None] = mapped_column(nullable=True)
    title: Mapped[str] = mapped_column(String(220), default="")
    redirects: Mapped[int] = mapped_column(default=0)
    content_type: Mapped[str] = mapped_column(String(120), default="")
    error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    investigation: Mapped[Investigation] = relationship(back_populates="link_checks")
