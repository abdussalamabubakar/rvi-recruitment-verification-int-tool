from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class InvestigationCreate(BaseModel):
    message: str = Field(min_length=12, max_length=12000)
    title: str = Field(default="Recruitment message review", min_length=1, max_length=200)

    @field_validator("message")
    @classmethod
    def message_must_contain_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Message must contain non-whitespace text")
        return value

    @field_validator("title")
    @classmethod
    def title_must_contain_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Title must contain non-whitespace text")
        return value


class VerificationCreate(BaseModel):
    image: str = Field(min_length=32, max_length=12_000_000, description="data:image/<mime>;base64,<payload>")
    text: str = Field(default="", max_length=4000)
    title: str = Field(default="Recruitment claim review", min_length=1, max_length=200)

    @field_validator("image")
    @classmethod
    def image_must_be_data_url(cls, value: str) -> str:
        if not value.startswith("data:image/") or ";base64," not in value:
            raise ValueError("Image must be a base64 data URL starting with data:image/")
        return value

    @field_validator("title")
    @classmethod
    def title_must_contain_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Title must contain non-whitespace text")
        return value


class AISettingsUpdate(BaseModel):
    base_url: str = Field(default="", max_length=300)
    api_key: str = Field(default="", max_length=300)
    model: str = Field(default="", max_length=120)
    xai_api_key: str = Field(default="", max_length=300)








class ClaimCreate(BaseModel):
    text: str = Field(min_length=5, max_length=1000)

    @field_validator("text")
    @classmethod
    def claim_must_contain_text(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 5:
            raise ValueError("Claim must contain at least five non-whitespace characters")
        return value


class UserEvidenceCreate(BaseModel):
    summary: str = Field(min_length=5, max_length=2000)
    source_label: str = Field(min_length=2, max_length=100)
    relation: Literal["supports", "contradicts", "context", "unknown"] = "context"
    claim_ids: list[str] = Field(default_factory=list, max_length=30)

    @field_validator("summary", "source_label")
    @classmethod
    def note_fields_must_contain_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field must contain non-whitespace text")
        return value


class ArtifactOut(BaseModel):
    id: str
    type: str
    origin: str
    retained: bool
    created_at: datetime


class ClaimOut(BaseModel):
    id: str
    artifact_id: str | None
    text: str
    origin: str
    status: str


class EvidenceOut(BaseModel):
    id: str
    artifact_id: str | None
    kind: str
    result: str
    relation: str
    summary: str
    source: str
    observed_at: datetime
    limitations: str
    claim_ids: list[str]
    metadata: dict = Field(default_factory=dict)


class SignalOut(BaseModel):
    id: str
    rule_id: str
    rule_version: str
    category: str
    severity: str
    explanation: str
    evidence_ids: list[str]


class AssessmentOut(BaseModel):
    id: str
    state: str
    explanation: str
    rule_version: str
    evidence_ids: list[str]
    signal_ids: list[str]
    generated_at: datetime


class RunOut(BaseModel):
    id: str
    status: str
    attempt: int
    manual_retry_count: int
    started_at: datetime | None
    completed_at: datetime | None
    source_outcomes: dict = Field(default_factory=dict)


class ScreenshotOut(BaseModel):
    id: str
    mime: str
    created_at: datetime


class AIVerdictOut(BaseModel):
    id: str
    model: str
    verdict: str
    confidence: int | None
    summary: str
    reasons: list[str]
    red_flags: list[str]
    green_flags: list[str]
    extracted: dict = Field(default_factory=dict)
    created_at: datetime
    source_platform: str | None = None
    x_source_check_unavailable: bool = False
    risk_score: int | None = None
    primary_threat: str | None = None
    next_steps: list[str] | None = None
    report: str | None = None
    # v2: how this verdict was produced and what the policy layer changed.
    # Absent (null) on verdicts written before the trust boundary.
    schema_version: str | None = None
    prompt_hash: str | None = None
    policy_version: str | None = None
    policy: dict | None = None
    model_verdict: str | None = None
    model_risk_score: int | None = None
    citations: dict | None = None
    structured_output: bool | None = None
    # Set when a hard signal was recorded after this verdict was written, so it
    # no longer stands as written. The verdict itself is kept as it was.
    superseded_by: str | None = None


class LinkCheckOut(BaseModel):
    id: str
    url: str
    final_url: str | None
    http_status: int | None
    title: str
    redirects: int
    content_type: str
    error: str | None
    checked_at: datetime


class InvestigationOut(BaseModel):
    id: str
    title: str
    created_at: datetime
    run_status: str
    assessment_state: str
    archived: bool = False
    artifacts: list[ArtifactOut]
    claims: list[ClaimOut]
    evidence: list[EvidenceOut]
    signals: list[SignalOut]
    assessments: list[AssessmentOut]
    runs: list[RunOut]
    screenshots: list[ScreenshotOut] = Field(default_factory=list)
    ai_verdicts: list[AIVerdictOut] = Field(default_factory=list)
    link_checks: list[LinkCheckOut] = Field(default_factory=list)
