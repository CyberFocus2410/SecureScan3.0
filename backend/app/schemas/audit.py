"""Audit and Repository schemas."""
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4
from pydantic import BaseModel, Field, HttpUrl, ConfigDict
from pydantic import computed_field
from app.core.evidence import classify_evidence
from app.schemas.enums import AuditStatus, AuditScope


class RepositoryCreate(BaseModel):
    github_url: HttpUrl
    branch: str = "main"
    organization_id: str | None = None
    project_id: str | None = None

    model_config = ConfigDict(extra="forbid")


class Repository(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    organization_id: str | None = None
    project_id: str | None = None
    github_owner: str
    github_repo: str
    canonical_url: str
    default_branch: str
    last_commit_sha: str | None = None
    detected_languages: list[str] = Field(default_factory=list)
    detected_frameworks: list[str] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class AuditCreate(BaseModel):
    repository_id: UUID | None = None
    scopes: list[AuditScope] = [AuditScope.SECURITY, AuditScope.DPDP]
    commit_sha: str | None = None
    target_id: str | None = None
    organization_id: str | None = None
    project_id: str | None = None
    intensity: Literal["QUICK", "STANDARD", "DEEP"] = "STANDARD"

    model_config = ConfigDict(extra="forbid")


class AuditEvent(BaseModel):
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    stage: str
    state: str
    message: str


class AuditCoverage(BaseModel):
    security: dict[str, int] = Field(default_factory=dict)
    dpdp: dict[str, int] = Field(default_factory=dict)


class MandatoryCoverage(BaseModel):
    complete: bool
    components: dict[str, str]


class Audit(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    repository_id: UUID
    commit_sha: str | None = None
    scopes: list[AuditScope]
    status: AuditStatus = AuditStatus.QUEUED
    current_stage: str = "QUEUED"
    created_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: datetime | None = None
    coverage: AuditCoverage | None = None
    mandatory_coverage: MandatoryCoverage | None = None
    evidence_status: str = "REASSESSMENT_REQUIRED"

    model_config = ConfigDict(from_attributes=True)

    @computed_field
    @property
    def evidence_classification(self) -> dict:
        return classify_evidence(self.evidence_status, status=self.status.value)
