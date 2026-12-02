"""Core domain entities.

All models are immutable (frozen) Pydantic models. State transitions produce new
objects via ``model_copy(update=...)`` so evidence and findings cannot be mutated
silently after collection.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from albiz.domain.enums import (
    AssessmentVerdict,
    Confidence,
    CoverageState,
    ElevationType,
    FindingKind,
    FindingStatus,
    PrivilegeLevel,
    RemediationState,
    ScanMode,
    ScanProfileKind,
    SessionState,
    Severity,
    TargetRole,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
Sha256 = Annotated[str, Field(pattern=_SHA256_RE.pattern)]


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return uuid.uuid4().hex


class DomainModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=True)


def _require_aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware (UTC)")
    return value.astimezone(UTC)


# --------------------------------------------------------------------------- host


class HostInfo(DomainModel):
    hostname: str
    os_name: str
    os_version: str
    os_build: str
    architecture: str
    role: TargetRole
    privilege: PrivilegeLevel
    edition: str = ""  # e.g. "Professional", "EnterpriseS", "ServerStandard"
    display_version: str = ""  # e.g. "25H2"
    installation_type: str = ""  # "Client", "Server", "Server Core"
    is_domain_controller: bool = False
    elevation: ElevationType = ElevationType.UNKNOWN
    collected_at: datetime = Field(default_factory=utc_now)

    _aware = field_validator("collected_at")(_require_aware)

    @property
    def is_server_core(self) -> bool:
        return self.installation_type.lower() == "server core"


# ----------------------------------------------------------------------- evidence


class Evidence(DomainModel):
    """A single observed fact with provenance."""

    evidence_id: str = Field(default_factory=new_id)
    source: str  # e.g. "wmi:MSFT_MpComputerStatus", "file:sha256"
    collector: str  # module id that collected it
    description: str
    data: dict[str, Any] = Field(default_factory=dict)
    sha256: Sha256 | None = None  # hash of the referenced artifact, when applicable
    collected_at: datetime = Field(default_factory=utc_now)

    _aware = field_validator("collected_at")(_require_aware)

    @field_validator("sha256", mode="before")
    @classmethod
    def _lower_hash(cls, v: object) -> object:
        return v.lower() if isinstance(v, str) else v

    def dedup_key(self) -> tuple[str, str]:
        """Identity used to stop the same evidence inflating risk twice."""
        return (self.source, self.sha256 or self.description)


# ------------------------------------------------------------------------ finding


class Finding(DomainModel):
    finding_id: str = Field(default_factory=new_id)
    title: str = Field(min_length=1)
    description: str
    category: str
    kind: FindingKind
    severity: Severity
    confidence: Confidence
    detection_source: str
    first_seen: datetime = Field(default_factory=utc_now)
    last_seen: datetime = Field(default_factory=utc_now)
    affected_resource: str
    evidence_ids: tuple[str, ...] = ()
    explanation: str
    recommended_action: str
    status: FindingStatus = FindingStatus.OPEN

    _aware = field_validator("first_seen", "last_seen")(_require_aware)

    @model_validator(mode="after")
    def _check(self) -> Finding:
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must not precede first_seen")
        if self.kind is FindingKind.DETECTION and not self.evidence_ids:
            raise ValueError("a detection must reference at least one evidence item")
        return self

    @property
    def is_confirmed_threat(self) -> bool:
        return self.kind is FindingKind.DETECTION and self.confidence is Confidence.HIGH


# ----------------------------------------------------------------------- coverage


class CoverageRecord(DomainModel):
    check_id: str
    module_id: str
    title: str
    state: CoverageState
    weight: float = Field(default=1.0, gt=0, le=10)  # documented importance weight
    reason: str = ""  # required for any non-completed state
    items_total: int | None = Field(default=None, ge=0)
    items_inspected: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _check(self) -> CoverageRecord:
        if self.state is not CoverageState.COMPLETED and not self.reason:
            raise ValueError(f"coverage state {self.state} requires a reason")
        if (
            self.items_total is not None
            and self.items_inspected is not None
            and self.items_inspected > self.items_total
        ):
            raise ValueError("items_inspected cannot exceed items_total")
        return self


# -------------------------------------------------------------------- scan module


class ModuleResult(DomainModel):
    """What every scan module returns, even when it fails."""

    module_id: str
    started_at: datetime
    finished_at: datetime
    findings: tuple[Finding, ...] = ()
    evidence: tuple[Evidence, ...] = ()
    coverage: tuple[CoverageRecord, ...] = Field(min_length=1)
    error: str | None = None

    @model_validator(mode="after")
    def _check(self) -> ModuleResult:
        known = {e.evidence_id for e in self.evidence}
        for f in self.findings:
            missing = set(f.evidence_ids) - known
            if missing:
                raise ValueError(f"finding {f.finding_id} references unknown evidence {missing}")
        return self


class ScanProfile(DomainModel):
    kind: ScanProfileKind
    role: TargetRole
    mode: ScanMode = ScanMode.READ_ONLY
    module_ids: tuple[str, ...] = Field(min_length=1)
    max_workers: int = Field(default=2, ge=1, le=16)
    low_impact: bool = False
    # High-resource actions need their own explicit opt-in, separate from authorization.
    defender_quick_scan: bool = False
    # Extra folders for malware analysis; empty = platform default staging locations.
    scan_paths: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _server_defaults(self) -> ScanProfile:
        if self.role is TargetRole.SERVER and not self.low_impact and self.max_workers > 2:
            raise ValueError("server profile must be low-impact or limited to 2 workers")
        return self


class ScanSession(DomainModel):
    session_id: str = Field(default_factory=new_id)
    host: HostInfo
    profile: ScanProfile
    state: SessionState = SessionState.PLANNED
    created_at: datetime = Field(default_factory=utc_now)
    authorized_at: datetime | None = None
    authorized_by: str | None = None
    finished_at: datetime | None = None
    albiz_version: str
    rule_package_version: str | None = None
    results: tuple[ModuleResult, ...] = ()

    def authorize(self, operator: str) -> ScanSession:
        if self.state is not SessionState.PLANNED:
            raise ValueError("only a planned session can be authorized")
        if not operator.strip():
            raise ValueError("operator identity is required for authorization")
        return self.model_copy(
            update={
                "state": SessionState.AUTHORIZED,
                "authorized_at": utc_now(),
                "authorized_by": operator.strip(),
            }
        )


# --------------------------------------------------------------------------- risk


class RiskFactor(DomainModel):
    name: str
    weight: float
    contribution: float
    finding_ids: tuple[str, ...] = ()
    explanation: str


class RiskAssessment(DomainModel):
    """Relative risk score 0-100. Not a probability of infection."""

    session_id: str
    score: float = Field(ge=0, le=100)
    verdict: AssessmentVerdict
    confidence: Confidence
    factors: tuple[RiskFactor, ...] = ()
    explanation: str
    coverage_percent: float = Field(ge=0, le=100)


# -------------------------------------------------------------------- remediation


class RemediationAction(DomainModel):
    action_id: str = Field(default_factory=new_id)
    finding_id: str
    title: str
    description: str
    affected_resources: tuple[str, ...]
    consequences: str
    reversible: bool
    backup_available: bool
    destructive: bool = False
    state: RemediationState = RemediationState.PROPOSED


class ApprovalRecord(DomainModel):
    approval_id: str = Field(default_factory=new_id)
    action_id: str
    operator: str = Field(min_length=1)
    approved: bool
    acknowledged_irreversible: bool = False
    decided_at: datetime = Field(default_factory=utc_now)

    _aware = field_validator("decided_at")(_require_aware)


# ------------------------------------------------------------------------ updates


class PackageFile(DomainModel):
    path: str
    sha256: Sha256
    size: int = Field(ge=0)

    @field_validator("path")
    @classmethod
    def _relative(cls, v: str) -> str:
        p = v.replace("\\", "/")
        if p.startswith("/") or ":" in p or any(part == ".." for part in p.split("/")):
            raise ValueError(f"unsafe package path: {v!r}")
        return p


class UpdateManifest(DomainModel):
    package_name: str
    version: int = Field(ge=1)  # monotonic; used for anti-rollback
    created_at: datetime
    expires_at: datetime | None = None
    min_albiz_version: str
    files: tuple[PackageFile, ...] = Field(min_length=1)

    _aware = field_validator("created_at", "expires_at")(
        lambda v: None if v is None else _require_aware(v)
    )

    def is_expired(self, now: datetime | None = None) -> bool:
        return self.expires_at is not None and (now or utc_now()) >= self.expires_at
