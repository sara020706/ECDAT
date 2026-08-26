"""ECDAT-native CBOM model.

Decision (Stage 1, approved): the internal model is ECDAT-native. CycloneDX 1.6 is
implemented as an *export adapter* (``app/cbom/cyclonedx.py``, Stage 4), never as the
internal representation -- invariant 10. The reason is concrete: CycloneDX serializes
a *state*, whereas ECDAT must retain the evidence/assessment split and the full
history of interpretation across knowledge-base versions. Flattening to CycloneDX
internally would discard exactly the structure that makes re-evaluation possible.

A CBOM entry is a *join*, not a new fact: one immutable evidence row paired with the
assessment currently selected for it. Re-evaluating produces a new CBOM document over
the same evidence -- which is the demonstrable form of invariant 6.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, computed_field

from .assessment import CryptoAssessment
from .enums import QuantumClassification, RiskLevel
from .evidence import CryptoEvidence

ShortStr = Annotated[str, Field(min_length=1, max_length=256)]
OptShortStr = Annotated[str | None, Field(default=None, max_length=256)]

#: Version of the ECDAT CBOM document format.
CBOM_VERSION = "1.0"


def _utcnow() -> datetime:
    return datetime.now(UTC)


class CBOMEntry(BaseModel):
    """Evidence paired with its current interpretation.

    Both halves are carried whole rather than flattened, so every entry can answer
    all eight explainability questions from the brief's section 32 without a second
    query.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    entry_id: UUID = Field(default_factory=uuid4)
    evidence: CryptoEvidence
    assessment: CryptoAssessment | None = None
    """None when evidence exists but has not yet been assessed."""

    duplicate_of: UUID | None = None
    """Set on entries merged during normalization; retains the audit trail."""

    merged_evidence_ids: tuple[UUID, ...] = ()
    """Evidence rows collapsed into this entry (same observation_key)."""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def risk_level(self) -> RiskLevel:
        return self.assessment.risk_level if self.assessment else RiskLevel.UNKNOWN

    @computed_field  # type: ignore[prop-decorator]
    @property
    def quantum_classification(self) -> QuantumClassification:
        if self.assessment is None:
            return QuantumClassification.UNKNOWN
        return self.assessment.quantum_classification

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_simulated(self) -> bool:
        """Propagated so the UI can label simulated findings without inspecting
        detection_method itself."""
        return self.evidence.is_simulated


class CBOMSummary(BaseModel):
    """Aggregate counts for dashboard overview.

    Deliberately plain counts: no composite "security grade" is invented here. The
    PQC readiness figure is computed by the risk layer from documented inputs, not
    improvised in a serializer.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    total_entries: int = Field(ge=0)
    by_risk_level: dict[str, int] = Field(default_factory=dict)
    by_quantum_classification: dict[str, int] = Field(default_factory=dict)
    by_source_type: dict[str, int] = Field(default_factory=dict)
    by_algorithm: dict[str, int] = Field(default_factory=dict)
    unassessed_entries: int = Field(default=0, ge=0)
    requires_review_entries: int = Field(default=0, ge=0)
    simulated_entries: int = Field(default=0, ge=0)


class CBOMDocument(BaseModel):
    """A complete CBOM: entries plus the versions that produced their assessments.

    The version triple is mandatory (invariant 8) and is what makes two CBOMs over
    identical evidence comparable after a knowledge-base update.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    cbom_id: UUID = Field(default_factory=uuid4)
    cbom_version: str = CBOM_VERSION
    knowledge_base_version: ShortStr
    risk_model_version: ShortStr

    scan_id: UUID | None = None
    target: OptShortStr = None
    """What was analysed: repository URL, local path, or device identifier."""

    generated_at: datetime = Field(default_factory=_utcnow)
    entries: tuple[CBOMEntry, ...] = ()
    summary: CBOMSummary | None = None

    supersedes_cbom_id: UUID | None = None
    """Set when produced by re-evaluation, linking to the CBOM it replaces."""

    reevaluated_from_kb_version: OptShortStr = None
    """The KB version of the superseded CBOM, so a diff can be narrated."""

    notices: tuple[str, ...] = ()
    """Mandatory honesty labels, e.g. the Phase 1 firmware-simulation notice."""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def entry_count(self) -> int:
        return len(self.entries)


class CBOMFilter(BaseModel):
    """Query filter for ``GET /api/v1/cbom``."""

    model_config = ConfigDict(extra="forbid")

    scan_id: UUID | None = None
    risk_level: RiskLevel | None = None
    quantum_classification: QuantumClassification | None = None
    algorithm: OptShortStr = None
    source_type: OptShortStr = None
    language: OptShortStr = None
    requires_review: bool | None = None
    include_simulated: bool = True
    limit: int = Field(default=100, ge=1, le=1000)
    offset: int = Field(default=0, ge=0)


class ReEvaluationRequest(BaseModel):
    """Input to ``POST /api/v1/cbom/re-evaluate``.

    No repository, path or credential is accepted: re-evaluation reads *stored
    evidence only*. That restriction is the API-level expression of invariant 6, and
    it is why this endpoint cannot trigger a rescan even by accident.
    """

    model_config = ConfigDict(extra="forbid")

    scan_id: UUID | None = None
    """Limit to one scan. None re-evaluates all stored evidence."""

    reason: OptShortStr = None
    """Recorded for audit, e.g. "knowledge base updated to 1.1.0"."""


class ReEvaluationResult(BaseModel):
    """Outcome of a re-evaluation, framed as a diff.

    The point of the endpoint is not merely to recompute but to *show what changed*,
    so the response reports movement rather than only new totals.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_evaluated: int = Field(ge=0)
    assessments_created: int = Field(ge=0)
    from_knowledge_base_version: OptShortStr = None
    to_knowledge_base_version: ShortStr
    from_risk_model_version: OptShortStr = None
    to_risk_model_version: ShortStr

    risk_level_changes: int = Field(default=0, ge=0)
    classification_changes: int = Field(default=0, ge=0)
    recommendation_changes: int = Field(default=0, ge=0)
    newly_requires_review: int = Field(default=0, ge=0)

    rescan_performed: bool = False
    """Always False. Present so the invariant is visible in API responses."""

    started_at: datetime = Field(default_factory=_utcnow)
    completed_at: datetime | None = None
