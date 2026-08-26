"""SQLAlchemy ORM models -- the PostgreSQL expression of the ECDAT invariants.

The schema itself is what enforces the architecture:

* **``evidence`` and ``crypto_assessments`` are separate tables** (invariant 2) in a
  one-to-many relationship. Evidence is written once; each re-evaluation inserts new
  assessment rows and never touches the evidence row (invariants 1 and 6).
* **``crypto_assessments`` has non-nullable version columns** (invariant 8). It is
  impossible to persist an assessment without recording the knowledge base and risk
  model that produced it.
* **No classification column exists on ``evidence``** (invariant 7). Interpretation
  has no storage on the observation table, so it cannot leak there.

The uniqueness constraint on ``(evidence_id, knowledge_base_version,
risk_model_version)`` is the mechanism that makes re-evaluation idempotent: running
it twice under the same versions updates rather than duplicating, while a version
change produces a genuinely new row that can be diffed against its predecessor.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import CHAR, TypeDecorator

#: JSONB on PostgreSQL, JSON elsewhere, so the test suite can run on SQLite while
#: production keeps JSONB indexing.
JSONType = JSON().with_variant(JSONB(), "postgresql")


class GUID(TypeDecorator):
    """Platform-independent UUID column.

    PostgreSQL gets its native ``UUID`` type; every other dialect stores the
    canonical 36-character string form. A bare ``with_variant`` is not enough --
    it changes the declared column type without teaching SQLAlchemy how to bind a
    ``UUID`` object, so the test suite would fail on SQLite while production
    worked. Being able to run the schema tests without a live PostgreSQL is worth
    this small adapter.
    """

    impl = CHAR
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(PGUUID(as_uuid=True))
        return dialect.type_descriptor(CHAR(36))

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if dialect.name == "postgresql":
            return value if isinstance(value, UUID) else UUID(str(value))
        return str(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return value if isinstance(value, UUID) else UUID(str(value))


UUIDType = GUID


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    """A discovery run."""

    __tablename__ = "scans"

    scan_id: Mapped[UUID] = mapped_column(UUIDType, primary_key=True, default=uuid4)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    scan_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str] = mapped_column(String(1024), nullable=False)
    languages: Mapped[list | None] = mapped_column(JSONType, nullable=True)

    asset_context: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    """Risk inputs supplied for this scan, including which fields were defaulted."""

    knowledge_base_version: Mapped[str | None] = mapped_column(String(32))
    risk_model_version: Mapped[str | None] = mapped_column(String(32))

    runs: Mapped[list | None] = mapped_column(JSONType, nullable=True)
    """Per-scanner outcomes, including skip counts, so coverage gaps stay visible."""

    evidence_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    evidence: Mapped[list[EvidenceRecord]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class EvidenceRecord(Base):
    """One observed cryptographic fact.

    Append-only by contract (invariant 1). There is deliberately no ``updated_at``
    column: an evidence row that could be updated would break the audit trail that
    re-evaluation depends on. Corrections are new rows.

    Note the absence of any risk, classification or recommendation column. Those
    belong exclusively to :class:`AssessmentRecord` (invariant 7).
    """

    __tablename__ = "evidence"

    evidence_id: Mapped[UUID] = mapped_column(UUIDType, primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(
        UUIDType, ForeignKey("scans.scan_id", ondelete="CASCADE"), nullable=False
    )

    # provenance
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    locator: Mapped[str] = mapped_column(String(512), nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(512))
    line: Mapped[int | None] = mapped_column(Integer)
    language: Mapped[str | None] = mapped_column(String(64), index=True)
    component: Mapped[str | None] = mapped_column(String(256))

    # observation -- raw tokens, not normalized (invariant 3)
    algorithm: Mapped[str | None] = mapped_column(String(256), index=True)
    variant: Mapped[str | None] = mapped_column(String(256))
    key_size: Mapped[int | None] = mapped_column(Integer)
    """NULL means undetermined. Never defaulted (invariant 9)."""

    curve: Mapped[str | None] = mapped_column(String(64))
    mode: Mapped[str | None] = mapped_column(String(64))
    hash_algorithm: Mapped[str | None] = mapped_column(String(64))
    protocol: Mapped[str | None] = mapped_column(String(64))
    library: Mapped[str | None] = mapped_column(String(256))
    library_version: Mapped[str | None] = mapped_column(String(64))
    usage: Mapped[str | None] = mapped_column(String(32))
    is_hardcoded: Mapped[bool | None] = mapped_column(Boolean)

    # detection metadata
    detection_method: Mapped[str] = mapped_column(String(32), nullable=False)
    raw_evidence: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)

    extra: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    observation_key: Mapped[str | None] = mapped_column(String(1024), index=True)
    """Denormalized dedup key, so CBOM normalization does not recompute it per row."""

    scan: Mapped[ScanRecord] = relationship(back_populates="evidence")
    assessments: Mapped[list[AssessmentRecord]] = relationship(
        back_populates="evidence", cascade="all, delete-orphan"
    )

    __table_args__ = (
        CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="ck_evidence_confidence"),
        CheckConstraint("key_size IS NULL OR key_size > 0", name="ck_evidence_key_size"),
        Index("ix_evidence_scan_source", "scan_id", "source_type"),
    )


class AssessmentRecord(Base):
    """A versioned interpretation of one evidence row.

    Many rows may exist per ``evidence_id`` -- one per version pair the evidence has
    been assessed under. Superseded assessments are retained rather than overwritten,
    which is what allows a re-evaluation to be presented as a diff rather than as an
    unexplained change in numbers.
    """

    __tablename__ = "crypto_assessments"

    assessment_id: Mapped[UUID] = mapped_column(UUIDType, primary_key=True, default=uuid4)
    evidence_id: Mapped[UUID] = mapped_column(
        UUIDType,
        ForeignKey("evidence.evidence_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)

    # versions -- NOT NULL is invariant 8 made structural
    knowledge_base_version: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    risk_model_version: Mapped[str] = mapped_column(String(32), nullable=False, index=True)

    # resolution (produced by the knowledge base, invariant 4)
    resolved_algorithm: Mapped[str | None] = mapped_column(String(64), index=True)
    algorithm_family: Mapped[str] = mapped_column(String(32), nullable=False)
    resolved_usage: Mapped[str | None] = mapped_column(String(32))

    # classification (produced by the knowledge base, invariant 5)
    quantum_classification: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    quantum_rationale: Mapped[str | None] = mapped_column(Text)

    # risk
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    risk_factors: Mapped[list | None] = mapped_column(JSONType, nullable=True)
    """Full factor breakdown. Stored so a score can always be explained (section 32)."""

    recommendation: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    explanation: Mapped[list | None] = mapped_column(JSONType, nullable=True)
    asset_context: Mapped[dict | None] = mapped_column(JSONType, nullable=True)

    requires_review: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    review_reasons: Mapped[list | None] = mapped_column(JSONType, nullable=True)

    is_current: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    """Marks the assessment currently presented for this evidence. Re-evaluation
    clears it on the superseded row rather than deleting it."""

    superseded_by: Mapped[UUID | None] = mapped_column(UUIDType)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    evidence: Mapped[EvidenceRecord] = relationship(back_populates="assessments")

    __table_args__ = (
        UniqueConstraint(
            "evidence_id",
            "knowledge_base_version",
            "risk_model_version",
            name="uq_assessment_evidence_versions",
        ),
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="ck_assessment_risk_score"),
        CheckConstraint(
            "quantum_classification <> 'UNKNOWN' OR requires_review = true",
            name="ck_assessment_unknown_requires_review",
        ),
        Index("ix_assessment_current", "evidence_id", "is_current"),
    )


class DependencyRecord(Base):
    """A declared dependency.

    ``dependency_status``, ``crypto_relevance``, ``known_vulnerability`` and
    ``quantum_relevance`` are deliberately four separate columns (brief section 17).
    Collapsing them would imply that an outdated package is a cryptographic
    vulnerability, which is not a supportable inference.
    """

    __tablename__ = "dependencies"

    dependency_id: Mapped[UUID] = mapped_column(UUIDType, primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(
        UUIDType, ForeignKey("scans.scan_id", ondelete="CASCADE"), nullable=False, index=True
    )

    name: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    version: Mapped[str | None] = mapped_column(String(64))
    ecosystem: Mapped[str] = mapped_column(String(32), nullable=False)
    manifest_path: Mapped[str] = mapped_column(String(512), nullable=False)
    is_direct: Mapped[bool | None] = mapped_column(Boolean)

    dependency_status: Mapped[str] = mapped_column(String(32), nullable=False)
    crypto_relevance: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    known_vulnerability: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    quantum_relevance: Mapped[str | None] = mapped_column(String(32))

    resolved_library_id: Mapped[str | None] = mapped_column(String(64))
    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DeviceRecord(Base):
    """A hardware device. Phase 1: mock devices only."""

    __tablename__ = "devices"

    device_id: Mapped[UUID] = mapped_column(UUIDType, primary_key=True, default=uuid4)
    scan_id: Mapped[UUID | None] = mapped_column(
        UUIDType, ForeignKey("scans.scan_id", ondelete="SET NULL"), index=True
    )

    name: Mapped[str] = mapped_column(String(256), nullable=False)
    device_type: Mapped[str] = mapped_column(String(64), nullable=False)
    identifier: Mapped[str | None] = mapped_column(String(256))
    firmware_version: Mapped[str | None] = mapped_column(String(64))
    resolved_hardware_id: Mapped[str | None] = mapped_column(String(64))

    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    """True for every Phase 1 device. Drives the mandatory MOCK DEVICE label."""

    metadata_json: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class NetworkLinkRecord(Base):
    """A network link between devices. Phase 1: simulated topology only."""

    __tablename__ = "network_links"

    link_id: Mapped[UUID] = mapped_column(UUIDType, primary_key=True, default=uuid4)
    source_node: Mapped[str] = mapped_column(String(256), nullable=False)
    destination_node: Mapped[str] = mapped_column(String(256), nullable=False)
    protocol: Mapped[str] = mapped_column(String(64), nullable=False)
    crypto_mechanism: Mapped[str | None] = mapped_column(String(256))

    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    """Always true in Phase 1. ECDAT performs no real network discovery."""

    metadata_json: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class KnowledgeVersionRecord(Base):
    """Registry of knowledge base versions ECDAT has loaded.

    Kept so that an assessment's ``knowledge_base_version`` string can be traced to
    the dataset content that produced it, even after the files on disk have moved on.
    """

    __tablename__ = "knowledge_versions"

    version: Mapped[str] = mapped_column(String(32), primary_key=True)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(32), nullable=False)
    stats: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    content_digest: Mapped[str | None] = mapped_column(String(128))
    """Digest over the dataset files, so an edited version string is detectable."""

    first_loaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class RiskModelVersionRecord(Base):
    """Registry of risk model versions, with the weights that were in force."""

    __tablename__ = "risk_model_versions"

    risk_model_version: Mapped[str] = mapped_column(String(32), primary_key=True)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    factors: Mapped[list | None] = mapped_column(JSONType, nullable=True)
    """Snapshot of factor ids, weights and thresholds. Without this, an old score
    could not be re-derived after the rules file changed."""

    thresholds: Mapped[list | None] = mapped_column(JSONType, nullable=True)
    first_loaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
