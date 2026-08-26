"""Cryptographic assessment -- the *interpretation* of evidence.

An assessment is a pure function of::

    (evidence, knowledge_base_version, risk_model_version, asset_context)

It is stored separately from evidence (invariant 2) and always records the versions
that produced it (invariant 8). Because evidence is immutable and assessment is
derived, updating the knowledge base and re-running assessment yields a new,
comparable interpretation of the *same* observation without rescanning anything
(invariant 6).

Invariant 9 is structural here: when the knowledge base has no confident answer, the
correct output is ``quantum_classification=UNKNOWN`` with ``requires_review=True``
and an explanation saying so -- never an invented classification, and never a
confidently-low risk score.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .enums import (
    AlgorithmFamily,
    BusinessCriticality,
    CryptoUsage,
    DataLifetime,
    Exposure,
    MigrationPriority,
    MigrationStrategy,
    QuantumClassification,
    RiskLevel,
)

ShortStr = Annotated[str, Field(min_length=1, max_length=256)]
OptShortStr = Annotated[str | None, Field(default=None, max_length=256)]
Text = Annotated[str, Field(min_length=1, max_length=4096)]
"""Prose fields: rationales, explanations and review reasons carried from the
knowledge base. Bounded generously rather than tightly, because truncating a
citation-bearing rationale would damage the explainability contract."""

#: Semantic version of the assessment record shape itself.
ASSESSMENT_SCHEMA_VERSION = "1.0"


def _utcnow() -> datetime:
    return datetime.now(UTC)


class AssetContext(BaseModel):
    """Non-cryptographic properties of the asset the evidence lives in.

    Risk is not a property of an algorithm alone: RSA-2048 in a throwaway build
    script is not RSA-2048 signing decade-lived firmware. These inputs are supplied
    per scan (or per component) and default to documented conservative values.

    ``defaulted_fields`` records which values the caller did *not* supply, so the
    explanation can tell the user that a default -- not knowledge -- drove the score.
    Silent defaults would make a score look better-informed than it is.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    data_lifetime: DataLifetime = DataLifetime.UNKNOWN
    business_criticality: BusinessCriticality = BusinessCriticality.UNKNOWN
    exposure: Exposure = Exposure.UNKNOWN
    data_lifetime_years: int | None = Field(default=None, ge=0, le=100)
    defaulted_fields: tuple[str, ...] = ()

    @classmethod
    def unspecified(cls) -> AssetContext:
        """Context with everything unknown, explicitly marked as defaulted."""
        return cls(
            defaulted_fields=("data_lifetime", "business_criticality", "exposure")
        )


class FactorContribution(BaseModel):
    """One auditable component of a risk score.

    Every point of the final score must trace to one of these. A score whose
    contributions do not reconcile to it is a bug, and the risk engine tests assert
    the reconciliation.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    factor_id: ShortStr
    """Identifier from risk_rules.json, e.g. "quantum_classification"."""

    label: ShortStr
    observed_value: OptShortStr = None
    weight: float = Field(ge=0.0, le=1.0)
    raw_score: float = Field(ge=0.0, le=100.0)
    """Factor score before weighting."""

    contribution: float = Field(ge=-100.0, le=100.0)
    """weight * raw_score, as applied to the total."""

    rationale: Text
    was_defaulted: bool = False
    """True when this factor used a default because input was unavailable."""


class ExplanationStep(BaseModel):
    """One link in the WHAT/WHERE/HOW/WHY chain required by the brief's section 32."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    step: ShortStr
    """e.g. "resolution", "quantum_classification", "risk", "recommendation"."""

    statement: Text
    source: OptShortStr = None
    """Provenance of the claim: KB dataset path, rule id, or "risk_rules.json"."""

    references: tuple[str, ...] = ()
    """Citations carried through from the knowledge base (invariant 9)."""


class Recommendation(BaseModel):
    """Role-aware migration guidance sourced from ``migration/pqc_mappings.json``.

    Role-awareness is enforced by construction: a signature finding must not receive
    a KEM recommendation. The migration engine validates this against the knowledge
    base and the model asserts the invariant it can check locally.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    strategy: MigrationStrategy
    priority: MigrationPriority
    target_algorithms: tuple[str, ...] = ()
    """Canonical KB ids, e.g. ("ml-dsa",). Empty for NO_ACTION / REQUIRES_REVIEW."""

    applicable_role: CryptoUsage | None = None
    """The role this recommendation was selected for."""

    hybrid_possible: bool | None = None
    rationale: Text
    compatibility_notes: Text | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    references: tuple[str, ...] = ()
    mapping_id: OptShortStr = None
    """Identifier of the pqc_mappings.json entry used."""

    @model_validator(mode="after")
    def _check_targets_match_strategy(self) -> Recommendation:
        needs_target = self.strategy in (
            MigrationStrategy.REPLACE,
            MigrationStrategy.HYBRID,
            MigrationStrategy.PARAMETER_UPGRADE,
        )
        if needs_target and not self.target_algorithms:
            raise ValueError(
                f"strategy {self.strategy.value} requires at least one target algorithm"
            )
        if self.strategy is MigrationStrategy.NO_ACTION and self.target_algorithms:
            raise ValueError("NO_ACTION must not name target algorithms")
        return self


class CryptoAssessment(BaseModel):
    """Versioned interpretation of one evidence row.

    Many assessments may reference the same ``evidence_id`` -- one per
    (knowledge_base_version, risk_model_version) the evidence has been evaluated
    under. Prior assessments are retained so the *history of interpretation* is
    auditable and a re-evaluation can be diffed against what it superseded.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    assessment_id: UUID = Field(default_factory=uuid4)
    evidence_id: UUID
    schema_version: str = ASSESSMENT_SCHEMA_VERSION

    # ---------------------------------------------------- versions (invariant 8)
    knowledge_base_version: ShortStr
    risk_model_version: ShortStr

    # ------------------------------------------- resolution (invariant 4: via KB)
    resolved_algorithm: OptShortStr = None
    """Canonical knowledge-base id, e.g. "rsa". None when unresolvable."""

    algorithm_family: AlgorithmFamily = AlgorithmFamily.UNKNOWN
    resolved_usage: CryptoUsage | None = None
    """Role after KB inference (e.g. "SHA256withRSA" implies signature)."""

    # ----------------------------------------- classification (invariant 5: via KB)
    quantum_classification: QuantumClassification
    quantum_rationale: Text | None = None
    """Carried from the KB entry. Mechanism-based; never a timeline claim."""

    # -------------------------------------------------------------------- risk
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    risk_factors: tuple[FactorContribution, ...] = ()

    # ---------------------------------------------------------- recommendation
    recommendation: Recommendation | None = None

    # ----------------------------------------------------------- explainability
    explanation: tuple[ExplanationStep, ...] = ()
    asset_context: AssetContext = Field(default_factory=AssetContext.unspecified)

    requires_review: bool = False
    """Set when the KB could not answer confidently. Pairs with UNKNOWN."""

    review_reasons: tuple[str, ...] = ()
    assessed_at: datetime = Field(default_factory=_utcnow)

    # ---------------------------------------------------------------- validators
    @model_validator(mode="after")
    def _unknown_requires_review(self) -> CryptoAssessment:
        """Invariant 9, enforced structurally.

        An UNKNOWN classification is an admission of ignorance; it must be flagged
        for review rather than silently passed off as an assessed result.
        """
        if (
            self.quantum_classification is QuantumClassification.UNKNOWN
            and not self.requires_review
        ):
            raise ValueError(
                "quantum_classification=UNKNOWN requires requires_review=True "
                "(unsupported claims must never be fabricated)"
            )
        return self

    @model_validator(mode="after")
    def _review_has_reason(self) -> CryptoAssessment:
        if self.requires_review and not self.review_reasons:
            raise ValueError("requires_review=True requires at least one review reason")
        return self

    @model_validator(mode="after")
    def _classification_has_rationale(self) -> CryptoAssessment:
        """A confident classification must cite why (invariant 9).

        UNKNOWN is exempt: there is no rationale for an absence of knowledge.
        """
        if (
            self.quantum_classification is not QuantumClassification.UNKNOWN
            and not self.quantum_rationale
        ):
            raise ValueError(
                f"classification {self.quantum_classification.value} requires a "
                "rationale sourced from the knowledge base"
            )
        return self

    @model_validator(mode="after")
    def _factors_reconcile(self) -> CryptoAssessment:
        """The score must equal the sum of its parts, within rounding.

        Without this, a UI could show a breakdown that does not add up to the
        headline number -- which would quietly destroy the explainability contract.
        """
        if not self.risk_factors:
            return self
        total = sum(f.contribution for f in self.risk_factors)
        clamped = max(0.0, min(100.0, total))
        if abs(clamped - self.risk_score) > 1.0:
            raise ValueError(
                f"risk_score {self.risk_score} does not reconcile with factor "
                f"contributions (sum={total:.2f}, clamped={clamped:.2f})"
            )
        return self

    # ------------------------------------------------------------------ helpers
    @property
    def version_key(self) -> tuple[str, str]:
        """The (kb, risk model) pair this assessment was produced under."""
        return (self.knowledge_base_version, self.risk_model_version)
