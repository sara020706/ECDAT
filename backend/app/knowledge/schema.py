"""Pydantic schema for every knowledge-base dataset.

This module is where invariant 9 becomes structural rather than aspirational. An
algorithm entry that asserts a quantum classification **cannot be loaded** unless it
also supplies a mechanism rationale and at least one reference. A contributor cannot
add an unsourced security claim to the knowledge base; the loader rejects the file.

Datasets are strict (``extra="forbid"``): an unrecognised key is an error, not a
silently ignored field. A typo'd ``quantum_classifcation`` must fail loudly rather
than leave an entry silently unclassified.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..models.enums import (
    AlgorithmFamily,
    CryptoUsage,
    MigrationPriority,
    MigrationStrategy,
    QuantumClassification,
)

ShortStr = Annotated[str, Field(min_length=1, max_length=256)]
OptShortStr = Annotated[str | None, Field(default=None, max_length=256)]
Text = Annotated[str, Field(min_length=1, max_length=4096)]
SemVer = Annotated[str, Field(pattern=r"^\d+\.\d+\.\d+$")]
SchemaVer = Annotated[str, Field(pattern=r"^\d+\.\d+$")]

#: Classifications that constitute a positive security claim and therefore require
#: a rationale plus citations. UNKNOWN is an admission of ignorance and is exempt.
_CLAIMS_REQUIRING_SOURCES = frozenset(
    {
        QuantumClassification.QUANTUM_VULNERABLE,
        QuantumClassification.QUANTUM_IMPACT,
        QuantumClassification.QUANTUM_RESILIENT,
        QuantumClassification.PQC_NATIVE,
    }
)


class Reference(BaseModel):
    """A citation supporting a cryptographic claim."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    label: ShortStr
    url: OptShortStr = None
    note: OptShortStr = None


class KeySizeBand(BaseModel):
    """Classical strength band for a key length range.

    Bands are open-ended on either side: omit ``min`` for "anything below max", omit
    ``max_exclusive`` for "anything at or above min".
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    min: int | None = Field(default=None, ge=1)
    max_exclusive: int | None = Field(default=None, ge=1)
    classical_strength: ShortStr
    note: Text | None = None

    @model_validator(mode="after")
    def _check_range(self) -> KeySizeBand:
        if self.min is None and self.max_exclusive is None:
            raise ValueError("key size band needs at least one bound")
        if (
            self.min is not None
            and self.max_exclusive is not None
            and self.min >= self.max_exclusive
        ):
            raise ValueError(
                f"invalid band: min {self.min} >= max_exclusive {self.max_exclusive}"
            )
        return self

    def contains(self, key_size: int) -> bool:
        # Two explicit guards rather than one inlined boolean: bands are
        # half-open on either side, and the asymmetry between `<` and `>=` is
        # the kind of detail that is easy to get wrong when compressed.
        if self.min is not None and key_size < self.min:
            return False
        if self.max_exclusive is not None and key_size >= self.max_exclusive:  # noqa: SIM103
            return False
        return True


class AlgorithmEntry(BaseModel):
    """One cryptographic algorithm and what ECDAT knows about it.

    ``names`` carries every observed spelling the scanner might emit -- including
    composite tokens like ``SHA256withRSA``. This is what lets evidence store the
    raw token (invariant 3) while the knowledge base performs normalization
    (invariant 4): resolution is a lookup here, so improving the alias list
    re-interprets *existing* evidence without a rescan.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: ShortStr
    """Canonical lowercase id, e.g. "rsa", "ml-kem"."""

    display_name: ShortStr
    names: tuple[ShortStr, ...] = Field(min_length=1)
    """Observed aliases. Matched case-insensitively by the loader's index."""

    family: AlgorithmFamily
    roles: tuple[CryptoUsage, ...] = Field(min_length=1)
    quantum_classification: QuantumClassification
    quantum_rationale: Text | None = None
    key_size_bands: tuple[KeySizeBand, ...] = ()
    curves: tuple[ShortStr, ...] = ()
    deprecated: bool = False
    deprecation_note: Text | None = None
    standard_status: Text | None = None
    """Standardisation status as a citable fact, e.g. "NIST FIPS 203". Never a
    prediction, and never a timeline claim."""

    references: tuple[Reference, ...] = ()
    notes: Text | None = None

    @model_validator(mode="after")
    def _require_sources_for_claims(self) -> AlgorithmEntry:
        """Invariant 9, enforced at load time.

        A positive quantum claim without a stated mechanism and a citation is
        exactly the kind of fabrication the brief forbids, so it fails validation.
        """
        if self.quantum_classification in _CLAIMS_REQUIRING_SOURCES:
            if not self.quantum_rationale:
                raise ValueError(
                    f"algorithm '{self.id}': classification "
                    f"{self.quantum_classification.value} requires quantum_rationale"
                )
            if not self.references:
                raise ValueError(
                    f"algorithm '{self.id}': classification "
                    f"{self.quantum_classification.value} requires at least one "
                    "reference (unsupported claims must not be fabricated)"
                )
        return self

    @model_validator(mode="after")
    def _deprecation_note_present(self) -> AlgorithmEntry:
        if self.deprecated and not self.deprecation_note:
            raise ValueError(f"algorithm '{self.id}': deprecated=True needs a note")
        return self

    def band_for(self, key_size: int) -> KeySizeBand | None:
        for band in self.key_size_bands:
            if band.contains(key_size):
                return band
        return None


class AlgorithmDataset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: SchemaVer
    dataset: ShortStr
    algorithms: tuple[AlgorithmEntry, ...] = Field(min_length=1)


class ProtocolVersionEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: ShortStr
    deprecated: bool = False
    note: OptShortStr = None


class ProtocolEntry(BaseModel):
    """A cryptographic protocol and the primitives it implies."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: ShortStr
    display_name: ShortStr
    names: tuple[ShortStr, ...] = Field(min_length=1)
    versions: tuple[ProtocolVersionEntry, ...] = ()
    implied_algorithms: tuple[ShortStr, ...] = ()
    """Algorithm ids a bare mention of this protocol implies. Used only to enrich,
    never to invent a finding that no evidence supports."""

    default_usage: CryptoUsage | None = None
    references: tuple[Reference, ...] = ()
    notes: Text | None = None


class ProtocolDataset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: SchemaVer
    dataset: ShortStr
    protocols: tuple[ProtocolEntry, ...] = Field(min_length=1)


class LibraryEntry(BaseModel):
    """A cryptographic library and its ECDAT-relevant properties."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: ShortStr
    display_name: ShortStr
    ecosystem: ShortStr
    package_names: tuple[ShortStr, ...] = Field(min_length=1)
    crypto_relevance: ShortStr
    provides_algorithms: tuple[ShortStr, ...] = ()
    pqc_support: bool | None = None
    """None means ECDAT has not established this, which is distinct from False."""

    pqc_support_note: Text | None = None
    references: tuple[Reference, ...] = ()
    notes: Text | None = None


class LibraryDataset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: SchemaVer
    dataset: ShortStr
    libraries: tuple[LibraryEntry, ...] = Field(min_length=1)


class HardwareEntry(BaseModel):
    """A hardware crypto element. Phase 1 uses these only to interpret mock evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: ShortStr
    display_name: ShortStr
    category: ShortStr
    names: tuple[ShortStr, ...] = Field(min_length=1)
    supported_algorithms: tuple[ShortStr, ...] = ()
    firmware_updatable: bool | None = None
    pqc_capable: bool | None = None
    pqc_capability_note: Text | None = None
    references: tuple[Reference, ...] = ()
    notes: Text | None = None


class HardwareDataset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: SchemaVer
    dataset: ShortStr
    hardware: tuple[HardwareEntry, ...] = Field(min_length=1)


class FirmwareSignature(BaseModel):
    """One binary pattern that may indicate cryptography in a firmware image.

    Confidence lives in the *dataset*, not in scanner code, for the same reason
    algorithm classifications do: it is a judgement about evidence strength, and
    judgements belong where they can be reviewed and versioned.

    ``detection_tier`` records *why* a confidence is what it is. A constant table only
    exists to serve one algorithm; a bare string in a binary may be a log message. The
    scanner reports the tier so a reviewer can weigh a finding without re-deriving the
    reasoning.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: ShortStr
    display_name: ShortStr
    pattern_type: str = Field(pattern=r"^(hex|regex)$")
    pattern: ShortStr
    detection_tier: str = Field(
        pattern=r"^(constant_table|library_banner|library_identifier|oid|symbol|string)$"
    )
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: Text
    """Why this pattern means what it does, and why at this confidence."""

    algorithm_token: OptShortStr = None
    """Observed-style token, e.g. "AES". Not a canonical KB id -- the knowledge base
    still performs resolution, exactly as it does for source evidence."""

    hash_token: OptShortStr = None
    curve_token: OptShortStr = None
    library_token: OptShortStr = None
    captures_version: bool = False
    """True when the regex's first group captures a library version."""

    algorithm_from_capture: bool = False
    """True when the algorithm token comes from the match itself rather than being fixed
    by the signature -- used by the generic string tier."""

    references: tuple[Reference, ...] = ()

    @model_validator(mode="after")
    def _must_observe_something(self) -> FirmwareSignature:
        """A signature naming no primitive cannot produce meaningful evidence."""
        if not any(
            (
                self.algorithm_token,
                self.library_token,
                self.curve_token,
                self.algorithm_from_capture,
            )
        ):
            raise ValueError(
                f"firmware signature '{self.id}' names no algorithm, library or curve "
                "and does not capture one, so it cannot produce evidence"
            )
        return self

    @model_validator(mode="after")
    def _hex_pattern_is_valid(self) -> FirmwareSignature:
        if self.pattern_type != "hex":
            return self
        cleaned = self.pattern.replace(" ", "")
        if len(cleaned) % 2 != 0:
            raise ValueError(
                f"firmware signature '{self.id}': hex pattern has an odd digit count"
            )
        try:
            bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(
                f"firmware signature '{self.id}': invalid hex pattern ({exc})"
            ) from exc
        # A short pattern matches by coincidence in any large binary. Four bytes is the
        # minimum at which a match carries information.
        if len(cleaned) < 8:
            raise ValueError(
                f"firmware signature '{self.id}': hex pattern shorter than 4 bytes "
                "would match binaries by coincidence"
            )
        return self

    @model_validator(mode="after")
    def _regex_compiles(self) -> FirmwareSignature:
        if self.pattern_type != "regex":
            return self
        import re as _re

        try:
            _re.compile(self.pattern)
        except _re.error as exc:
            raise ValueError(
                f"firmware signature '{self.id}': pattern does not compile ({exc})"
            ) from exc
        return self

    @model_validator(mode="after")
    def _weak_tiers_are_low_confidence(self) -> FirmwareSignature:
        """A string match must not be published at high confidence.

        The firmware analogue of the source scanner's false-positive controls: the
        dataset itself refuses to let a bare string be presented as strong evidence.
        """
        if self.detection_tier == "string" and self.confidence > 0.55:
            raise ValueError(
                f"firmware signature '{self.id}': the 'string' tier cannot exceed 0.55 "
                "confidence -- a string in a binary does not establish cryptographic use"
            )
        return self


class FirmwareSignatureDataset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: SchemaVer
    dataset: ShortStr
    notice: Text
    """Mandatory scope statement. Firmware analysis is static; the dataset must say so."""

    signatures: tuple[FirmwareSignature, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_ids(self) -> FirmwareSignatureDataset:
        ids = [s.id for s in self.signatures]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate firmware signature ids: {sorted(dupes)}")
        return self


class MigrationMapping(BaseModel):
    """One source-mechanism to migration-target mapping.

    Keyed by ``(from_algorithm, applicable_roles)`` rather than by algorithm alone,
    because the correct target depends on the cryptographic role. RSA used for
    signing maps to a PQC signature scheme; RSA used for key transport maps to a
    KEM. One mapping per algorithm would force a category error.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    mapping_id: ShortStr
    from_algorithm: ShortStr
    applicable_roles: tuple[CryptoUsage, ...] = Field(min_length=1)
    strategy: MigrationStrategy
    priority: MigrationPriority
    target_algorithms: tuple[ShortStr, ...] = ()
    hybrid_possible: bool | None = None
    rationale: Text
    compatibility_notes: Text | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    references: tuple[Reference, ...] = ()

    @model_validator(mode="after")
    def _validate_targets(self) -> MigrationMapping:
        needs_target = self.strategy in (
            MigrationStrategy.REPLACE,
            MigrationStrategy.HYBRID,
            MigrationStrategy.PARAMETER_UPGRADE,
        )
        if needs_target and not self.target_algorithms:
            raise ValueError(
                f"mapping '{self.mapping_id}': strategy {self.strategy.value} "
                "requires target_algorithms"
            )
        if self.strategy is MigrationStrategy.NO_ACTION and self.target_algorithms:
            raise ValueError(
                f"mapping '{self.mapping_id}': NO_ACTION must not name targets"
            )
        return self


class MigrationDataset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: SchemaVer
    dataset: ShortStr
    mappings: tuple[MigrationMapping, ...] = Field(min_length=1)


class RiskFactorValue(BaseModel):
    """Score for one observed value of a risk factor."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    value: ShortStr
    score: float = Field(ge=0.0, le=100.0)
    rationale: Text


class RiskFactorRule(BaseModel):
    """A weighted risk factor.

    ``default_value`` is what the engine uses when the input is unavailable. It is
    mandatory: an absent factor must resolve to a *documented, conservative* value
    rather than to zero, because scoring a missing input as zero would understate
    risk and read as reassurance.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    factor_id: ShortStr
    label: ShortStr
    weight: float = Field(ge=0.0, le=1.0)
    values: tuple[RiskFactorValue, ...] = Field(min_length=1)
    default_value: ShortStr
    triggers_review_when_defaulted: bool = False
    description: Text

    @model_validator(mode="after")
    def _default_exists(self) -> RiskFactorRule:
        known = {v.value for v in self.values}
        if self.default_value not in known:
            raise ValueError(
                f"factor '{self.factor_id}': default_value '{self.default_value}' "
                f"is not among defined values {sorted(known)}"
            )
        return self

    def score_for(self, value: str | None) -> tuple[RiskFactorValue, bool]:
        """Resolve a value to its score. Returns (value_rule, was_defaulted)."""
        if value is not None:
            for candidate in self.values:
                if candidate.value == value:
                    return candidate, False
        for candidate in self.values:
            if candidate.value == self.default_value:
                return candidate, True
        raise ValueError(f"factor '{self.factor_id}': default value missing")


class QuantumExposureMultiplier(BaseModel):
    """Multiplier applied to the weighted sum, keyed on quantum classification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    quantum_classification: ShortStr
    multiplier: float = Field(ge=0.0, le=1.0)
    rationale: Text


class QuantumExposureGate(BaseModel):
    """Gating stage that scales contextual amplification by quantum exposure.

    Without it, contextual factors alone can push a PQC-native finding into HIGH,
    which contradicts what the score means. Contextual importance amplifies existing
    quantum exposure; it does not create migration urgency where none exists.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    description: Text
    multipliers: tuple[QuantumExposureMultiplier, ...] = Field(min_length=1)

    def multiplier_for(self, classification: str) -> QuantumExposureMultiplier | None:
        for m in self.multipliers:
            if m.quantum_classification == classification:
                return m
        return None


class RiskThreshold(BaseModel):
    """Score band mapping to a RiskLevel."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    level: ShortStr
    min_score: float = Field(ge=0.0, le=100.0)
    """Inclusive lower bound. Bands are evaluated highest-first."""


class RiskRules(BaseModel):
    """The complete, versioned risk model.

    Weights must sum to 1.0 so that the maximum achievable score is exactly 100 and
    a score is interpretable as a percentage of worst case. Without that constraint,
    scores would not be comparable across model versions.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: SchemaVer
    risk_model_version: SemVer
    description: Text
    factors: tuple[RiskFactorRule, ...] = Field(min_length=1)
    thresholds: tuple[RiskThreshold, ...] = Field(min_length=1)
    quantum_exposure_gate: QuantumExposureGate | None = None
    """Optional. When absent the model is a plain weighted sum."""

    assumptions: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _weights_sum_to_one(self) -> RiskRules:
        total = sum(f.weight for f in self.factors)
        if abs(total - 1.0) > 1e-6:
            raise ValueError(
                f"risk factor weights must sum to 1.0, got {total:.6f}. "
                "Scores would otherwise not be comparable or bounded at 100."
            )
        return self

    @model_validator(mode="after")
    def _unique_factor_ids(self) -> RiskRules:
        ids = [f.factor_id for f in self.factors]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate factor ids: {sorted(dupes)}")
        return self

    @model_validator(mode="after")
    def _thresholds_cover_zero(self) -> RiskRules:
        """Every score must land in a band, so the lowest band must start at 0."""
        if min(t.min_score for t in self.thresholds) > 0.0:
            raise ValueError("thresholds must include a band starting at 0")
        return self

    def level_for(self, score: float) -> str:
        for threshold in sorted(
            self.thresholds, key=lambda t: t.min_score, reverse=True
        ):
            if score >= threshold.min_score:
                return threshold.level
        raise ValueError(f"no threshold band matches score {score}")


class DatasetManifest(BaseModel):
    """``knowledge/manifest.json`` -- the root of the knowledge base."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    knowledge_base_name: ShortStr
    version: SemVer
    updated_at: ShortStr
    schema_version: SchemaVer
    datasets: dict[str, tuple[str, ...]]
    notes: Text | None = None
    """Prose documentation, e.g. the scope statement on excluded claims."""

    @model_validator(mode="after")
    def _require_core_datasets(self) -> DatasetManifest:
        """Algorithms and risk rules are load-bearing; without them ECDAT cannot
        classify or score anything, so their absence is a hard failure."""
        for required in ("algorithms", "risk"):
            if not self.datasets.get(required):
                raise ValueError(f"manifest must declare a non-empty '{required}' set")
        return self
