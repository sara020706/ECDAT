"""Normalized cryptographic evidence -- the single fact type in ECDAT.

Every discovery source (source code, dependencies, firmware, hardware, network)
produces this exact model. The assessment pipeline cannot tell them apart, which is
what allows Phase 2 hardware scanners to be added without touching the core engine.

Architectural invariants enforced here:

* **Invariant 1 -- append-only.** Models are frozen. Evidence is never mutated after
  creation; a re-scan produces new rows, and a re-assessment produces new
  *assessment* rows against the same evidence.
* **Invariant 3 -- raw observed tokens.** ``algorithm`` holds what the scanner
  literally saw ("SHA256withRSA"), not a normalized class ("rsa"). Normalization is
  the knowledge base's job (invariant 4), so a KB update can re-interpret old
  evidence without a rescan (invariant 6).
* **Invariant 7 -- no intelligence.** There is no field on this model for severity,
  risk or quantum classification. Those live on CryptoAssessment.
* **Invariant 9 -- no fabrication.** ``key_size`` and friends are Optional and are
  never defaulted. Unknown means None, which renders as "unknown".
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import CryptoUsage, DetectionMethod, SourceType

# Bounded strings keep untrusted scanned input from becoming unbounded DB writes.
ShortStr = Annotated[str, Field(min_length=1, max_length=256)]
OptShortStr = Annotated[str | None, Field(default=None, max_length=256)]
OptLongStr = Annotated[str | None, Field(default=None, max_length=1024)]

_RAW_EVIDENCE_MAX = 512

#: Matches a plausible cryptographic key length. Used only to reject absurd parses
#: (e.g. a line number captured as a key size), never to *supply* a value.
_MIN_KEY_SIZE = 1
_MAX_KEY_SIZE = 65536


def _utcnow() -> datetime:
    return datetime.now(UTC)


class CryptoEvidence(BaseModel):
    """One observed cryptographic fact, with provenance and detection metadata.

    Frozen by design: see invariant 1. To correct an observation, emit a new
    evidence row; do not edit an existing one.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", use_enum_values=False)

    # ------------------------------------------------------------------ identity
    evidence_id: UUID = Field(default_factory=uuid4)
    scan_id: UUID

    # ---------------------------------------------------------------- provenance
    source_type: SourceType
    locator: ShortStr
    """Human-readable position: "auth/token.py:45", "pom.xml", "0x08004a20"."""

    file_path: OptShortStr = None
    line: int | None = Field(default=None, ge=1)
    language: OptShortStr = None
    component: OptShortStr = None
    """Logical asset/service the evidence belongs to. Feeds asset context lookup."""

    # --------------------------------------------------------------- observation
    algorithm: OptShortStr = None
    """RAW observed token. Not normalized -- see invariant 3."""

    variant: OptShortStr = None
    key_size: int | None = Field(default=None, ge=_MIN_KEY_SIZE, le=_MAX_KEY_SIZE)
    """None means genuinely undetermined. NEVER defaulted (invariant 9)."""

    curve: OptShortStr = None
    mode: OptShortStr = None
    hash_algorithm: OptShortStr = None
    protocol: OptShortStr = None
    library: OptShortStr = None
    library_version: OptShortStr = None
    usage: CryptoUsage | None = None
    is_hardcoded: bool | None = None
    """A hardcoded key/IV/secret was observed. The *value* is never stored."""

    # -------------------------------------------------------- detection metadata
    detection_method: DetectionMethod
    raw_evidence: str = Field(max_length=_RAW_EVIDENCE_MAX)
    """The literal matched text. Truncated, and never a secret value."""

    confidence: float = Field(ge=0.0, le=1.0)
    """Detection certainty ONLY. Never severity (invariant 7)."""

    rule_id: ShortStr
    """Stable identifier of the detecting rule, e.g. "PY-AST-RSA-KEYGEN-001"."""

    # ------------------------------------------------------------------- context
    extra: dict[str, str | int | float | bool | None] = Field(default_factory=dict)
    """Scanner-specific detail. Must never carry interpretation or secrets."""

    discovered_at: datetime = Field(default_factory=_utcnow)

    # ---------------------------------------------------------------- validators
    @field_validator("raw_evidence", mode="before")
    @classmethod
    def _truncate_raw(cls, v: object) -> object:
        """Truncate over-long matches rather than rejecting the whole finding.

        Scanned input is untrusted; a minified JS line can be megabytes. Losing a
        finding because its source line was long would be worse than truncating.
        """
        if isinstance(v, str) and len(v) > _RAW_EVIDENCE_MAX:
            return v[: _RAW_EVIDENCE_MAX - 3] + "..."
        return v

    @field_validator("raw_evidence")
    @classmethod
    def _strip_control_chars(cls, v: str) -> str:
        """Remove control characters so raw evidence is safe to log and render."""
        return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", v)

    @field_validator("algorithm", "curve", "mode", "hash_algorithm", "protocol")
    @classmethod
    def _normalize_whitespace(cls, v: str | None) -> str | None:
        """Collapse whitespace only. Case and spelling are preserved deliberately:
        the knowledge base performs alias resolution (invariant 4)."""
        if v is None:
            return None
        collapsed = " ".join(v.split())
        return collapsed or None

    @model_validator(mode="after")
    def _check_locator_consistency(self) -> CryptoEvidence:
        """A finding must be attributable to *something*.

        Without at least one of algorithm/protocol/library, the row carries no
        observation and would produce an assessment about nothing.
        """
        if not any((self.algorithm, self.protocol, self.library)):
            raise ValueError(
                "evidence must observe at least one of: algorithm, protocol, library"
            )
        return self

    @model_validator(mode="after")
    def _check_line_matches_file(self) -> CryptoEvidence:
        if self.line is not None and self.file_path is None:
            raise ValueError("line requires file_path")
        return self

    # ------------------------------------------------------------------ helpers
    @property
    def is_simulated(self) -> bool:
        """True when this evidence did not come from real analysis of real input.

        Drives the mandatory "SIMULATED"/"MOCK" labelling in API and UI. Phase 1
        firmware, network and hardware evidence are all simulated.
        """
        return self.detection_method in (
            DetectionMethod.SIMULATED,
            DetectionMethod.MOCK,
        )

    def observation_key(self) -> tuple[str | None, ...]:
        """Identity used for deduplication during CBOM normalization.

        Two evidence rows describing the same primitive at the same place collapse
        into one CBOM entry. Deliberately excludes confidence, rule_id and
        timestamps so that two rules finding the same fact do not double-count --
        while keeping both underlying evidence rows intact (invariant 1).
        """
        return (
            self.source_type.value,
            self.locator,
            (self.algorithm or "").upper() or None,
            self.variant,
            str(self.key_size) if self.key_size is not None else None,
            (self.curve or "").upper() or None,
            (self.mode or "").upper() or None,
            self.usage.value if self.usage else None,
        )


class EvidenceCreate(BaseModel):
    """Inbound payload for manually-supplied evidence (SourceType.MANUAL).

    Kept separate from CryptoEvidence so that server-assigned fields (ids,
    timestamps) cannot be spoofed by a client.
    """

    model_config = ConfigDict(extra="forbid")

    source_type: SourceType
    locator: ShortStr
    algorithm: OptShortStr = None
    variant: OptShortStr = None
    key_size: int | None = Field(default=None, ge=_MIN_KEY_SIZE, le=_MAX_KEY_SIZE)
    curve: OptShortStr = None
    mode: OptShortStr = None
    hash_algorithm: OptShortStr = None
    protocol: OptShortStr = None
    library: OptShortStr = None
    library_version: OptShortStr = None
    usage: CryptoUsage | None = None
    component: OptShortStr = None
    notes: OptLongStr = None
