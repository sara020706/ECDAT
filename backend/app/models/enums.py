"""Controlled vocabularies shared by evidence, assessment and CBOM models.

These enums are the stable contract between layers. Scanner code may only use the
*observation* enums (SourceType, DetectionMethod, CryptoUsage); the *interpretation*
enums (QuantumClassification, RiskLevel) are produced exclusively by the knowledge
and risk layers.

Invariant 7: nothing here encodes cryptographic severity. QuantumClassification and
RiskLevel are value *labels*; the mapping from an observed algorithm to a label lives
in the versioned knowledge base, never in Python.
"""

from __future__ import annotations

from enum import StrEnum


class SourceType(StrEnum):
    """Where a piece of evidence came from.

    The core engine must behave identically regardless of this value (invariant:
    hardware-agnostic assessment). It exists for provenance and filtering only.
    """

    SOURCE_CODE = "source_code"
    DEPENDENCY = "dependency"
    FIRMWARE = "firmware"
    HARDWARE = "hardware"
    NETWORK = "network"
    MANUAL = "manual"


class DetectionMethod(StrEnum):
    """How the observation was made.

    Ordering here is deliberately *not* a confidence ranking -- scanners assign
    confidence explicitly. But documentation and UI use this to tell a user whether
    a finding rests on a parsed syntax tree or on a text match.
    """

    AST = "ast"
    """Parsed syntax tree match (tree-sitter). Highest fidelity."""

    PATTERN = "pattern"
    """Regex / textual match. Supplementary to AST, never a replacement."""

    MANIFEST = "manifest"
    """Declared dependency metadata (requirements.txt, pom.xml, package.json...)."""

    BINARY_STRING = "binary_string"
    """String or signature extracted from a binary. Phase 1: simulated firmware."""

    SIMULATED = "simulated"
    """Synthesised evidence for demonstration. Must be labelled in API and UI."""

    MOCK = "mock"
    """Emitted by a mock hardware scanner. No physical device was contacted."""


class CryptoUsage(StrEnum):
    """The cryptographic role the observed primitive plays.

    Role drives migration recommendation: a signature algorithm maps to a PQC
    signature scheme, a key-establishment algorithm to a KEM. Recommending a KEM to
    replace a signature would be a category error, so this field is load-bearing.
    """

    SIGNATURE = "signature"
    KEY_ESTABLISHMENT = "key_establishment"
    ENCRYPTION = "encryption"
    HASHING = "hashing"
    KDF = "kdf"
    MAC = "mac"
    RANDOM = "random"
    CERTIFICATE = "certificate"
    UNKNOWN = "unknown"


class AlgorithmFamily(StrEnum):
    """Resolved algorithm family. Assigned by the knowledge base, not the scanner."""

    ASYMMETRIC = "asymmetric"
    SYMMETRIC = "symmetric"
    HASH = "hash"
    KEM = "kem"
    MAC = "mac"
    KDF = "kdf"
    SIGNATURE = "signature"
    PQC = "pqc"
    UNKNOWN = "unknown"


class QuantumClassification(StrEnum):
    """Quantum exposure classification.

    Sourced from ``knowledge/algorithms/*.json``. Every knowledge-base entry
    carrying one of these values must also carry a rationale and references
    (invariant 9), which the loader enforces.
    """

    QUANTUM_VULNERABLE = "QUANTUM_VULNERABLE"
    """Broken by a known quantum algorithm given a sufficiently capable machine."""

    QUANTUM_IMPACT = "QUANTUM_IMPACT"
    """Security margin measurably reduced, but not broken."""

    QUANTUM_RESILIENT = "QUANTUM_RESILIENT"
    """Retains adequate margin under known quantum attacks."""

    PQC_NATIVE = "PQC_NATIVE"
    """A post-quantum scheme by design."""

    UNKNOWN = "UNKNOWN"
    """The knowledge base has no confident answer. Pairs with requires_review."""


class RiskLevel(StrEnum):
    """Banded risk. Bands and their score thresholds come from risk_rules.json."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class DataLifetime(StrEnum):
    """How long protected data must remain confidential.

    Central to harvest-now-decrypt-later exposure: data that must stay secret for
    decades is at risk from an adversary recording ciphertext today.
    """

    SHORT = "short"
    MEDIUM = "medium"
    LONG = "long"
    UNKNOWN = "unknown"


class BusinessCriticality(StrEnum):
    """Operational importance of the asset the evidence was found in."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class Exposure(StrEnum):
    """Network reachability of the asset."""

    INTERNAL = "internal"
    PARTNER = "partner"
    PUBLIC = "public"
    UNKNOWN = "unknown"


class MigrationStrategy(StrEnum):
    """Shape of the recommended migration. Sourced from pqc_mappings.json."""

    REPLACE = "replace"
    HYBRID = "hybrid"
    PARAMETER_UPGRADE = "parameter_upgrade"
    """e.g. AES-128 -> AES-256; no PQC substitution is appropriate."""

    NO_ACTION = "no_action"
    REQUIRES_REVIEW = "requires_review"


class MigrationPriority(StrEnum):
    IMMEDIATE = "immediate"
    NEAR_TERM = "near_term"
    PLANNED = "planned"
    MONITOR = "monitor"
    NONE = "none"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    PARTIAL = "partial"
    """Some scanners succeeded, others errored. Errors are recorded per scanner."""


class ScanType(StrEnum):
    SOURCE_CODE = "source_code"
    DEPENDENCY = "dependency"
    FIRMWARE = "firmware"
    HARDWARE = "hardware"
    FULL = "full"


class CryptoRelevance(StrEnum):
    """Whether a dependency provides cryptographic functionality.

    Deliberately distinct from vulnerability status: a crypto-relevant dependency is
    not automatically a finding, and an outdated dependency is not automatically a
    cryptographic vulnerability.
    """

    PROVIDES_CRYPTO = "provides_crypto"
    USES_CRYPTO = "uses_crypto"
    CRYPTO_ADJACENT = "crypto_adjacent"
    NOT_CRYPTO = "not_crypto"
    UNKNOWN = "unknown"


class DependencyStatus(StrEnum):
    """Lifecycle state of a declared dependency. Independent of risk."""

    CURRENT = "current"
    OUTDATED = "outdated"
    DEPRECATED = "deprecated"
    UNPINNED = "unpinned"
    UNKNOWN = "unknown"
