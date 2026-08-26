"""Model invariant tests.

These assert the architectural invariants the models are supposed to make
impossible to violate -- not merely that fields exist.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.models import (
    AssetContext,
    CryptoAssessment,
    CryptoEvidence,
    CryptoUsage,
    DetectionMethod,
    FactorContribution,
    MigrationStrategy,
    QuantumClassification,
    Recommendation,
    RiskLevel,
    ScanRequest,
    SourceType,
)


class TestInvariant1EvidenceIsImmutable:
    def test_evidence_is_frozen(self, make_evidence) -> None:
        ev = make_evidence()
        with pytest.raises(ValidationError):
            ev.algorithm = "AES"  # type: ignore[misc]

    def test_assessment_is_frozen(self) -> None:
        a = CryptoAssessment(
            evidence_id=uuid4(),
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
            quantum_classification=QuantumClassification.QUANTUM_VULNERABLE,
            quantum_rationale="Shor's algorithm applies.",
            risk_score=80,
            risk_level=RiskLevel.CRITICAL,
        )
        with pytest.raises(ValidationError):
            a.risk_score = 10  # type: ignore[misc]


class TestInvariant3RawTokensPreserved:
    def test_algorithm_case_is_preserved(self, make_evidence) -> None:
        """Normalization is the knowledge base's job, so the scanner's exact
        observation must survive into storage."""
        ev = make_evidence(algorithm="SHA256withRSA")
        assert ev.algorithm == "SHA256withRSA"

    def test_whitespace_is_collapsed_but_case_kept(self, make_evidence) -> None:
        ev = make_evidence(algorithm="  RSA   PSS  ")
        assert ev.algorithm == "RSA PSS"


class TestInvariant7NoIntelligenceOnEvidence:
    def test_evidence_has_no_risk_or_classification_fields(self) -> None:
        forbidden = {
            "risk_score",
            "risk_level",
            "quantum_classification",
            "severity",
            "recommendation",
        }
        assert not (forbidden & set(CryptoEvidence.model_fields))

    def test_extra_fields_rejected(self, scan_id) -> None:
        """A scanner must not be able to smuggle a classification through."""
        with pytest.raises(ValidationError):
            CryptoEvidence(
                scan_id=scan_id,
                source_type=SourceType.SOURCE_CODE,
                locator="a.py:1",
                algorithm="RSA",
                detection_method=DetectionMethod.AST,
                raw_evidence="x",
                confidence=0.9,
                rule_id="R1",
                risk_level="HIGH",  # type: ignore[call-arg]
            )


class TestInvariant9NoFabrication:
    def test_key_size_defaults_to_none(self, scan_id) -> None:
        ev = CryptoEvidence(
            scan_id=scan_id,
            source_type=SourceType.SOURCE_CODE,
            locator="a.py:1",
            algorithm="RSA",
            detection_method=DetectionMethod.AST,
            raw_evidence="RSA()",
            confidence=0.9,
            rule_id="R1",
        )
        assert ev.key_size is None

    def test_unknown_classification_requires_review(self) -> None:
        with pytest.raises(ValidationError) as exc:
            CryptoAssessment(
                evidence_id=uuid4(),
                knowledge_base_version="1.0.0",
                risk_model_version="1.0.0",
                quantum_classification=QuantumClassification.UNKNOWN,
                risk_score=50,
                risk_level=RiskLevel.MEDIUM,
                requires_review=False,
            )
        assert "requires_review" in str(exc.value)

    def test_requires_review_needs_a_reason(self) -> None:
        with pytest.raises(ValidationError):
            CryptoAssessment(
                evidence_id=uuid4(),
                knowledge_base_version="1.0.0",
                risk_model_version="1.0.0",
                quantum_classification=QuantumClassification.UNKNOWN,
                risk_score=50,
                risk_level=RiskLevel.MEDIUM,
                requires_review=True,
                review_reasons=(),
            )

    def test_confident_classification_requires_rationale(self) -> None:
        """A classification without a stated basis is an unsourced claim."""
        with pytest.raises(ValidationError) as exc:
            CryptoAssessment(
                evidence_id=uuid4(),
                knowledge_base_version="1.0.0",
                risk_model_version="1.0.0",
                quantum_classification=QuantumClassification.QUANTUM_VULNERABLE,
                quantum_rationale=None,
                risk_score=80,
                risk_level=RiskLevel.CRITICAL,
            )
        assert "rationale" in str(exc.value)


class TestInvariant8VersionsRecorded:
    def test_versions_are_required(self) -> None:
        with pytest.raises(ValidationError):
            CryptoAssessment(
                evidence_id=uuid4(),
                quantum_classification=QuantumClassification.PQC_NATIVE,
                quantum_rationale="NIST FIPS 203.",
                risk_score=0,
                risk_level=RiskLevel.LOW,
            )  # type: ignore[call-arg]


class TestScoreReconciliation:
    """A displayed breakdown that does not sum to the headline score would
    silently break the explainability contract."""

    def test_mismatched_factors_rejected(self) -> None:
        with pytest.raises(ValidationError) as exc:
            CryptoAssessment(
                evidence_id=uuid4(),
                knowledge_base_version="1.0.0",
                risk_model_version="1.0.0",
                quantum_classification=QuantumClassification.QUANTUM_VULNERABLE,
                quantum_rationale="Shor.",
                risk_score=90,
                risk_level=RiskLevel.CRITICAL,
                risk_factors=(
                    FactorContribution(
                        factor_id="quantum_classification",
                        label="Quantum exposure",
                        weight=0.3,
                        raw_score=100.0,
                        contribution=30.0,
                        rationale="broken by Shor",
                    ),
                ),
            )
        assert "reconcile" in str(exc.value)

    def test_matching_factors_accepted(self) -> None:
        a = CryptoAssessment(
            evidence_id=uuid4(),
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
            quantum_classification=QuantumClassification.QUANTUM_VULNERABLE,
            quantum_rationale="Shor.",
            risk_score=30,
            risk_level=RiskLevel.LOW,
            risk_factors=(
                FactorContribution(
                    factor_id="quantum_classification",
                    label="Quantum exposure",
                    weight=0.3,
                    raw_score=100.0,
                    contribution=30.0,
                    rationale="broken by Shor",
                ),
            ),
        )
        assert a.risk_score == 30


class TestRecommendationSanity:
    def test_replace_requires_a_target(self) -> None:
        with pytest.raises(ValidationError):
            Recommendation(
                strategy=MigrationStrategy.REPLACE,
                priority="immediate",  # type: ignore[arg-type]
                target_algorithms=(),
                rationale="x",
                confidence=0.9,
            )

    def test_no_action_must_not_name_targets(self) -> None:
        with pytest.raises(ValidationError):
            Recommendation(
                strategy=MigrationStrategy.NO_ACTION,
                priority="none",  # type: ignore[arg-type]
                target_algorithms=("ml-kem",),
                rationale="x",
                confidence=0.9,
            )


class TestEvidenceValidation:
    def test_must_observe_something(self, scan_id) -> None:
        """Evidence with no algorithm, protocol or library describes nothing."""
        with pytest.raises(ValidationError) as exc:
            CryptoEvidence(
                scan_id=scan_id,
                source_type=SourceType.SOURCE_CODE,
                locator="a.py:1",
                detection_method=DetectionMethod.AST,
                raw_evidence="x",
                confidence=0.9,
                rule_id="R1",
            )
        assert "at least one" in str(exc.value)

    def test_line_requires_file_path(self, scan_id) -> None:
        with pytest.raises(ValidationError):
            CryptoEvidence(
                scan_id=scan_id,
                source_type=SourceType.SOURCE_CODE,
                locator="a.py:1",
                line=5,
                algorithm="RSA",
                detection_method=DetectionMethod.AST,
                raw_evidence="x",
                confidence=0.9,
                rule_id="R1",
            )

    def test_confidence_bounds_enforced(self, make_evidence) -> None:
        with pytest.raises(ValidationError):
            make_evidence(confidence=1.5)
        with pytest.raises(ValidationError):
            make_evidence(confidence=-0.1)

    def test_long_raw_evidence_is_truncated_not_rejected(self, make_evidence) -> None:
        """A minified JS line can be enormous; losing the finding would be worse
        than truncating the excerpt."""
        ev = make_evidence(raw_evidence="x" * 5000)
        assert len(ev.raw_evidence) <= 512
        assert ev.raw_evidence.endswith("...")

    def test_control_characters_stripped(self, make_evidence) -> None:
        ev = make_evidence(raw_evidence="RSA\x00\x1bkey")
        assert "\x00" not in ev.raw_evidence
        assert "\x1b" not in ev.raw_evidence

    def test_simulated_flag_reflects_detection_method(self, make_evidence) -> None:
        assert make_evidence(detection_method=DetectionMethod.AST).is_simulated is False
        assert make_evidence(detection_method=DetectionMethod.MOCK).is_simulated is True
        assert (
            make_evidence(detection_method=DetectionMethod.SIMULATED).is_simulated
            is True
        )


class TestObservationKey:
    def test_same_observation_yields_same_key(self, make_evidence) -> None:
        a = make_evidence(rule_id="R1", confidence=0.9)
        b = make_evidence(rule_id="R2", confidence=0.5)
        assert a.observation_key() == b.observation_key(), (
            "two rules finding the same fact must dedup to one CBOM entry"
        )

    def test_different_location_yields_different_key(self, make_evidence) -> None:
        a = make_evidence(locator="a.py:1")
        b = make_evidence(locator="b.py:1")
        assert a.observation_key() != b.observation_key()

    def test_key_is_case_insensitive_on_algorithm(self, make_evidence) -> None:
        assert (
            make_evidence(algorithm="rsa").observation_key()
            == make_evidence(algorithm="RSA").observation_key()
        )


class TestAssetContext:
    def test_unspecified_marks_defaulted_fields(self) -> None:
        """Silent defaults would make a score look better-informed than it is."""
        ctx = AssetContext.unspecified()
        assert set(ctx.defaulted_fields) == {
            "data_lifetime",
            "business_criticality",
            "exposure",
        }


class TestScanRequest:
    def test_unsupported_language_rejected(self) -> None:
        """Silently skipping an unsupported language would read as 'clean'."""
        with pytest.raises(ValidationError) as exc:
            ScanRequest(repository_url="https://example.com/r", languages=("cobol",))
        assert "cobol" in str(exc.value)

    def test_supported_languages_normalised(self) -> None:
        req = ScanRequest(
            repository_url="https://example.com/r", languages=("Python", " JAVA ")
        )
        assert req.languages == ("python", "java")

    def test_usage_enum_accepts_all_roles(self) -> None:
        assert CryptoUsage.SIGNATURE.value == "signature"
        assert CryptoUsage.KEY_ESTABLISHMENT.value == "key_establishment"
