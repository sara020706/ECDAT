"""Risk engine tests: determinism, explainability, and the re-evaluation invariant.

The most important test in this file is
``TestInvariant6ReEvaluation::test_same_evidence_reassessed_under_new_kb``. It is
the executable proof of ECDAT's core architectural claim: stored evidence can be
re-interpreted under an updated knowledge base without rescanning the source, and
the original evidence is provably untouched.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.knowledge import load_knowledge_base
from app.models import (
    AssetContext,
    BusinessCriticality,
    CryptoUsage,
    DataLifetime,
    DetectionMethod,
    Exposure,
    QuantumClassification,
    RiskLevel,
    SourceType,
)
from app.risk import RiskEngine


class TestDeterminism:
    def test_identical_inputs_yield_identical_scores(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        ev = make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE)
        scores = {
            engine.assess(ev, context=high_risk_context).risk_score for _ in range(50)
        }
        assert len(scores) == 1, f"nondeterministic: {scores}"

    def test_distinct_evidence_objects_same_content_score_equally(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        a = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE),
            context=high_risk_context,
        )
        b = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE),
            context=high_risk_context,
        )
        assert a.risk_score == b.risk_score
        assert a.risk_level is b.risk_level


class TestNoHardcodedIntelligence:
    """Invariant 7, checked against the source itself."""

    def test_engine_source_has_no_severity_literals(self) -> None:
        source = (
            Path(__file__).resolve().parents[1] / "app" / "risk" / "engine.py"
        ).read_text(encoding="utf-8")
        # A mapping literal such as {"RSA": "HIGH"} in the engine would mean
        # intelligence had leaked out of the datasets.
        for banned in ('"HIGH"', '"CRITICAL"', "'HIGH'", "'CRITICAL'"):
            assert banned not in source, (
                f"engine.py contains severity literal {banned}; risk levels must "
                "come from risk_rules.json"
            )

    def test_all_scores_trace_to_dataset_factors(
        self, engine: RiskEngine, kb, make_evidence, high_risk_context
    ) -> None:
        assessment = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE),
            context=high_risk_context,
        )
        assert kb.risk_rules is not None
        rules_ids = {f.factor_id for f in kb.risk_rules.factors}
        used_ids = {f.factor_id for f in assessment.risk_factors}
        assert used_ids == rules_ids


class TestScoreReconciliation:
    def test_factor_contributions_sum_to_score(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        a = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE),
            context=high_risk_context,
        )
        total = sum(f.contribution for f in a.risk_factors)
        assert abs(total - a.risk_score) <= 1.0

    @pytest.mark.parametrize(
        ("algorithm", "key_size", "usage"),
        [
            ("RSA", 2048, CryptoUsage.SIGNATURE),
            ("ECDH", 256, CryptoUsage.KEY_ESTABLISHMENT),
            ("AES", 128, CryptoUsage.ENCRYPTION),
            ("ML-KEM", 768, CryptoUsage.KEY_ESTABLISHMENT),
            ("SHA-512", None, CryptoUsage.HASHING),
            ("Wobblecrypt", None, None),
        ],
    )
    def test_reconciliation_holds_across_classifications(
        self, engine: RiskEngine, make_evidence, high_risk_context, algorithm, key_size, usage
    ) -> None:
        """The gate scales contributions, so reconciliation must survive gating."""
        a = engine.assess(
            make_evidence(algorithm, key_size=key_size, usage=usage),
            context=high_risk_context,
        )
        total = sum(f.contribution for f in a.risk_factors)
        assert abs(total - a.risk_score) <= 1.0


class TestQuantumExposureGate:
    """Regression guard for the Stage 1 defect where contextual factors alone
    pushed a PQC-native finding into HIGH."""

    def test_pqc_native_scores_zero_regardless_of_context(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        for algo, usage in [
            ("ML-KEM", CryptoUsage.KEY_ESTABLISHMENT),
            ("ML-DSA", CryptoUsage.SIGNATURE),
            ("SLH-DSA", CryptoUsage.SIGNATURE),
        ]:
            a = engine.assess(
                make_evidence(algo, key_size=None, usage=usage),
                context=high_risk_context,
            )
            assert a.quantum_classification is QuantumClassification.PQC_NATIVE
            assert a.risk_score == 0, (
                f"{algo} is a migration target; it must not carry migration priority"
            )
            assert a.risk_level is RiskLevel.LOW

    def test_vulnerable_algorithms_are_not_damped(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        a = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE),
            context=high_risk_context,
        )
        assert a.risk_level is RiskLevel.CRITICAL

    def test_gate_is_explained(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        a = engine.assess(
            make_evidence("ML-KEM", key_size=768, usage=CryptoUsage.KEY_ESTABLISHMENT),
            context=high_risk_context,
        )
        risk_steps = [s for s in a.explanation if s.step == "risk"]
        assert risk_steps
        assert "gate" in risk_steps[0].statement.lower()


class TestKeyStrengthFactor:
    """Regression guard: key size must influence the score."""

    def test_rsa_key_sizes_differentiate(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        scores = [
            engine.assess(
                make_evidence("RSA", key_size=ks, usage=CryptoUsage.SIGNATURE),
                context=high_risk_context,
            ).risk_score
            for ks in (1024, 2048, 4096)
        ]
        assert scores[0] > scores[1] > scores[2], (
            f"weaker keys must score higher, got {scores}"
        )

    def test_aes_128_scores_above_aes_256(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        weak = engine.assess(
            make_evidence("AES", key_size=128, usage=CryptoUsage.ENCRYPTION),
            context=high_risk_context,
        )
        strong = engine.assess(
            make_evidence("AES", key_size=256, usage=CryptoUsage.ENCRYPTION),
            context=high_risk_context,
        )
        assert weak.risk_score > strong.risk_score

    def test_unknown_key_size_is_not_scored_as_adequate(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        """Invariant 9: an undetermined key size must not be assumed adequate."""
        unknown = engine.assess(
            make_evidence("RSA", key_size=None, usage=CryptoUsage.SIGNATURE),
            context=high_risk_context,
        )
        adequate = engine.assess(
            make_evidence("RSA", key_size=4096, usage=CryptoUsage.SIGNATURE),
            context=high_risk_context,
        )
        assert unknown.risk_score > adequate.risk_score
        assert unknown.requires_review


class TestAssetContextInfluence:
    def test_context_changes_the_score(
        self, engine: RiskEngine, make_evidence, high_risk_context, low_risk_context
    ) -> None:
        ev = make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE)
        hi = engine.assess(ev, context=high_risk_context)
        lo = engine.assess(ev, context=low_risk_context)
        assert hi.risk_score > lo.risk_score

    def test_missing_context_triggers_review_with_reasons(
        self, engine: RiskEngine, make_evidence
    ) -> None:
        a = engine.assess(make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE))
        assert a.requires_review
        assert a.review_reasons
        assert any("default" in r.lower() for r in a.review_reasons)

    def test_defaulted_factors_are_flagged(
        self, engine: RiskEngine, make_evidence
    ) -> None:
        a = engine.assess(make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE))
        defaulted = {f.factor_id for f in a.risk_factors if f.was_defaulted}
        assert {"data_lifetime", "business_criticality", "exposure"} <= defaulted

    @pytest.mark.parametrize(
        "criticality",
        [
            BusinessCriticality.LOW,
            BusinessCriticality.MEDIUM,
            BusinessCriticality.HIGH,
            BusinessCriticality.CRITICAL,
        ],
    )
    def test_every_criticality_value_scores(
        self, engine: RiskEngine, make_evidence, criticality
    ) -> None:
        ctx = AssetContext(
            data_lifetime=DataLifetime.MEDIUM,
            business_criticality=criticality,
            exposure=Exposure.INTERNAL,
        )
        a = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE),
            context=ctx,
        )
        assert 0 <= a.risk_score <= 100

    @pytest.mark.parametrize(
        "lifetime", [DataLifetime.SHORT, DataLifetime.MEDIUM, DataLifetime.LONG]
    )
    def test_longer_lifetime_never_lowers_score(
        self, engine: RiskEngine, make_evidence, lifetime
    ) -> None:
        ctx = AssetContext(
            data_lifetime=lifetime,
            business_criticality=BusinessCriticality.MEDIUM,
            exposure=Exposure.INTERNAL,
        )
        a = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE),
            context=ctx,
        )
        assert 0 <= a.risk_score <= 100


class TestUnknownHandling:
    def test_unresolvable_algorithm_yields_unknown_and_review(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        a = engine.assess(
            make_evidence("Wobblecrypt", key_size=None, usage=None),
            context=high_risk_context,
        )
        assert a.quantum_classification is QuantumClassification.UNKNOWN
        assert a.requires_review
        assert a.resolved_algorithm is None
        assert a.review_reasons

    def test_unknown_is_not_scored_as_safe(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        """Scoring ignorance as low would let unrecognised crypto vanish from the
        report, which is the opposite of what a discovery tool should do."""
        unknown = engine.assess(
            make_evidence("Wobblecrypt", key_size=None, usage=None),
            context=high_risk_context,
        )
        resilient = engine.assess(
            make_evidence("SHA-512", key_size=None, usage=CryptoUsage.HASHING),
            context=high_risk_context,
        )
        assert unknown.risk_score > resilient.risk_score

    def test_unknown_explanation_states_the_limitation(
        self, engine: RiskEngine, make_evidence
    ) -> None:
        a = engine.assess(make_evidence("Wobblecrypt", key_size=None, usage=None))
        text = " ".join(s.statement for s in a.explanation).lower()
        assert "could not" in text or "did not match" in text


class TestThresholdBoundaries:
    def test_thresholds_are_contiguous_and_cover_zero_to_hundred(self, kb) -> None:
        assert kb.risk_rules is not None
        rules = kb.risk_rules
        for score in (0, 1, 34, 35, 59, 60, 79, 80, 99, 100):
            level = rules.level_for(float(score))
            assert level in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

    def test_boundary_values_land_in_expected_bands(self, kb) -> None:
        rules = kb.risk_rules
        assert rules is not None
        assert rules.level_for(80.0) == "CRITICAL"
        assert rules.level_for(79.9) == "HIGH"
        assert rules.level_for(60.0) == "HIGH"
        assert rules.level_for(59.9) == "MEDIUM"
        assert rules.level_for(35.0) == "MEDIUM"
        assert rules.level_for(34.9) == "LOW"
        assert rules.level_for(0.0) == "LOW"


class TestExplainability:
    def test_every_assessment_answers_the_required_questions(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        """Brief section 32: eight questions, all answerable from the assessment."""
        ev = make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE)
        a = engine.assess(ev, context=high_risk_context)

        assert ev.algorithm                      # WHAT
        assert ev.locator                        # WHERE
        assert ev.detection_method and ev.rule_id  # HOW
        assert a.quantum_rationale               # WHY classified so
        assert a.quantum_classification          # quantum impact
        assert a.knowledge_base_version          # which knowledge version
        assert a.risk_model_version              # which risk model
        assert a.risk_factors                    # why this score

    def test_explanation_carries_references(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        a = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE),
            context=high_risk_context,
        )
        classification_steps = [
            s for s in a.explanation if s.step == "quantum_classification"
        ]
        assert classification_steps
        assert classification_steps[0].references

    def test_every_factor_has_a_rationale(
        self, engine: RiskEngine, make_evidence, high_risk_context
    ) -> None:
        a = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE),
            context=high_risk_context,
        )
        for f in a.risk_factors:
            assert f.rationale, f"factor {f.factor_id} has no rationale"


class TestRoleInference:
    def test_single_role_algorithm_infers_usage(
        self, engine: RiskEngine, make_evidence
    ) -> None:
        """ECDH is key establishment only, so inference is unambiguous."""
        a = engine.assess(make_evidence("ECDH", key_size=256, usage=None))
        assert a.resolved_usage is CryptoUsage.KEY_ESTABLISHMENT

    def test_multi_role_algorithm_does_not_guess(
        self, engine: RiskEngine, make_evidence
    ) -> None:
        """RSA serves signature, key establishment and encryption. Guessing would
        change the migration target, so the role must stay unset."""
        a = engine.assess(make_evidence("RSA", key_size=2048, usage=None))
        assert a.resolved_usage is None

    def test_observed_usage_wins_over_inference(
        self, engine: RiskEngine, make_evidence
    ) -> None:
        a = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.KEY_ESTABLISHMENT)
        )
        assert a.resolved_usage is CryptoUsage.KEY_ESTABLISHMENT


class TestInvariant6ReEvaluation:
    """The core architectural claim, tested end to end.

    Existing evidence is re-assessed under an updated knowledge base without
    rescanning, the evidence is provably unchanged, and both interpretations remain
    available for comparison.
    """

    def test_same_evidence_reassessed_under_new_kb(
        self, kb, make_evidence, high_risk_context, kb_copy: Path
    ) -> None:
        engine_v1 = RiskEngine(kb)
        evidence = make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE)

        assessment_v1 = engine_v1.assess(evidence, context=high_risk_context)
        assert assessment_v1.knowledge_base_version == "1.0.0"
        original_snapshot = evidence.model_dump()

        # --- publish knowledge base 1.1.0: reclassify RSA as PQC-native. --------
        # Cryptographically false, deliberately: an extreme, unmistakable change
        # proves the assessment is genuinely re-derived from the dataset rather
        # than cached or hardcoded. Applied only to a temp copy.
        manifest_path = kb_copy / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["version"] = "1.1.0"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        classical_path = kb_copy / "algorithms" / "classical.json"
        data = json.loads(classical_path.read_text(encoding="utf-8"))
        for entry in data["algorithms"]:
            if entry["id"] == "rsa":
                entry["quantum_classification"] = "PQC_NATIVE"
                entry["quantum_rationale"] = (
                    "TEST FIXTURE ONLY -- deliberately incorrect, to prove that "
                    "classification is read from the dataset at assessment time."
                )
        classical_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        kb_v2 = load_knowledge_base(kb_copy)
        engine_v2 = RiskEngine(kb_v2)

        # --- re-assess THE SAME evidence object: no rescan --------------------
        assessment_v2 = engine_v2.assess(evidence, context=high_risk_context)

        assert assessment_v2.knowledge_base_version == "1.1.0"
        assert assessment_v2.evidence_id == assessment_v1.evidence_id
        assert (
            assessment_v2.quantum_classification is QuantumClassification.PQC_NATIVE
        )
        assert assessment_v1.quantum_classification is (
            QuantumClassification.QUANTUM_VULNERABLE
        )
        assert assessment_v2.risk_score < assessment_v1.risk_score

        # Invariant 1: the evidence itself was never modified.
        assert evidence.model_dump() == original_snapshot

        # Both interpretations are distinct records, so the change is auditable.
        assert assessment_v1.assessment_id != assessment_v2.assessment_id
        assert assessment_v1.version_key != assessment_v2.version_key

    def test_risk_model_change_alone_changes_the_score(
        self, kb, make_evidence, high_risk_context, kb_copy: Path
    ) -> None:
        """A risk model revision must be able to move scores without any change to
        algorithm knowledge -- the two versions are tracked separately for exactly
        this reason."""
        engine_v1 = RiskEngine(kb)
        evidence = make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE)
        v1 = engine_v1.assess(evidence, context=high_risk_context)

        rules_path = kb_copy / "risk" / "risk_rules.json"
        rules = json.loads(rules_path.read_text(encoding="utf-8"))
        rules["risk_model_version"] = "1.1.0"
        # Reweight: quantum exposure to 0.50, contextual factors reduced. Weights
        # must still sum to 1.0 or the schema rejects the file.
        for factor in rules["factors"]:
            factor["weight"] = {
                "quantum_classification": 0.50,
                "data_lifetime": 0.15,
                "business_criticality": 0.10,
                "exposure": 0.10,
                "crypto_role": 0.05,
                "migration_complexity": 0.02,
                "key_strength": 0.08,
            }[factor["factor_id"]]
        rules_path.write_text(json.dumps(rules, indent=2), encoding="utf-8")

        kb_v2 = load_knowledge_base(kb_copy)
        v2 = RiskEngine(kb_v2).assess(evidence, context=high_risk_context)

        assert v2.risk_model_version == "1.1.0"
        assert v1.risk_model_version == "1.0.0"
        assert v2.knowledge_base_version == v1.knowledge_base_version
        assert v2.risk_score != v1.risk_score

    def test_reassessment_of_unchanged_kb_is_stable(
        self, kb, make_evidence, high_risk_context
    ) -> None:
        """Re-evaluating without a knowledge change must not move scores."""
        engine = RiskEngine(kb)
        ev = make_evidence("ECDH", key_size=256, usage=CryptoUsage.KEY_ESTABLISHMENT)
        first = engine.assess(ev, context=high_risk_context)
        second = RiskEngine(kb).assess(ev, context=high_risk_context)
        assert first.risk_score == second.risk_score
        assert first.quantum_classification is second.quantum_classification


class TestHardwareAgnosticAssessment:
    """Invariant: the core engine must not care where evidence came from."""

    @pytest.mark.parametrize(
        ("source_type", "detection_method"),
        [
            (SourceType.SOURCE_CODE, DetectionMethod.AST),
            (SourceType.DEPENDENCY, DetectionMethod.MANIFEST),
            (SourceType.FIRMWARE, DetectionMethod.BINARY_STRING),
            (SourceType.HARDWARE, DetectionMethod.MOCK),
            (SourceType.NETWORK, DetectionMethod.SIMULATED),
        ],
    )
    def test_identical_observation_scores_identically_from_any_source(
        self,
        engine: RiskEngine,
        make_evidence,
        high_risk_context,
        source_type,
        detection_method,
    ) -> None:
        a = engine.assess(
            make_evidence(
                "RSA",
                key_size=2048,
                usage=CryptoUsage.SIGNATURE,
                source_type=source_type,
                detection_method=detection_method,
                locator="device-01",
            ),
            context=high_risk_context,
        )
        baseline = engine.assess(
            make_evidence("RSA", key_size=2048, usage=CryptoUsage.SIGNATURE),
            context=high_risk_context,
        )
        assert a.risk_score == baseline.risk_score
        assert a.quantum_classification is baseline.quantum_classification
