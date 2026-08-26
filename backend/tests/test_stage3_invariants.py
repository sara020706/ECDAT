"""Stage 3 architectural invariant tests.

Stage 3 added two scanners and a CBOM builder. This file asserts that none of them broke
the invariants the earlier stages established -- in particular that the re-evaluation
guarantee now holds for dependency and firmware evidence too, not only source evidence.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from uuid import uuid4

import pytest

from app.cbom import build_cbom
from app.knowledge import load_knowledge_base
from app.models.enums import DetectionMethod, QuantumClassification, SourceType
from app.models.evidence import CryptoEvidence
from app.risk import RiskEngine
from app.scanner import ScanContext, build_default_registry
from app.scanner.dependency import DependencyScanner
from app.scanner.firmware import FirmwareScanner

BACKEND = Path(__file__).resolve().parents[1]
EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def dependency_evidence(scan_id) -> CryptoEvidence:
    return CryptoEvidence(
        scan_id=scan_id,
        source_type=SourceType.DEPENDENCY,
        locator="requirements.txt:cryptography@42.0.5",
        file_path="requirements.txt",
        library="cryptography",
        library_version="42.0.5",
        detection_method=DetectionMethod.MANIFEST,
        raw_evidence="cryptography ==42.0.5",
        confidence=0.95,
        rule_id="DEP-PYPI-REQUIREMENTS-001",
        extra={"ecosystem": "pypi", "crypto_relevance": "provides_crypto"},
    )


def firmware_evidence(scan_id) -> CryptoEvidence:
    return CryptoEvidence(
        scan_id=scan_id,
        source_type=SourceType.FIRMWARE,
        locator="fw.bin:0x1000",
        file_path="fw.bin",
        algorithm="RSA",
        detection_method=DetectionMethod.BINARY_STRING,
        raw_evidence="rsaEncryption OID",
        confidence=0.70,
        rule_id="FW-OID-FW-OID-RSA-ENCRYPTION",
        extra={"offset": "0x1000", "detection_tier": "oid"},
    )


# =============================================================================
# Invariant 6: re-evaluation without rescanning, for every source type
# =============================================================================
class TestReEvaluationAcrossAllSources:
    @pytest.mark.parametrize("factory", [firmware_evidence])
    def test_firmware_evidence_reassessed_under_a_new_kb(
        self, kb, kb_copy: Path, factory
    ) -> None:
        """The Stage 1 guarantee must hold for firmware evidence too.

        Same evidence object, new knowledge base, different classification -- and the
        evidence byte-identical afterwards.
        """
        evidence = factory(uuid4())
        before = evidence.model_dump()

        v1 = RiskEngine(kb).assess(evidence)
        assert v1.quantum_classification is QuantumClassification.QUANTUM_VULNERABLE

        # Publish 1.1.0 reclassifying RSA. Deliberately incorrect cryptographically --
        # an unmistakable change proves the classification is read from the dataset at
        # assessment time rather than cached. Touches only a temp copy.
        manifest = kb_copy / "manifest.json"
        m = json.loads(manifest.read_text(encoding="utf-8"))
        m["version"] = "1.1.0"
        manifest.write_text(json.dumps(m, indent=2), encoding="utf-8")

        classical = kb_copy / "algorithms" / "classical.json"
        data = json.loads(classical.read_text(encoding="utf-8"))
        for entry in data["algorithms"]:
            if entry["id"] == "rsa":
                entry["quantum_classification"] = "PQC_NATIVE"
                entry["quantum_rationale"] = "TEST FIXTURE -- deliberately incorrect."
        classical.write_text(json.dumps(data, indent=2), encoding="utf-8")

        v2 = RiskEngine(load_knowledge_base(kb_copy)).assess(evidence)

        assert v2.knowledge_base_version == "1.1.0"
        assert v2.quantum_classification is QuantumClassification.PQC_NATIVE
        assert v2.risk_score < v1.risk_score
        assert evidence.model_dump() == before, "evidence must not be mutated"
        assert v1.assessment_id != v2.assessment_id

    def test_dependency_evidence_is_assessable(self, kb, engine) -> None:
        """Dependency evidence carries no algorithm, so UNKNOWN + review is correct.

        This is the honest outcome, not a gap: a manifest does not establish usage, so
        there is nothing for the knowledge base to classify.
        """
        evidence = dependency_evidence(uuid4())
        assessment = engine.assess(evidence)
        assert assessment.quantum_classification is QuantumClassification.UNKNOWN
        assert assessment.requires_review is True
        assert assessment.knowledge_base_version == kb.version
        assert assessment.risk_model_version == engine.risk_model_version

    def test_evidence_from_every_source_carries_both_versions(
        self, kb, engine
    ) -> None:
        scan_id = uuid4()
        for evidence in (dependency_evidence(scan_id), firmware_evidence(scan_id)):
            a = engine.assess(evidence)
            assert a.knowledge_base_version
            assert a.risk_model_version

    def test_reassessment_is_deterministic_for_new_sources(self, engine) -> None:
        evidence = firmware_evidence(uuid4())
        scores = {engine.assess(evidence).risk_score for _ in range(20)}
        assert len(scores) == 1

    def test_cbom_can_be_rebuilt_under_a_new_kb_version(
        self, kb, engine
    ) -> None:
        """A CBOM is rebuilt from stored evidence; no rescan is involved."""
        scan_id = uuid4()
        evidence = [dependency_evidence(scan_id), firmware_evidence(scan_id)]
        before = [e.model_dump() for e in evidence]

        first = build_cbom(
            evidence,
            {e.evidence_id: engine.assess(e) for e in evidence},
            knowledge_base_version=kb.version,
            risk_model_version=engine.risk_model_version,
        )
        second = build_cbom(
            evidence,
            {e.evidence_id: engine.assess(e) for e in evidence},
            knowledge_base_version="9.9.9",
            risk_model_version="9.9.9",
            supersedes_cbom_id=first.cbom_id,
            reevaluated_from_kb_version=kb.version,
        )
        assert second.knowledge_base_version == "9.9.9"
        assert second.supersedes_cbom_id == first.cbom_id
        assert second.reevaluated_from_kb_version == kb.version
        assert [e.model_dump() for e in evidence] == before


# =============================================================================
# Invariant 1: evidence is not mutated by assessment or CBOM building
# =============================================================================
class TestEvidenceImmutability:
    def test_assessment_does_not_mutate_new_source_evidence(self, engine) -> None:
        for evidence in (dependency_evidence(uuid4()), firmware_evidence(uuid4())):
            before = evidence.model_dump()
            engine.assess(evidence)
            assert evidence.model_dump() == before

    def test_cbom_building_does_not_mutate_evidence(self, kb, engine) -> None:
        scan_id = uuid4()
        evidence = [dependency_evidence(scan_id), firmware_evidence(scan_id)]
        before = [e.model_dump() for e in evidence]
        build_cbom(
            evidence,
            knowledge_base_version=kb.version,
            risk_model_version=engine.risk_model_version,
        )
        assert [e.model_dump() for e in evidence] == before

    def test_new_evidence_types_are_frozen(self) -> None:
        from pydantic import ValidationError

        e = firmware_evidence(uuid4())
        with pytest.raises(ValidationError):
            e.algorithm = "AES"  # type: ignore[misc]


# =============================================================================
# Invariant 7: no cryptographic intelligence in any scanner or the builder
# =============================================================================
class TestNoIntelligenceOutsideTheKnowledgeBase:
    #: Every module Stage 3 added or touched that must stay judgement-free.
    MODULES = [
        "app/scanner/reconcile.py",
        "app/scanner/findings.py",
        "app/scanner/dependency/__init__.py",
        "app/scanner/dependency/mapping.py",
        "app/scanner/dependency/npm.py",
        "app/scanner/dependency/pypi.py",
        "app/scanner/dependency/maven.py",
        "app/scanner/firmware/__init__.py",
        "app/scanner/firmware/signatures.py",
        "app/scanner/firmware/strings.py",
        "app/scanner/firmware/metadata.py",
        "app/cbom/builder.py",
        "app/cbom/normalize.py",
    ]

    #: Classification and severity vocabulary. Its appearance in code -- as opposed to
    #: a docstring explaining why a rule exists -- means intelligence has leaked out of
    #: the knowledge base.
    BANNED = {
        "QUANTUM_VULNERABLE",
        "QUANTUM_IMPACT",
        "QUANTUM_RESILIENT",
        "PQC_NATIVE",
        "RiskLevel",
        "CRITICAL",
    }

    @pytest.mark.parametrize("module", MODULES)
    def test_no_classification_literals_in_code(self, module: str) -> None:
        """Checked over the parsed AST, so docstrings may still explain the reasoning."""
        path = BACKEND / module
        tree = ast.parse(path.read_text(encoding="utf-8"))

        docstring_nodes: set[int] = set()
        for node in ast.walk(tree):
            if not isinstance(
                node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef
            ):
                continue
            body = getattr(node, "body", None)
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                docstring_nodes.add(id(body[0].value))

        offences: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if id(node) in docstring_nodes:
                    continue
                for token in self.BANNED:
                    if token in node.value:
                        offences.append(f"string literal {token!r}")
            elif isinstance(node, ast.Name) and node.id in self.BANNED:
                offences.append(f"identifier {node.id}")

        assert offences == [], f"{module}: {offences}"

    def test_dependency_mapping_returns_kb_records_not_judgements(self, kb) -> None:
        """The mapper resolves; it does not classify."""
        from app.scanner.dependency.mapping import PackageMapper

        resolution = PackageMapper(kb).resolve("cryptography", "pypi")
        fields = set(resolution.__dict__) | {
            p for p in dir(resolution) if not p.startswith("_")
        }
        assert not {
            "quantum_classification",
            "risk_score",
            "risk_level",
            "recommendation",
        } & fields

    def test_firmware_confidence_comes_from_the_dataset(self, kb) -> None:
        """Confidence is a judgement about evidence strength, so it lives in the KB."""
        dataset_values = {s.confidence for s in kb.firmware_signatures}
        scanner_source = (
            BACKEND / "app" / "scanner" / "firmware" / "__init__.py"
        ).read_text(encoding="utf-8")
        # The only confidence literals in scanner code are the review threshold and the
        # mock-evidence fallback. No per-algorithm confidences.
        for value in dataset_values:
            if value not in (0.55, 0.50):
                assert f"confidence={value}" not in scanner_source

    def test_new_evidence_has_no_interpretation_fields(self) -> None:
        forbidden = {
            "risk_score",
            "risk_level",
            "quantum_classification",
            "severity",
            "recommendation",
        }
        for evidence in (dependency_evidence(uuid4()), firmware_evidence(uuid4())):
            assert not (forbidden & set(evidence.model_dump()))


# =============================================================================
# Invariant: one pipeline, one reconciliation, one knowledge base
# =============================================================================
class TestSinglePipeline:
    def test_no_per_source_classifier_module_exists(self) -> None:
        """The brief forbids three separate classification systems by name."""
        forbidden = [
            "dependency_crypto_classifier.py",
            "firmware_crypto_classifier.py",
            "source_crypto_classifier.py",
        ]
        for name in forbidden:
            matches = list((BACKEND / "app").rglob(name))
            assert matches == [], f"{name} must not exist: {matches}"

    @pytest.mark.parametrize(
        "module",
        [
            # The source scanner delegates evidence construction to its AST analyzers,
            # so the shared type is constructed there rather than in the orchestrator.
            "app/scanner/source/ast_base.py",
            "app/scanner/dependency/__init__.py",
            "app/scanner/firmware/__init__.py",
        ],
    )
    def test_all_scanners_emit_the_same_evidence_type(self, module: str) -> None:
        """One evidence type for all three sources; no per-source variant."""
        text = (BACKEND / module).read_text(encoding="utf-8")
        assert "CryptoEvidence(" in text, f"{module} must construct the shared type"
        # A per-source evidence class would defeat the whole architecture.
        for variant in ("DependencyEvidence(", "FirmwareEvidence(", "SourceEvidence("):
            assert variant not in text, f"{module} defines a per-source evidence type"

    def test_registry_holds_all_three_scanners(self, kb) -> None:
        registry = build_default_registry(kb)
        assert set(registry.names()) == {"source_code", "dependency", "firmware"}

    def test_registry_without_a_kb_registers_only_source(self) -> None:
        """Scanners needing the KB for lookup are not given a half-built one."""
        registry = build_default_registry()
        assert registry.names() == ("source_code",)

    def test_assessment_is_source_agnostic(self, engine) -> None:
        """The engine must score an identical observation identically from any source.

        This is what lets a new scanner be added without touching the core engine.
        """
        scan_id = uuid4()
        common = {
            "algorithm": "RSA",
            "key_size": 2048,
            "raw_evidence": "rsa",
            "confidence": 0.9,
            "rule_id": "R1",}
        variants = [
            CryptoEvidence(
                scan_id=scan_id,
                source_type=SourceType.SOURCE_CODE,
                locator="a.py:1",
                detection_method=DetectionMethod.AST,
                **common,
            ),
            CryptoEvidence(
                scan_id=scan_id,
                source_type=SourceType.FIRMWARE,
                locator="fw.bin:0x1",
                detection_method=DetectionMethod.BINARY_STRING,
                **common,
            ),
            CryptoEvidence(
                scan_id=scan_id,
                source_type=SourceType.DEPENDENCY,
                locator="pom.xml:x",
                detection_method=DetectionMethod.MANIFEST,
                **common,
            ),
        ]
        scores = {engine.assess(e).risk_score for e in variants}
        classes = {engine.assess(e).quantum_classification for e in variants}
        assert len(scores) == 1, f"source type affected the score: {scores}"
        assert len(classes) == 1


# =============================================================================
# Invariant 9: unknown remains reviewable, never fabricated
# =============================================================================
class TestUnknownRemainsReviewable:
    def test_unmapped_package_is_reviewable(self, kb, tmp_path: Path) -> None:
        (tmp_path / "package.json").write_text(
            json.dumps({"dependencies": {"totally-unknown-crypto-lib": "1.0.0"}})
        )
        outcome = DependencyScanner(kb).scan(
            ScanContext(scan_id=uuid4(), root_path=tmp_path)
        )
        assert outcome.evidence
        e = outcome.evidence[0]
        assert e.extra["crypto_relevance"] == "unknown"
        assert e.extra["requires_review"] is True
        assert e.algorithm is None

    def test_weak_firmware_evidence_is_reviewable(self, kb, tmp_path: Path) -> None:
        (tmp_path / "fw.bin").write_bytes(
            b"\x00" * 16 + b"this build mentions RSA in a log message\x00" + b"\x00" * 64
        )
        outcome = FirmwareScanner(kb).scan(
            ScanContext(scan_id=uuid4(), root_path=tmp_path)
        )
        assert outcome.evidence
        for e in outcome.evidence:
            assert e.extra["requires_review"] is True
            assert e.confidence <= 0.55

    def test_unresolvable_token_still_yields_unknown(self, engine) -> None:
        evidence = CryptoEvidence(
            scan_id=uuid4(),
            source_type=SourceType.FIRMWARE,
            locator="fw.bin:0x1",
            algorithm="Wobblecrypt9000",
            detection_method=DetectionMethod.BINARY_STRING,
            raw_evidence="wobble",
            confidence=0.4,
            rule_id="FW-TEST",
        )
        a = engine.assess(evidence)
        assert a.quantum_classification is QuantumClassification.UNKNOWN
        assert a.requires_review is True
        assert a.resolved_algorithm is None


# =============================================================================
# Knowledge base additions
# =============================================================================
class TestKnowledgeBaseAdditions:
    def test_firmware_signature_dataset_loads(self, kb) -> None:
        assert kb.firmware_signatures
        assert kb.stats()["firmware_signatures"] == len(kb.firmware_signatures)

    def test_every_signature_carries_a_rationale(self, kb) -> None:
        """A confidence value without a stated basis is an unsourced judgement."""
        for sig in kb.firmware_signatures:
            assert sig.rationale, sig.id
            assert len(sig.rationale) > 40, f"{sig.id}: rationale is too thin"

    def test_string_tier_cannot_exceed_the_ceiling(self, kb) -> None:
        """The dataset schema refuses to let a bare string be strong evidence."""
        for sig in kb.firmware_signatures:
            if sig.detection_tier == "string":
                assert sig.confidence <= 0.55, sig.id

    def test_dataset_rejects_an_overconfident_string_signature(
        self, kb_copy: Path
    ) -> None:
        from app.knowledge import MalformedDatasetError

        path = kb_copy / "firmware" / "signatures.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        for sig in data["signatures"]:
            if sig["detection_tier"] == "string":
                sig["confidence"] = 0.95
        path.write_text(json.dumps(data), encoding="utf-8")

        with pytest.raises(MalformedDatasetError) as exc:
            load_knowledge_base(kb_copy)
        assert "0.55" in str(exc.value) or "string" in str(exc.value)

    def test_dataset_rejects_a_too_short_hex_pattern(self, kb_copy: Path) -> None:
        """A short pattern matches any large binary by coincidence."""
        from app.knowledge import MalformedDatasetError

        path = kb_copy / "firmware" / "signatures.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["signatures"][0]["pattern_type"] = "hex"
        data["signatures"][0]["pattern"] = "abcd"
        path.write_text(json.dumps(data), encoding="utf-8")

        with pytest.raises(MalformedDatasetError):
            load_knowledge_base(kb_copy)

    def test_dataset_rejects_a_signature_naming_nothing(self, kb_copy: Path) -> None:
        from app.knowledge import MalformedDatasetError

        path = kb_copy / "firmware" / "signatures.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        sig = data["signatures"][0]
        sig.pop("algorithm_token", None)
        sig.pop("library_token", None)
        sig.pop("curve_token", None)
        sig["algorithm_from_capture"] = False
        path.write_text(json.dumps(data), encoding="utf-8")

        with pytest.raises(MalformedDatasetError):
            load_knowledge_base(kb_copy)

    def test_dataset_notice_states_the_scope(self, kb_copy: Path) -> None:
        path = kb_copy / "firmware" / "signatures.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        notice = data["notice"].lower()
        assert "not" in notice and "reverse engineering" in notice

    def test_library_datasets_are_unchanged_in_shape(self, kb) -> None:
        """Stage 3 consumes the existing library records; it did not restructure them."""
        for lib in kb.libraries:
            assert lib.ecosystem in {"npm", "pypi", "maven"}
            assert lib.package_names
            assert lib.crypto_relevance
