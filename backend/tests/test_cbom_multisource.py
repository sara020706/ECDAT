"""CBOM builder and cross-source aggregation tests.

The property under test throughout: **deduplication must not destroy provenance.**

The same mechanism observed from three sources is three different facts:

* source evidence says RSA is *used*, at this line;
* dependency evidence says RSA is *available*, from this library;
* firmware evidence says RSA is *present in the image*, at this offset.

Collapsing them into one entry loses all three answers. So the builder relates them and
keeps every row.
"""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest

from app.cbom import (
    CBOMBuilder,
    build_cbom,
    corroboration_index,
    deduplicate_within_source,
    group_by_mechanism,
)
from app.models.enums import (
    CryptoUsage,
    DetectionMethod,
    QuantumClassification,
    RiskLevel,
    SourceType,
)
from app.models.evidence import CryptoEvidence
from app.scanner import ScanContext
from app.scanner.dependency import DependencyScanner
from app.scanner.firmware import FirmwareScanner
from app.scanner.source import SourceCodeScanner

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


@pytest.fixture
def scan_id():
    return uuid4()


def source_ev(scan_id, algorithm="RSA", locator="auth.py:10", **kw) -> CryptoEvidence:
    defaults = {
        "scan_id": scan_id,
        "source_type": SourceType.SOURCE_CODE,
        "locator": locator,
        "file_path": locator.split(":")[0],
        "line": int(locator.split(":")[1]) if ":" in locator else None,
        "language": "python",
        "algorithm": algorithm,
        "usage": CryptoUsage.SIGNATURE,
        "detection_method": DetectionMethod.AST,
        "raw_evidence": f"{algorithm} call",
        "confidence": 0.95,
        "rule_id": "PY-AST-TEST-001",
    }
    defaults.update(kw)
    return CryptoEvidence(**defaults)


def dependency_ev(scan_id, library="pyjwt", capabilities="rsa,ecdsa,hmac", **kw):
    defaults = {
        "scan_id": scan_id,
        "source_type": SourceType.DEPENDENCY,
        "locator": f"requirements.txt:{library}@2.8.0",
        "file_path": "requirements.txt",
        "library": library,
        "library_version": "2.8.0",
        "algorithm": None,
        "detection_method": DetectionMethod.MANIFEST,
        "raw_evidence": f"{library} ==2.8.0",
        "confidence": 0.95,
        "rule_id": "DEP-PYPI-REQUIREMENTS-001",
        "extra": {
            "ecosystem": "pypi",
            "crypto_relevance": "uses_crypto",
            "kb_capability_algorithms": capabilities,
        },
    }
    defaults.update(kw)
    return CryptoEvidence(**defaults)


def firmware_ev(scan_id, algorithm="RSA", offset=0x1000, **kw):
    defaults = {
        "scan_id": scan_id,
        "source_type": SourceType.FIRMWARE,
        "locator": f"fw.bin:0x{offset:x}",
        "file_path": "fw.bin",
        "algorithm": algorithm,
        "detection_method": DetectionMethod.BINARY_STRING,
        "raw_evidence": "oid match",
        "confidence": 0.70,
        "rule_id": "FW-OID-TEST-001",
        "extra": {"offset": f"0x{offset:x}", "detection_tier": "oid"},
    }
    defaults.update(kw)
    return CryptoEvidence(**defaults)


# =============================================================================
# Provenance survives
# =============================================================================
class TestProvenancePreserved:
    def test_three_sources_yield_three_entries(self, scan_id) -> None:
        """One mechanism, three sources, three entries -- not one merged row."""
        evidence = [
            source_ev(scan_id),
            dependency_ev(scan_id),
            firmware_ev(scan_id),
        ]
        doc = build_cbom(
            evidence, knowledge_base_version="1.0.0", risk_model_version="1.0.0"
        )
        assert doc.entry_count == 3
        sources = {e.evidence.source_type for e in doc.entries}
        assert sources == {
            SourceType.SOURCE_CODE,
            SourceType.DEPENDENCY,
            SourceType.FIRMWARE,
        }

    def test_each_entry_keeps_its_own_locator(self, scan_id) -> None:
        evidence = [source_ev(scan_id), dependency_ev(scan_id), firmware_ev(scan_id)]
        doc = build_cbom(
            evidence, knowledge_base_version="1.0.0", risk_model_version="1.0.0"
        )
        locators = {e.evidence.locator for e in doc.entries}
        assert locators == {
            "auth.py:10",
            "requirements.txt:pyjwt@2.8.0",
            "fw.bin:0x1000",
        }

    def test_dependency_entry_still_claims_no_algorithm(self, scan_id) -> None:
        """The builder must not promote capability into an observed algorithm."""
        doc = build_cbom(
            [dependency_ev(scan_id)],
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
        )
        entry = doc.entries[0]
        assert entry.evidence.algorithm is None
        assert "rsa" in str(entry.evidence.extra["kb_capability_algorithms"])

    def test_firmware_offset_survives_into_the_cbom(self, scan_id) -> None:
        doc = build_cbom(
            [firmware_ev(scan_id, offset=0xDEAD)],
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
        )
        assert doc.entries[0].evidence.extra["offset"] == "0xdead"

    def test_detection_method_distinguishes_the_sources(self, scan_id) -> None:
        evidence = [source_ev(scan_id), dependency_ev(scan_id), firmware_ev(scan_id)]
        doc = build_cbom(
            evidence, knowledge_base_version="1.0.0", risk_model_version="1.0.0"
        )
        methods = {e.evidence.detection_method for e in doc.entries}
        assert methods == {
            DetectionMethod.AST,
            DetectionMethod.MANIFEST,
            DetectionMethod.BINARY_STRING,
        }


# =============================================================================
# Cross-source correlation
# =============================================================================
class TestCorrelation:
    def test_capability_relates_to_usage_without_merging(self, scan_id) -> None:
        """A declared library and a source call are related, not the same fact."""
        evidence = [source_ev(scan_id, "RSA"), dependency_ev(scan_id)]
        groups = group_by_mechanism(evidence)
        assert "RSA" in groups
        group = groups["RSA"]
        assert group.is_corroborated
        assert set(group.source_types) == {
            SourceType.SOURCE_CODE,
            SourceType.DEPENDENCY,
        }
        assert group.total == 2

    def test_dependency_groups_under_each_capability(self, scan_id) -> None:
        """One declaration relates to every algorithm the KB attributes to it."""
        groups = group_by_mechanism([dependency_ev(scan_id, capabilities="rsa,ecdsa")])
        assert set(groups) == {"RSA", "ECDSA"}

    def test_unmapped_dependency_groups_by_library(self, scan_id) -> None:
        """With no KB capability, the library name is the only grouping key."""
        groups = group_by_mechanism(
            [dependency_ev(scan_id, library="mystery", extra={"ecosystem": "npm"})]
        )
        assert "MYSTERY" in groups

    def test_single_source_is_not_reported_as_corroborated(self, scan_id) -> None:
        groups = group_by_mechanism([source_ev(scan_id, "AES")])
        assert not groups["AES"].is_corroborated

    def test_corroboration_index_links_across_sources_only(self, scan_id) -> None:
        """Same-source corroboration is reconciliation's job and has already run."""
        evidence = [
            source_ev(scan_id, "RSA", locator="a.py:1"),
            source_ev(scan_id, "RSA", locator="b.py:2"),
            firmware_ev(scan_id, "RSA"),
        ]
        index = corroboration_index(evidence)
        links = index.get("a.py:1", [])
        assert any(link.startswith("firmware:") for link in links)
        assert not any(link.startswith("source_code:") for link in links)

    def test_different_mechanisms_are_not_correlated(self, scan_id) -> None:
        evidence = [source_ev(scan_id, "RSA"), firmware_ev(scan_id, "AES")]
        groups = group_by_mechanism(evidence)
        assert not groups["RSA"].is_corroborated
        assert not groups["AES"].is_corroborated

    def test_correlation_report_labels_each_group(self, scan_id) -> None:
        report = CBOMBuilder.correlation_report(
            [source_ev(scan_id, "RSA"), firmware_ev(scan_id, "RSA")]
        )
        assert any("corroborated" in line for line in report)

    def test_case_insensitive_grouping(self, scan_id) -> None:
        """Spelling differences between sources must not split a mechanism."""
        evidence = [
            source_ev(scan_id, "rsa", locator="a.py:1"),
            firmware_ev(scan_id, "RSA"),
        ]
        groups = group_by_mechanism(evidence)
        assert len(groups) == 1
        assert groups["RSA"].is_corroborated


# =============================================================================
# Deduplication within a source
# =============================================================================
class TestDeduplication:
    def test_identical_observations_in_one_source_collapse(self, scan_id) -> None:
        a = source_ev(scan_id, "AES", locator="a.py:5", usage=CryptoUsage.ENCRYPTION)
        b = source_ev(scan_id, "AES", locator="a.py:5", usage=CryptoUsage.ENCRYPTION)
        survivors, absorbed = deduplicate_within_source([a, b])
        assert len(survivors) == 1
        assert absorbed[survivors[0].locator]

    def test_absorbed_ids_are_traceable(self, scan_id) -> None:
        """Nothing is lost: the underlying evidence ids remain recorded."""
        a = source_ev(scan_id, "AES", locator="a.py:5", confidence=0.9)
        b = source_ev(scan_id, "AES", locator="a.py:5", confidence=0.5)
        survivors, absorbed = deduplicate_within_source([a, b])
        assert survivors[0].confidence == 0.9
        assert str(b.evidence_id) in absorbed[survivors[0].locator]

    def test_cross_source_duplicates_are_not_collapsed(self, scan_id) -> None:
        """Different sources have different observation keys by construction."""
        src = source_ev(scan_id, "RSA", locator="same")
        fw = firmware_ev(scan_id, "RSA")
        survivors, _ = deduplicate_within_source([src, fw])
        assert len(survivors) == 2

    def test_different_locations_survive(self, scan_id) -> None:
        survivors, _ = deduplicate_within_source(
            [source_ev(scan_id, "AES", locator="a.py:1"), source_ev(scan_id, "AES", locator="b.py:1")]
        )
        assert len(survivors) == 2

    def test_merged_ids_reach_the_cbom_entry(self, scan_id) -> None:
        a = source_ev(scan_id, "AES", locator="a.py:5", confidence=0.9)
        b = source_ev(scan_id, "AES", locator="a.py:5", confidence=0.5)
        doc = build_cbom(
            [a, b], knowledge_base_version="1.0.0", risk_model_version="1.0.0"
        )
        assert doc.entry_count == 1
        assert doc.entries[0].merged_evidence_ids


# =============================================================================
# Summary
# =============================================================================
class TestSummary:
    def test_by_source_type_counts(self, scan_id) -> None:
        evidence = [
            source_ev(scan_id, "RSA", locator="a.py:1"),
            source_ev(scan_id, "AES", locator="b.py:1"),
            dependency_ev(scan_id),
            firmware_ev(scan_id),
        ]
        doc = build_cbom(
            evidence, knowledge_base_version="1.0.0", risk_model_version="1.0.0"
        )
        assert doc.summary is not None
        assert doc.summary.by_source_type == {
            "dependency": 1,
            "firmware": 1,
            "source_code": 2,
        }

    def test_unassessed_is_distinguished_from_unknown(self, scan_id) -> None:
        """"Not yet interpreted" and "could not be classified" are different states."""
        doc = build_cbom(
            [source_ev(scan_id)],
            assessments=None,
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
        )
        assert doc.summary is not None
        assert doc.summary.unassessed_entries == 1
        assert doc.entries[0].assessment is None
        assert doc.entries[0].risk_level is RiskLevel.UNKNOWN
        assert doc.entries[0].quantum_classification is QuantumClassification.UNKNOWN

    def test_simulated_entries_are_counted(self, scan_id) -> None:
        mock = firmware_ev(
            scan_id, detection_method=DetectionMethod.SIMULATED
        )
        doc = build_cbom(
            [source_ev(scan_id), mock],
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
        )
        assert doc.summary is not None
        assert doc.summary.simulated_entries == 1

    def test_scanner_review_flag_counts_toward_review(self, scan_id) -> None:
        """A weak *observation* is reviewable even when the KB classified it fine."""
        weak = firmware_ev(
            scan_id, confidence=0.35, extra={"offset": "0x1", "requires_review": True}
        )
        doc = build_cbom(
            [weak], knowledge_base_version="1.0.0", risk_model_version="1.0.0"
        )
        assert doc.summary is not None
        assert doc.summary.requires_review_entries == 1

    def test_by_algorithm_excludes_dependency_rows(self, scan_id) -> None:
        """Dependency rows carry no algorithm, so they cannot inflate the histogram."""
        doc = build_cbom(
            [source_ev(scan_id, "RSA"), dependency_ev(scan_id)],
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
        )
        assert doc.summary is not None
        assert doc.summary.by_algorithm == {"RSA": 1}

    def test_no_invented_composite_score(self, scan_id) -> None:
        """The builder must not improvise a readiness figure."""
        doc = build_cbom(
            [source_ev(scan_id)],
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
        )
        assert doc.summary is not None
        fields = set(doc.summary.model_dump())
        assert not {"pqc_readiness", "score", "grade", "overall_risk"} & fields


# =============================================================================
# Versioning and notices
# =============================================================================
class TestVersioningAndNotices:
    def test_version_triple_is_recorded(self, scan_id) -> None:
        doc = build_cbom(
            [source_ev(scan_id)],
            knowledge_base_version="1.2.3",
            risk_model_version="4.5.6",
        )
        assert doc.cbom_version == "1.0"
        assert doc.knowledge_base_version == "1.2.3"
        assert doc.risk_model_version == "4.5.6"

    def test_firmware_notice_appears_when_firmware_is_present(self, scan_id) -> None:
        doc = build_cbom(
            [firmware_ev(scan_id)],
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
        )
        joined = " ".join(doc.notices)
        assert "static pattern matches" in joined
        assert "not that the cryptography is reachable or used" in joined

    def test_dependency_notice_states_the_distinction(self, scan_id) -> None:
        doc = build_cbom(
            [dependency_ev(scan_id)],
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
        )
        joined = " ".join(doc.notices)
        assert "DECLARED" in joined
        assert "not establish that any algorithm is used" in joined

    def test_no_notice_for_an_absent_source(self, scan_id) -> None:
        """A notice about firmware in a source-only CBOM would be noise."""
        doc = build_cbom(
            [source_ev(scan_id)],
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
        )
        assert not any("firmware" in n.lower() for n in doc.notices)

    def test_entry_order_is_deterministic(self, scan_id) -> None:
        """Two CBOMs over the same evidence must be diffable."""
        evidence = [
            firmware_ev(scan_id),
            source_ev(scan_id, "RSA", locator="b.py:2"),
            dependency_ev(scan_id),
            source_ev(scan_id, "AES", locator="a.py:1"),
        ]
        first = build_cbom(
            evidence, knowledge_base_version="1.0.0", risk_model_version="1.0.0"
        )
        second = build_cbom(
            list(reversed(evidence)),
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
        )
        assert [e.evidence.locator for e in first.entries] == [
            e.evidence.locator for e in second.entries
        ]


# =============================================================================
# No classification in the builder
# =============================================================================
class TestBuilderDoesNotClassify:
    def test_builder_source_has_no_classification_logic(self) -> None:
        """A fourth classification system would defeat the whole architecture."""
        import ast

        builder = Path(__file__).resolve().parents[1] / "app" / "cbom" / "builder.py"
        tree = ast.parse(builder.read_text(encoding="utf-8"))

        docstrings: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(
                node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef
            ):
                body = getattr(node, "body", None)
                if (
                    body
                    and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                ):
                    docstrings.add(id(body[0].value))

        banned = {"QUANTUM_VULNERABLE", "QUANTUM_IMPACT", "PQC_NATIVE"}
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in docstrings
            ):
                for token in banned:
                    assert token not in node.value, (
                        f"builder.py contains classification literal {token}"
                    )

    def test_assessment_is_passed_through_untouched(self, scan_id, engine, kb) -> None:
        """The builder attaches assessments; it does not compute or alter them."""
        e = source_ev(scan_id)
        assessment = engine.assess(e)
        doc = build_cbom(
            [e],
            {e.evidence_id: assessment},
            knowledge_base_version=kb.version,
            risk_model_version=engine.risk_model_version,
        )
        entry = doc.entries[0]
        assert entry.assessment is not None
        assert entry.assessment.assessment_id == assessment.assessment_id
        assert entry.assessment.risk_score == assessment.risk_score
        assert entry.assessment.quantum_classification is (
            assessment.quantum_classification
        )


# =============================================================================
# End to end, all three scanners
# =============================================================================
@pytest.mark.skipif(
    not (EXAMPLES / "dependencies").is_dir() or not (EXAMPLES / "firmware").is_dir(),
    reason="Stage 3 corpora not present",
)
class TestEndToEnd:
    @pytest.fixture(scope="class")
    def multisource(self, kb):
        scan_id = uuid4()
        evidence = []
        for scanner, root in (
            (SourceCodeScanner(), EXAMPLES / "repositories"),
            (DependencyScanner(kb), EXAMPLES / "dependencies"),
            (FirmwareScanner(kb), EXAMPLES / "firmware"),
        ):
            outcome = scanner.scan(
                ScanContext(scan_id=scan_id, root_path=root, component="demo")
            )
            evidence.extend(outcome.evidence)
        return scan_id, evidence

    def test_all_three_sources_contribute(self, multisource, kb, engine) -> None:
        _, evidence = multisource
        doc = build_cbom(
            evidence,
            knowledge_base_version=kb.version,
            risk_model_version=engine.risk_model_version,
        )
        assert doc.summary is not None
        assert set(doc.summary.by_source_type) == {
            "source_code",
            "dependency",
            "firmware",
        }
        for count in doc.summary.by_source_type.values():
            assert count > 0

    def test_assessment_pipeline_consumes_every_source(
        self, multisource, kb, engine
    ) -> None:
        """The existing risk engine must handle all three source types unchanged."""
        _, evidence = multisource
        assessments = {e.evidence_id: engine.assess(e) for e in evidence}
        assert len(assessments) == len(evidence)
        for a in assessments.values():
            assert a.knowledge_base_version == kb.version
            assert a.risk_model_version == engine.risk_model_version

    def test_multi_source_cbom_is_complete(self, multisource, kb, engine) -> None:
        scan_id, evidence = multisource
        assessments = {e.evidence_id: engine.assess(e) for e in evidence}
        doc = build_cbom(
            evidence,
            assessments,
            knowledge_base_version=kb.version,
            risk_model_version=engine.risk_model_version,
            scan_id=scan_id,
        )
        assert doc.summary is not None
        assert doc.summary.unassessed_entries == 0
        assert doc.entry_count == len(doc.entries)
        assert doc.scan_id == scan_id

    def test_rsa_is_corroborated_across_sources(self, multisource) -> None:
        _, evidence = multisource
        groups = group_by_mechanism(evidence)
        assert "RSA" in groups
        rsa = groups["RSA"]
        assert len(rsa.source_types) >= 2, (
            f"RSA should be seen from multiple sources, got {rsa.source_types}"
        )

    def test_no_dependency_row_gained_an_algorithm(self, multisource) -> None:
        _, evidence = multisource
        for e in evidence:
            if e.source_type is SourceType.DEPENDENCY:
                assert e.algorithm is None

    def test_no_firmware_row_fabricated_a_key_size(self, multisource) -> None:
        _, evidence = multisource
        for e in evidence:
            if e.source_type is SourceType.FIRMWARE:
                assert e.key_size is None
                assert e.usage is None
