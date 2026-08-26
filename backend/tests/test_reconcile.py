"""Shared reconciliation mechanism tests.

Stage 3 generalised the Stage 2 merge algorithm so dependency and firmware scanners
reuse it rather than each getting its own. Three reconciliation systems would be the
same architectural mistake as three classifiers.

These tests cover the mechanism directly. That the *source scanner's* behaviour is
unchanged is asserted separately and more strictly by ``test_stage2_snapshot.py``, which
compares 126 evidence rows field for field.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from app.scanner.findings import RawFinding
from app.scanner.reconcile import (
    MERGEABLE_FIELDS,
    dedupe_exact,
    reconcile,
)


@dataclass
class Stub:
    """A minimal finding satisfying the Mergeable protocol.

    Structural typing is the point: this stub shares no base class with either real
    finding type, yet the same merge works over it. That is what lets the source
    scanner's node-carrying ``Finding`` and the manifest-based ``RawFinding`` use one
    mechanism without either inventing a field to satisfy the other.
    """

    rule_id: str
    confidence: float
    group: str = "g"
    algorithm: str | None = None
    hash_algorithm: str | None = None
    key_size: int | None = None
    library: str | None = None
    usage: str | None = None
    extra: dict = field(default_factory=dict)


def by_group(f: Stub) -> tuple[object, ...]:
    return (f.group,)


class TestMergeBehaviour:
    def test_single_finding_passes_through(self) -> None:
        f = Stub("R1", 0.9)
        assert reconcile([f], identity=by_group) == [f]

    def test_highest_confidence_survives(self) -> None:
        low = Stub("LOW", 0.4, algorithm="AES")
        high = Stub("HIGH", 0.9, algorithm="AES")
        result = reconcile([low, high], identity=by_group)
        assert len(result) == 1
        assert result[0].rule_id == "HIGH"

    def test_complementary_fields_are_merged_in(self) -> None:
        """Each rule saw part of the picture; together they see more."""
        strong = Stub("STRONG", 0.9, algorithm="HMAC")
        weak = Stub("WEAK", 0.5, algorithm="HMAC", hash_algorithm="SHA-256")
        result = reconcile([strong, weak], identity=by_group)
        assert len(result) == 1
        assert result[0].rule_id == "STRONG"
        assert (
            result[0].hash_algorithm == "SHA-256"
        ), "the surviving finding should absorb detail the weaker one established"

    def test_survivor_fields_are_not_overwritten(self) -> None:
        """A weaker rule must not displace what the stronger one established."""
        strong = Stub("STRONG", 0.9, algorithm="AES", key_size=256)
        weak = Stub("WEAK", 0.3, algorithm="AES", key_size=128)
        result = reconcile([strong, weak], identity=by_group)
        assert result[0].key_size == 256

    def test_ties_break_toward_the_more_complete_finding(self) -> None:
        sparse = Stub("SPARSE", 0.7, algorithm="AES")
        complete = Stub(
            "COMPLETE", 0.7, algorithm="AES", hash_algorithm="SHA-256", key_size=256
        )
        result = reconcile([sparse, complete], identity=by_group)
        assert result[0].rule_id == "COMPLETE"

    def test_confidence_is_never_raised_by_merging(self) -> None:
        """Corroboration must not masquerade as stronger evidence.

        Two rules agreeing does not make a detection more certain than the better rule
        already was -- if it did, a noisy rule could inflate a good one.
        """
        a = Stub("A", 0.6, algorithm="AES")
        b = Stub("B", 0.6, algorithm="AES")
        result = reconcile([a, b], identity=by_group)
        assert result[0].confidence == 0.6

    def test_merge_provenance_is_recorded(self) -> None:
        result = reconcile(
            [Stub("A", 0.9, algorithm="X"), Stub("B", 0.5, algorithm="X")],
            identity=by_group,
        )
        assert result[0].extra["merged_rule_count"] == 2
        assert result[0].extra["merged_rule_ids"] == "A,B"

    def test_extra_from_others_is_absorbed_without_overwriting(self) -> None:
        strong = Stub("S", 0.9, extra={"shared": "kept", "only_strong": 1})
        weak = Stub("W", 0.4, extra={"shared": "discarded", "only_weak": 2})
        result = reconcile([strong, weak], identity=by_group)
        assert result[0].extra["shared"] == "kept"
        assert result[0].extra["only_strong"] == 1
        assert result[0].extra["only_weak"] == 2

    def test_distinct_identities_stay_separate(self) -> None:
        a = Stub("A", 0.9, group="one")
        b = Stub("B", 0.9, group="two")
        assert len(reconcile([a, b], identity=by_group)) == 2

    def test_three_way_merge(self) -> None:
        result = reconcile(
            [
                Stub("A", 0.9, algorithm="RSA"),
                Stub("B", 0.6, algorithm="RSA", hash_algorithm="SHA-256"),
                Stub("C", 0.4, algorithm="RSA", key_size=2048),
            ],
            identity=by_group,
        )
        assert len(result) == 1
        assert result[0].rule_id == "A"
        assert result[0].hash_algorithm == "SHA-256"
        assert result[0].key_size == 2048
        assert result[0].extra["merged_rule_count"] == 3

    def test_empty_input(self) -> None:
        assert reconcile([], identity=by_group) == []

    def test_missing_field_is_skipped_not_an_error(self) -> None:
        """A finding type lacking a mergeable field must not break the merge.

        This is what lets one list of mergeable fields serve findings from three
        scanners without per-scanner branching.
        """

        @dataclass
        class Minimal:
            rule_id: str
            confidence: float
            extra: dict = field(default_factory=dict)

        result = reconcile(
            [Minimal("A", 0.9), Minimal("B", 0.5)], identity=lambda f: ("same",)
        )
        assert len(result) == 1
        assert result[0].extra["merged_rule_count"] == 2


class TestSortOrder:
    def test_sort_key_is_applied(self) -> None:
        findings = [
            Stub("C", 0.9, group="3"),
            Stub("A", 0.9, group="1"),
            Stub("B", 0.9, group="2"),
        ]
        result = reconcile(findings, identity=by_group, sort_key=lambda f: (f.rule_id,))
        assert [f.rule_id for f in result] == ["A", "B", "C"]

    def test_without_a_sort_key_order_is_group_insertion(self) -> None:
        """Deterministic even without an explicit sort, so output is reproducible."""
        findings = [Stub("A", 0.9, group="z"), Stub("B", 0.9, group="a")]
        first = [f.rule_id for f in reconcile(findings, identity=by_group)]
        second = [f.rule_id for f in reconcile(findings, identity=by_group)]
        assert first == second


class TestDedupeExact:
    def test_identical_keys_collapse(self) -> None:
        findings = [Stub("A", 0.9), Stub("A", 0.9), Stub("B", 0.9)]
        result = dedupe_exact(findings, key=lambda f: (f.rule_id,))
        assert [f.rule_id for f in result] == ["A", "B"]

    def test_first_occurrence_is_kept(self) -> None:
        first = Stub("A", 0.9, algorithm="first")
        second = Stub("A", 0.9, algorithm="second")
        result = dedupe_exact([first, second], key=lambda f: (f.rule_id,))
        assert result[0].algorithm == "first"

    def test_empty_input(self) -> None:
        assert dedupe_exact([], key=lambda f: (f.rule_id,)) == []


class TestPerScannerIdentities:
    """Each scanner supplies the notion of "same fact" that fits its evidence."""

    def test_dependency_identity_groups_by_manifest_and_package(self) -> None:
        from app.scanner.dependency import _identity as dep_identity

        a = RawFinding(
            rule_id="R1",
            locator="package.json:x@1",
            file_path="package.json",
            library="x",
        )
        b = RawFinding(
            rule_id="R2",
            locator="package.json:x@2",
            file_path="package.json",
            library="X",
        )
        c = RawFinding(
            rule_id="R3", locator="other.json:x@1", file_path="other.json", library="x"
        )

        assert dep_identity(a) == dep_identity(b), "case-insensitive package match"
        assert dep_identity(a) != dep_identity(
            c
        ), "different manifests are different facts"

    def test_dependency_identity_ignores_version(self) -> None:
        """The same package declared twice with different specifiers is one conflict."""
        from app.scanner.dependency import _identity as dep_identity

        a = RawFinding(rule_id="R", locator="r.txt:p@1.0", file_path="r.txt", library="p")
        b = RawFinding(rule_id="R", locator="r.txt:p@2.0", file_path="r.txt", library="p")
        assert dep_identity(a) == dep_identity(b)

    def test_firmware_identity_keys_on_the_exact_offset(self) -> None:
        """Distinct offsets are distinct observations.

        This test previously asserted that offsets within 0x100 of each other shared an
        identity, on the theory that two rules covering one table should merge. The
        Stage 3 adversarial review showed 256 bytes is wide enough to span unrelated
        structures, and that merging across them attached a ``curve`` from one DER object
        to a pattern 128 bytes away that cannot establish one. An offset means the bytes
        at that offset; only the same offset is the same observation.
        """
        from app.scanner.firmware import _identity as fw_identity

        at_10 = RawFinding(
            rule_id="R1",
            locator="f:0x10",
            file_path="f",
            algorithm="AES",
            extra={"offset_decimal": 0x10},
        )
        same_offset_other_rule = RawFinding(
            rule_id="R2",
            locator="f:0x10",
            file_path="f",
            algorithm="AES",
            extra={"offset_decimal": 0x10},
        )
        nearby = RawFinding(
            rule_id="R3",
            locator="f:0x40",
            file_path="f",
            algorithm="AES",
            extra={"offset_decimal": 0x40},
        )
        far = RawFinding(
            rule_id="R4",
            locator="f:0x9000",
            file_path="f",
            algorithm="AES",
            extra={"offset_decimal": 0x9000},
        )
        assert fw_identity(at_10) == fw_identity(
            same_offset_other_rule
        ), "two rules matching the same bytes are one observation"
        assert fw_identity(at_10) != fw_identity(
            nearby
        ), "0x30 apart is not the same bytes"
        assert fw_identity(at_10) != fw_identity(far)

    def test_firmware_identity_separates_offsetless_findings(self) -> None:
        """Mock entries carry no ``offset_decimal`` and must not all collapse together.

        They previously all keyed to bucket ``-1``, so every same-algorithm entry in one
        mock file merged into one and the rest were discarded. The locator fallback keeps
        them distinct.
        """
        from app.scanner.firmware import _identity as fw_identity

        a = RawFinding(
            rule_id="FW-MOCK-EVIDENCE-001",
            locator="d.mockfw.json:0x1000",
            file_path="d.mockfw.json",
            algorithm="AES",
            extra={"detection_tier": "mock"},
        )
        b = RawFinding(
            rule_id="FW-MOCK-EVIDENCE-001",
            locator="d.mockfw.json:0x9000",
            file_path="d.mockfw.json",
            algorithm="AES",
            extra={"detection_tier": "mock"},
        )
        assert fw_identity(a) != fw_identity(b)

    def test_firmware_identity_separates_algorithms(self) -> None:
        from app.scanner.firmware import _identity as fw_identity

        aes = RawFinding(
            rule_id="R1",
            locator="f:0x10",
            file_path="f",
            algorithm="AES",
            extra={"offset_decimal": 0x10},
        )
        sha = RawFinding(
            rule_id="R2",
            locator="f:0x20",
            file_path="f",
            algorithm="SHA-256",
            extra={"offset_decimal": 0x20},
        )
        assert fw_identity(aes) != fw_identity(sha)

    def test_source_identity_uses_line_and_algorithm(self) -> None:
        """The Stage 2 identity is unchanged; the snapshot test proves the output is."""
        from app.scanner.source.reconcile import _identity as src_identity

        class FakeNode:
            def __init__(self, line: int) -> None:
                self.start_point = (line, 0)

        @dataclass
        class SrcFinding:
            rule_id: str
            node: object
            algorithm: str | None = None
            protocol: str | None = None
            confidence: float = 0.9
            extra: dict = field(default_factory=dict)

        a = SrcFinding("R1", FakeNode(5), algorithm="AES")
        b = SrcFinding("R2", FakeNode(5), algorithm="aes")
        c = SrcFinding("R3", FakeNode(6), algorithm="AES")
        assert src_identity(a) == src_identity(b)
        assert src_identity(a) != src_identity(c)


class TestMergeableFieldList:
    def test_library_version_is_mergeable(self) -> None:
        """Added for dependency findings, which carry a resolved version."""
        assert "library_version" in MERGEABLE_FIELDS

    def test_no_interpretation_field_is_mergeable(self) -> None:
        """Reconciliation merges observations, never classifications.

        A classification in this list would mean the merge could combine two
        interpretations -- which is the assessment layer's job, under a recorded
        knowledge base version.
        """
        forbidden = {
            "risk_score",
            "risk_level",
            "quantum_classification",
            "recommendation",
            "severity",
        }
        assert not (forbidden & set(MERGEABLE_FIELDS))

    def test_confidence_is_not_mergeable(self) -> None:
        assert "confidence" not in MERGEABLE_FIELDS

    def test_rule_id_is_not_mergeable(self) -> None:
        """The surviving rule id must identify the rule that actually won."""
        assert "rule_id" not in MERGEABLE_FIELDS


class TestNoDuplicateImplementation:
    """Architectural check: exactly one merge algorithm exists."""

    def test_source_adapter_delegates(self) -> None:
        """`source/reconcile.py` must be an adapter, not a second implementation."""
        from pathlib import Path

        source_module = (
            Path(__file__).resolve().parents[1]
            / "app"
            / "scanner"
            / "source"
            / "reconcile.py"
        )
        text = source_module.read_text(encoding="utf-8")
        assert (
            "from ..reconcile import" in text
        ), "the source adapter must import the shared mechanism"
        # A second merge loop here would mean the refactor had been undone.
        assert (
            "merged_rule_ids" not in text
        ), "merge bookkeeping belongs in the shared module, not the adapter"

    @pytest.mark.parametrize(
        "module",
        [
            "app/scanner/dependency/__init__.py",
            "app/scanner/firmware/__init__.py",
        ],
    )
    def test_new_scanners_use_the_shared_mechanism(self, module: str) -> None:
        from pathlib import Path

        text = (Path(__file__).resolve().parents[1] / module).read_text(encoding="utf-8")
        assert "from ..reconcile import" in text
        assert "merged_rule_ids" not in text
