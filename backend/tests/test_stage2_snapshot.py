"""Stage 2 behavioural snapshot -- the regression gate for later refactors.

Stage 3 generalises the reconciliation mechanism so dependency and firmware scanners
can reuse it. That refactor exists for architectural reuse, **not** behavioural change,
so this test asserts the source scanner still produces exactly what it produced before:
126 evidence rows, every field identical.

A failure here is a defect to investigate. Do **not** regenerate the snapshot to make it
pass -- that would convert a silent behaviour change into a permanent one, which is the
specific failure mode this file exists to prevent.

Regenerate only when a change to source-scanner output is *intended*, and say so in
PROCESS_LOG.md with the reason.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.snapshot_tool import capture

SNAPSHOT = Path(__file__).parent / "snapshots" / "stage2_corpus.json"

pytestmark = pytest.mark.skipif(
    not SNAPSHOT.is_file(), reason="Stage 2 snapshot not present"
)


@pytest.fixture(scope="module")
def expected() -> dict:
    return json.loads(SNAPSHOT.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def actual() -> dict:
    return capture()


class TestStage2OutputUnchanged:
    def test_evidence_count_unchanged(self, expected, actual) -> None:
        assert actual["evidence_count"] == expected["evidence_count"], (
            "the source scanner produced a different number of findings; the "
            "reconciliation refactor was supposed to be behaviour-preserving"
        )

    def test_coverage_counters_unchanged(self, expected, actual) -> None:
        assert actual["files_examined"] == expected["files_examined"]
        assert actual["files_skipped"] == expected["files_skipped"]
        assert actual["skip_reasons"] == expected["skip_reasons"]

    def test_no_new_errors(self, expected, actual) -> None:
        assert actual["errors"] == expected["errors"]

    def test_every_finding_is_field_identical(self, expected, actual) -> None:
        """The strict check: same findings, same values, field for field."""

        def key(row: dict) -> str:
            return f"{row['locator']}|{row['rule_id']}"

        exp = {key(r): r for r in expected["evidence"]}
        act = {key(r): r for r in actual["evidence"]}

        assert set(act) - set(exp) == set(), (
            f"new findings appeared: {sorted(set(act) - set(exp))[:5]}"
        )
        assert set(exp) - set(act) == set(), (
            f"findings disappeared: {sorted(set(exp) - set(act))[:5]}"
        )

        differences: list[str] = []
        for k in sorted(exp):
            before, after = exp[k], act[k]
            for field in sorted(set(before) | set(after)):
                if before.get(field) != after.get(field):
                    differences.append(
                        f"{k}.{field}: {before.get(field)!r} -> {after.get(field)!r}"
                    )

        assert differences == [], (
            f"{len(differences)} field change(s), first few: {differences[:8]}"
        )

    def test_snapshot_covers_all_four_languages(self, expected) -> None:
        """Guards against a snapshot that silently stops covering a language."""
        languages = {r["language"] for r in expected["evidence"]}
        assert {"python", "java", "javascript", "typescript"} <= languages

    def test_snapshot_excludes_volatile_fields(self, expected) -> None:
        """Volatile fields would make the snapshot fail on every run for no reason."""
        for row in expected["evidence"][:5]:
            assert "evidence_id" not in row
            assert "scan_id" not in row
            assert "discovered_at" not in row
