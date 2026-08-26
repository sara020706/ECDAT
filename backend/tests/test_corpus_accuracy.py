"""Corpus precision and recall -- measured, not asserted.

The brief is explicit (instruction 9, and Stage 1 section 29): an accuracy figure only
means something if the methodology supports it. So this module states its methodology
in full, computes precision and recall against hand-labelled ground truth, and reports
the confusion matrix.

Methodology
-----------
* **Corpus**: ``examples/repositories/``, hand-written for this purpose. Nothing is
  copied from a real project, so the expected findings are known exactly rather than
  inferred.
* **Ground truth**: ``expected.json`` per language directory, listing the algorithm
  tokens each file should yield. Written from the source, by reading each call site.
* **Unit of measurement**: one (file, algorithm) pair. Not one per evidence row --
  a file legitimately contains several calls to the same primitive, and counting rows
  would let a duplicate inflate recall.
* **True positive**: an expected (file, algorithm) pair the scanner reported.
* **False negative**: an expected pair the scanner missed.
* **False positive**: a reported pair that is not expected, *or* any finding at all in
  a ``false_positive_*`` file.

What this does not measure
--------------------------
Real-world accuracy. The corpus is synthetic and written by the same author as the
rules, so it measures whether the scanner does what it was designed to do -- not how
it behaves on code nobody anticipated. A figure from this corpus must never be
presented as a general accuracy claim.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from uuid import uuid4

import pytest

from app.scanner import ScanContext, SourceCodeScanner

CORPUS = Path(__file__).resolve().parents[2] / "examples" / "repositories"

pytestmark = pytest.mark.skipif(not CORPUS.is_dir(), reason="corpus not present")


def _load_ground_truth() -> dict[str, set[str]]:
    """Expected (file -> algorithm tokens) across every language directory."""
    truth: dict[str, set[str]] = {}
    for expected_file in sorted(CORPUS.rglob("expected.json")):
        data = json.loads(expected_file.read_text(encoding="utf-8"))
        language_dir = expected_file.parent.name
        for filename, algorithms in data["files"].items():
            truth[f"{language_dir}/{filename}"] = set(algorithms)
    return truth


@pytest.fixture(scope="module")
def scan_result() -> tuple[dict[str, set[str]], list]:
    scanner = SourceCodeScanner()
    ctx = ScanContext(scan_id=uuid4(), root_path=CORPUS)
    outcome = scanner.scan(ctx)
    reported: dict[str, set[str]] = defaultdict(set)
    for e in outcome.evidence:
        if e.algorithm:
            reported[e.file_path or ""].add(e.algorithm)
    return dict(reported), outcome.evidence


class TestCorpusAccuracy:
    def test_ground_truth_exists_for_every_corpus_file(self) -> None:
        """A source file without ground truth is unmeasured, which is a gap."""
        truth = _load_ground_truth()
        assert truth, "no expected.json found"

        source_files = {
            f"{p.parent.name}/{p.name}"
            for p in CORPUS.rglob("*")
            if p.suffix in (".py", ".java", ".js", ".ts", ".tsx") and p.is_file()
        }
        unlabelled = source_files - set(truth)
        assert unlabelled == set(), f"corpus files without ground truth: {unlabelled}"

    def test_no_false_positives(self, scan_result) -> None:
        """Zero findings in false-positive files. Non-negotiable."""
        reported, _ = scan_result
        offenders = {
            path: algos
            for path, algos in reported.items()
            if "false_positive" in path
        }
        assert offenders == {}, f"false positives: {offenders}"

    def test_recall_and_precision(self, scan_result) -> None:
        """Compute and report the confusion matrix.

        Thresholds are set to catch regression, not to advertise a number. The
        printed report is the actual deliverable here.
        """
        reported, evidence = scan_result
        truth = _load_ground_truth()

        tp: list[tuple[str, str]] = []
        fn: list[tuple[str, str]] = []
        fp: list[tuple[str, str]] = []

        for path, expected in sorted(truth.items()):
            got = reported.get(path, set())
            for algorithm in sorted(expected):
                (tp if algorithm in got else fn).append((path, algorithm))
            for algorithm in sorted(got - expected):
                fp.append((path, algorithm))

        precision = len(tp) / (len(tp) + len(fp)) if (tp or fp) else 1.0
        recall = len(tp) / (len(tp) + len(fn)) if (tp or fn) else 1.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall)
            else 0.0
        )

        print()
        print("=" * 72)
        print("CORPUS ACCURACY -- synthetic labelled corpus")
        print("=" * 72)
        print(f"corpus files      : {len(truth)}")
        print(f"evidence rows     : {len(evidence)}")
        print("measurement unit  : (file, algorithm) pairs")
        print()
        print(f"true positives    : {len(tp)}")
        print(f"false negatives   : {len(fn)}")
        print(f"false positives   : {len(fp)}")
        print()
        print(f"precision         : {precision:.3f}")
        print(f"recall            : {recall:.3f}")
        print(f"F1                : {f1:.3f}")
        if fn:
            print()
            print("MISSED:")
            for path, algorithm in fn:
                print(f"  {path}: {algorithm}")
        if fp:
            print()
            print("UNEXPECTED:")
            for path, algorithm in fp:
                print(f"  {path}: {algorithm}")
        print("=" * 72)
        print(
            "NOTE: this corpus is synthetic and authored alongside the rules. It\n"
            "measures whether the scanner does what it was designed to do, not how\n"
            "it behaves on unanticipated code. Not a general accuracy claim."
        )
        print("=" * 72)

        assert not fp, f"unexpected findings: {fp}"
        assert recall >= 0.95, f"recall regressed to {recall:.3f}; missed {fn}"
        assert precision >= 0.95, f"precision regressed to {precision:.3f}"
