"""Corpus snapshot tool -- the regression gate for the Stage 3 reconciliation refactor.

The refactor generalises normalization so dependency and firmware scanners can reuse it.
Its purpose is architectural reuse, **not** behavioural change, so the burden of proof is
that source-scanner output is unchanged.

This tool serialises every field of every evidence row the source scanner produces over
the corpus, in a stable order, to a JSON file. Run before the refactor, run after, and
diff. A difference is a defect to investigate, never a snapshot to update.

Fields deliberately excluded: ``evidence_id``, ``scan_id`` and ``discovered_at``. Those
are freshly generated per scan and would differ on every run regardless of behaviour.
Everything the evidence *contract* promises is included.

Usage::

    python -m tests.snapshot_tool capture tests/snapshots/stage2_corpus.json
    python -m tests.snapshot_tool verify  tests/snapshots/stage2_corpus.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from uuid import UUID

from app.scanner import ScanContext, SourceCodeScanner

CORPUS = Path(__file__).resolve().parents[2] / "examples" / "repositories"

#: Fixed scan id so nothing in the snapshot depends on run order.
FIXED_SCAN_ID = UUID("00000000-0000-0000-0000-0000000000s3".replace("s3", "03"))

#: Excluded because they are generated per run, not part of the behavioural contract.
_VOLATILE = frozenset({"evidence_id", "scan_id", "discovered_at"})


def capture() -> dict:
    """Scan the corpus and return a stable, fully-ordered representation."""
    scanner = SourceCodeScanner()
    outcome = scanner.scan(ScanContext(scan_id=FIXED_SCAN_ID, root_path=CORPUS))

    rows = []
    for e in outcome.evidence:
        row = {
            k: v
            for k, v in e.model_dump(mode="json").items()
            if k not in _VOLATILE
        }
        # `extra` is a dict; sort its keys so ordering cannot cause a false diff.
        if isinstance(row.get("extra"), dict):
            row["extra"] = dict(sorted(row["extra"].items()))
        rows.append(row)

    # Sort by the fields that identify a finding, so the list order is deterministic
    # regardless of traversal order inside the scanner.
    rows.sort(
        key=lambda r: (
            r.get("file_path") or "",
            r.get("line") or 0,
            r.get("rule_id") or "",
            r.get("algorithm") or "",
        )
    )

    return {
        "evidence_count": len(rows),
        "files_examined": outcome.files_examined,
        "files_skipped": outcome.files_skipped,
        # `_duration_ms` is timing, not behaviour.
        "skip_reasons": {
            k: v for k, v in sorted(outcome.skip_reasons.items()) if k != "_duration_ms"
        },
        "errors": sorted(outcome.errors),
        "evidence": rows,
    }


def _diff(expected: dict, actual: dict) -> list[str]:
    """Human-readable differences between two snapshots."""
    problems: list[str] = []

    for key in ("evidence_count", "files_examined", "files_skipped"):
        if expected.get(key) != actual.get(key):
            problems.append(f"{key}: expected {expected.get(key)}, got {actual.get(key)}")

    if expected.get("skip_reasons") != actual.get("skip_reasons"):
        problems.append(
            f"skip_reasons: expected {expected.get('skip_reasons')}, "
            f"got {actual.get('skip_reasons')}"
        )
    if expected.get("errors") != actual.get("errors"):
        problems.append(
            f"errors: expected {expected.get('errors')}, got {actual.get('errors')}"
        )

    exp_rows = expected.get("evidence", [])
    act_rows = actual.get("evidence", [])

    def ident(r: dict) -> str:
        return f"{r.get('locator')}|{r.get('rule_id')}"

    exp_by_id = {ident(r): r for r in exp_rows}
    act_by_id = {ident(r): r for r in act_rows}

    for missing in sorted(set(exp_by_id) - set(act_by_id)):
        problems.append(f"MISSING finding: {missing}")
    for added in sorted(set(act_by_id) - set(exp_by_id)):
        problems.append(f"NEW finding: {added}")

    for key in sorted(set(exp_by_id) & set(act_by_id)):
        before, after = exp_by_id[key], act_by_id[key]
        for field in sorted(set(before) | set(after)):
            if before.get(field) != after.get(field):
                problems.append(
                    f"CHANGED {key} field {field!r}: "
                    f"{before.get(field)!r} -> {after.get(field)!r}"
                )

    return problems


def main() -> int:
    if len(sys.argv) < 3 or sys.argv[1] not in ("capture", "verify"):
        print(__doc__)
        return 2

    mode, target = sys.argv[1], Path(sys.argv[2])
    snapshot = capture()

    if mode == "capture":
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(
            f"captured {snapshot['evidence_count']} evidence rows from "
            f"{snapshot['files_examined']} files -> {target}"
        )
        return 0

    if not target.is_file():
        print(f"snapshot not found: {target}")
        return 2

    expected = json.loads(target.read_text(encoding="utf-8"))
    problems = _diff(expected, snapshot)

    if not problems:
        print(
            f"IDENTICAL: {snapshot['evidence_count']} evidence rows match the snapshot "
            "field for field"
        )
        return 0

    print(f"{len(problems)} DIFFERENCE(S) -- investigate, do not update the snapshot:")
    for p in problems[:60]:
        print(f"  {p}")
    if len(problems) > 60:
        print(f"  ... and {len(problems) - 60} more")
    return 1


if __name__ == "__main__":
    sys.exit(main())
