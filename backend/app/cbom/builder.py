"""CBOM builder: evidence + assessment -> ``CBOMDocument``.

Minimal by intent. This stage needs the CBOM to demonstrate that source, dependency and
firmware evidence coexist with provenance intact; full export, the CycloneDX adapter and
the re-evaluation endpoint are later work.

What the builder does **not** do
--------------------------------
Classify anything. It has no algorithm table, no severity mapping and no risk logic. It
pairs each evidence row with the assessment it was given and counts what it holds. Every
cryptographic judgement in a CBOM produced here came from the versioned knowledge base
and the risk engine, and the document records which versions those were.

That restraint is the point: a builder that computed its own view of a finding would be a
fourth classification system, and the whole architecture exists to have exactly one.
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from uuid import UUID

from ..models.assessment import CryptoAssessment
from ..models.cbom import CBOMDocument, CBOMEntry, CBOMSummary
from ..models.evidence import CryptoEvidence
from .normalize import corroboration_index, deduplicate_within_source, group_by_mechanism

logger = logging.getLogger(__name__)

__all__ = ["CBOMBuilder", "build_cbom"]

#: Notices attached to a document when evidence of the relevant kind is present. Each is
#: contractual: a client must not be able to mistake simulated capability for real
#: analysis, so the document says so itself rather than relying on a UI to remember.
_SOURCE_NOTICES = {
    "firmware": (
        "Firmware findings are static pattern matches over binary content "
        "(Simulated Firmware Cryptographic Evidence Analysis — Phase 1). A match "
        "indicates a pattern is present in the image, not that the cryptography is "
        "reachable or used."
    ),
    "dependency": (
        "Dependency findings record that a library is DECLARED. They do not establish "
        "that any algorithm is used; algorithm capability from the knowledge base is "
        "recorded as capability metadata, never as an observed algorithm."
    ),
    "hardware": (
        "Hardware findings in this build are mock evidence. No physical device was "
        "contacted."
    ),
    "network": (
        "Network findings in this build are simulated demonstration data. No network "
        "discovery was performed."
    ),
}


class CBOMBuilder:
    """Assembles a CBOM from evidence and the assessments made of it."""

    def __init__(
        self,
        knowledge_base_version: str,
        risk_model_version: str,
    ) -> None:
        # Recorded on the document (invariant 8): a CBOM is only interpretable relative
        # to the versions that produced its assessments.
        self._kb_version = knowledge_base_version
        self._risk_model_version = risk_model_version

    def build(
        self,
        evidence: Sequence[CryptoEvidence],
        assessments: Mapping[UUID, CryptoAssessment] | None = None,
        *,
        scan_id: UUID | None = None,
        target: str | None = None,
        supersedes_cbom_id: UUID | None = None,
        reevaluated_from_kb_version: str | None = None,
    ) -> CBOMDocument:
        """Build a document over the supplied evidence.

        ``assessments`` maps ``evidence_id`` to its current assessment. Evidence with no
        assessment yields an entry with ``assessment=None`` -- an honest "discovered but
        not yet interpreted" state, which is more useful than omitting the row.
        """
        assessments = assessments or {}

        # Collapse rows describing the same fact within one source. Cross-source
        # observations are deliberately *not* merged (see normalize module docstring).
        deduped, absorbed = deduplicate_within_source(evidence)
        corroboration = corroboration_index(deduped)

        entries: list[CBOMEntry] = []
        for e in sorted(deduped, key=_entry_sort_key):
            extra_links = corroboration.get(e.locator, [])
            merged_ids = absorbed.get(e.locator, [])

            entry = CBOMEntry(
                evidence=e,
                assessment=assessments.get(e.evidence_id),
                merged_evidence_ids=tuple(UUID(i) for i in merged_ids),
            )
            entries.append(entry)

            if extra_links:
                # Corroboration lives on the entry rather than merging the rows, so a
                # reviewer can follow a source finding to the dependency and firmware
                # observations that support it while each keeps its own provenance.
                logger.debug(
                    "entry %s corroborated by %s", e.locator, ", ".join(extra_links)
                )

        document = CBOMDocument(
            knowledge_base_version=self._kb_version,
            risk_model_version=self._risk_model_version,
            scan_id=scan_id,
            target=target,
            entries=tuple(entries),
            summary=self._summarise(entries),
            supersedes_cbom_id=supersedes_cbom_id,
            reevaluated_from_kb_version=reevaluated_from_kb_version,
            notices=self._notices(entries),
        )
        return document

    # ------------------------------------------------------------------ summary
    @staticmethod
    def _summarise(entries: Sequence[CBOMEntry]) -> CBOMSummary:
        """Count what the document holds.

        Plain counts only. No composite score is invented here: the PQC readiness figure
        is the risk layer's to compute from documented inputs, and a serializer
        improvising one would be exactly the duplicated-intelligence problem the
        architecture forbids.
        """
        by_risk: Counter[str] = Counter()
        by_quantum: Counter[str] = Counter()
        by_source: Counter[str] = Counter()
        by_algorithm: Counter[str] = Counter()

        unassessed = 0
        requires_review = 0
        simulated = 0

        for entry in entries:
            e = entry.evidence
            by_source[e.source_type.value] += 1

            if e.algorithm:
                by_algorithm[e.algorithm.upper()] += 1

            # Read the entry's own computed values rather than deriving them here.
            # CBOMEntry already resolves the unassessed case, and duplicating that
            # would put risk vocabulary into the builder -- where a divergence between
            # the two would be invisible.
            by_risk[entry.risk_level.value] += 1
            by_quantum[entry.quantum_classification.value] += 1

            if entry.assessment is None:
                # Counted separately because "not yet interpreted" and "could not be
                # classified" are different states a reviewer must distinguish.
                unassessed += 1
            elif entry.assessment.requires_review:
                requires_review += 1

            # A scanner-level review flag is separate from the assessment's: it says the
            # *observation* is weak, not that the knowledge base could not classify it.
            if e.extra.get("requires_review") and (
                entry.assessment is None or not entry.assessment.requires_review
            ):
                requires_review += 1

            if e.is_simulated:
                simulated += 1

        return CBOMSummary(
            total_entries=len(entries),
            by_risk_level=dict(sorted(by_risk.items())),
            by_quantum_classification=dict(sorted(by_quantum.items())),
            by_source_type=dict(sorted(by_source.items())),
            by_algorithm=dict(sorted(by_algorithm.items())),
            unassessed_entries=unassessed,
            requires_review_entries=requires_review,
            simulated_entries=simulated,
        )

    @staticmethod
    def _notices(entries: Sequence[CBOMEntry]) -> tuple[str, ...]:
        """Scope notices for the source types actually present.

        Attached to the document rather than left to the UI, so the caveat cannot be
        lost when a CBOM is exported or forwarded.
        """
        present = {entry.evidence.source_type.value for entry in entries}
        return tuple(
            notice for source, notice in _SOURCE_NOTICES.items() if source in present
        )

    # -------------------------------------------------------------- correlation
    @staticmethod
    def correlation_report(evidence: Iterable[CryptoEvidence]) -> list[str]:
        """Human-readable cross-source summary, for diagnostics and the demo.

        Shows which mechanisms were seen from more than one source. Corroboration is
        worth surfacing because it changes what a reviewer can conclude: a library both
        declared and called is confirmed usage, while one only declared may be unused.
        """
        groups = group_by_mechanism(evidence)
        lines: list[str] = []
        for mechanism in sorted(groups):
            group = groups[mechanism]
            marker = "corroborated" if group.is_corroborated else "single-source"
            lines.append(f"{group.summary()}  [{marker}]")
        return lines


def build_cbom(
    evidence: Sequence[CryptoEvidence],
    assessments: Mapping[UUID, CryptoAssessment] | None = None,
    *,
    knowledge_base_version: str,
    risk_model_version: str,
    scan_id: UUID | None = None,
    target: str | None = None,
    supersedes_cbom_id: UUID | None = None,
    reevaluated_from_kb_version: str | None = None,
) -> CBOMDocument:
    """Convenience wrapper around :class:`CBOMBuilder`.

    Forwards the re-evaluation linkage as well as the basics: a rebuilt CBOM needs to
    record which document it supersedes and under which knowledge base version, or the
    change cannot be presented as a diff.
    """
    return CBOMBuilder(knowledge_base_version, risk_model_version).build(
        evidence,
        assessments,
        scan_id=scan_id,
        target=target,
        supersedes_cbom_id=supersedes_cbom_id,
        reevaluated_from_kb_version=reevaluated_from_kb_version,
    )


def _entry_sort_key(e: CryptoEvidence) -> tuple[object, ...]:
    """Stable ordering: by source, then location, then rule.

    Deterministic output matters because two CBOMs over the same evidence must be
    diffable -- that is what makes a re-evaluation legible.
    """
    return (
        e.source_type.value,
        e.file_path or "",
        e.locator,
        e.rule_id,
    )
