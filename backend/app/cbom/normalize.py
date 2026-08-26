"""Cross-source evidence relating -- **without** destroying provenance.

The same cryptographic mechanism can be observed from several sources. RSA might appear
as:

* a **source** finding -- ``Signature.getInstance("SHA256withRSA")`` at a call site;
* a **dependency** capability -- ``bcprov-jdk18on`` provides RSA;
* a **firmware** finding -- an rsaEncryption OID in an image.

These are **not duplicates.** They are different facts about the same mechanism, and
each one answers a question the others cannot:

======================  ===================================================
Source evidence         RSA is *used*, at this line
Dependency capability   RSA is *available*, from this library
Firmware evidence       RSA is *present in the image*, at this offset
======================  ===================================================

Collapsing them into one entry would lose all three answers and leave a finding nobody
can act on. So this module **relates** rather than merges: each observation keeps its own
CBOM entry with its own provenance, and corroboration is recorded as a cross-reference.

The narrower job of merging genuinely-duplicate observations *within* one scanner belongs
to :mod:`app.scanner.reconcile` and has already happened by the time evidence reaches
here.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from ..models.enums import SourceType
from ..models.evidence import CryptoEvidence


@dataclass
class CorrelationGroup:
    """Observations of one mechanism, grouped across sources.

    ``mechanism`` is the raw observed token, upper-cased for grouping only -- the
    evidence rows keep their own spelling. Canonicalisation is the knowledge base's job,
    and doing it here would duplicate that authority.
    """

    mechanism: str
    by_source: dict[SourceType, list[CryptoEvidence]] = field(
        default_factory=lambda: defaultdict(list)
    )

    @property
    def source_types(self) -> tuple[SourceType, ...]:
        return tuple(sorted(self.by_source, key=lambda s: s.value))

    @property
    def total(self) -> int:
        return sum(len(v) for v in self.by_source.values())

    @property
    def is_corroborated(self) -> bool:
        """True when more than one source observed this mechanism.

        Corroboration is worth surfacing because it changes what a reviewer can
        conclude: a library that is declared *and* called is a confirmed usage, while a
        library that is only declared may be dead weight.
        """
        return len(self.by_source) > 1

    def summary(self) -> str:
        parts = [
            f"{source.value}={len(items)}"
            for source, items in sorted(
                self.by_source.items(), key=lambda kv: kv[0].value
            )
        ]
        return f"{self.mechanism}: " + ", ".join(parts)


def group_by_mechanism(
    evidence: Iterable[CryptoEvidence],
) -> dict[str, CorrelationGroup]:
    """Group evidence by observed mechanism, preserving every row.

    Dependency evidence carries no algorithm by design -- a manifest declares
    availability, not usage -- so it is grouped by the *library* it names, and by each
    algorithm the knowledge base says that library can provide. That is what lets a
    dependency capability be related to a source usage without either being restated as
    the other.
    """
    groups: dict[str, CorrelationGroup] = {}

    def add(key: str, item: CryptoEvidence) -> None:
        k = key.upper()
        group = groups.get(k)
        if group is None:
            group = CorrelationGroup(mechanism=k)
            groups[k] = group
        group.by_source[item.source_type].append(item)

    for e in evidence:
        if e.algorithm:
            add(e.algorithm, e)
            continue

        if e.source_type is SourceType.DEPENDENCY:
            # Relate the declaration to the capabilities the KB attributed to it. The
            # evidence row still carries no algorithm; this is a grouping key, not a
            # claim about the evidence.
            capabilities = e.extra.get("kb_capability_algorithms")
            if isinstance(capabilities, str) and capabilities:
                for algo in capabilities.split(","):
                    if algo.strip():
                        add(algo.strip(), e)
                continue

        if e.library:
            add(e.library, e)
        elif e.protocol:
            add(e.protocol, e)


    return groups


def corroboration_index(
    evidence: Sequence[CryptoEvidence],
) -> dict[str, list[str]]:
    """Map each evidence locator to the locators that corroborate it.

    Used to populate a CBOM entry's cross-references, so a reviewer looking at a source
    finding can see the dependency and firmware observations that support it -- and vice
    versa -- without the entries being merged.
    """
    groups = group_by_mechanism(evidence)
    index: dict[str, list[str]] = defaultdict(list)

    for group in groups.values():
        if not group.is_corroborated:
            continue
        members = [e for items in group.by_source.values() for e in items]
        for item in members:
            for other in members:
                if other.locator == item.locator:
                    continue
                if other.source_type is item.source_type:
                    # Same-source corroboration is reconciliation's job, and it has
                    # already run. Cross-referencing within a source would only restate
                    # what the scanner already merged.
                    continue
                label = f"{other.source_type.value}:{other.locator}"
                if label not in index[item.locator]:
                    index[item.locator].append(label)

    return {k: sorted(v) for k, v in index.items()}


def deduplicate_within_source(
    evidence: Sequence[CryptoEvidence],
) -> tuple[list[CryptoEvidence], dict[str, list[str]]]:
    """Collapse rows that share an ``observation_key`` within one source.

    Returns the survivors plus a map from each survivor's locator to the evidence ids it
    absorbed, so the underlying rows remain traceable. Nothing is discarded from the
    evidence store -- this affects the CBOM *view*, and evidence stays append-only
    (invariant 1).

    Two rows sharing an observation key describe the same primitive at the same place.
    Keeping both would double-count in every CBOM summary.
    """
    survivors: dict[tuple, CryptoEvidence] = {}
    absorbed: dict[str, list[str]] = defaultdict(list)

    for e in evidence:
        key = e.observation_key()
        existing = survivors.get(key)
        if existing is None:
            survivors[key] = e
            continue
        # Keep the higher-confidence row; it is the better observation of the same fact.
        keep, drop = (
            (existing, e) if existing.confidence >= e.confidence else (e, existing)
        )
        survivors[key] = keep
        absorbed[keep.locator].append(str(drop.evidence_id))

    return list(survivors.values()), {k: sorted(v) for k, v in absorbed.items()}
