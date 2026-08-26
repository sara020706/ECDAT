"""Shared finding reconciliation -- the *normalization* stage, for every scanner.

Three stages, kept deliberately distinct:

* **detection** (`source/*_rules.py`, `dependency/*.py`, `firmware/*.py`) -- a rule
  reports what it observed. Rules are independent and may overlap, which is a feature:
  two rules covering one construct from different angles catch more than either alone.
* **normalization** (this module, plus `composite.py`) -- overlapping observations of the
  *same fact* merge into one, combining complementary detail from each.
* **assessment** (`app.knowledge`, `app.risk`) -- the merged evidence is interpreted by
  the versioned knowledge base.

Why this module is generic
--------------------------
Stage 2 implemented this algorithm against tree-sitter findings, keyed on
``node.start_point[0]``. Dependency and firmware scanners have no syntax tree, so that
key does not exist for them. Giving each scanner its own merge would mean three
reconciliation systems -- the same architectural mistake as three classifiers.

So the algorithm takes an **identity function**. Each scanner supplies the notion of
"same fact" that fits its own evidence:

======================  ==========================================================
Scanner                 Identity
======================  ==========================================================
source code             (source line, algorithm, protocol)
dependency              (manifest path, declaration site, package name)
firmware                (exact offset, algorithm, library)
======================  ==========================================================

The merge itself -- which field wins, what gets combined, what is recorded -- is
identical for all three, because "these two observations describe one fact" means the
same thing regardless of where the observations came from.

This module knows nothing about cryptography. It merges observations; it never decides
what an algorithm means.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from typing import Protocol, TypeVar


class Mergeable(Protocol):
    """The minimum a finding must expose to be reconciled.

    Deliberately structural rather than a base class: the source scanner's ``Finding``
    carries a tree-sitter node, and a dependency finding must not be forced to invent
    one just to satisfy an inheritance requirement.
    """

    rule_id: str
    confidence: float
    extra: dict[str, str | int | float | bool | None]


F = TypeVar("F", bound=Mergeable)

#: Fields merged from a lower-confidence finding into the surviving one when the
#: survivor left them unset. Each is an independent observation, so combining them loses
#: nothing and produces more complete evidence than either rule alone.
#:
#: A finding type that lacks one of these is simply skipped for that field, so the same
#: list serves source, dependency and firmware findings without per-scanner branching.
MERGEABLE_FIELDS: tuple[str, ...] = (
    "hash_algorithm",
    "key_size",
    "curve",
    "mode",
    "padding",
    "variant",
    "protocol",
    "library",
    "library_version",
    "usage",
    "is_hardcoded",
    "raw_token",
)


def reconcile(
    findings: Iterable[F],
    identity: Callable[[F], tuple[object, ...]],
    *,
    sort_key: Callable[[F], tuple[object, ...]] | None = None,
    non_transferable: frozenset[str] = frozenset(),
) -> list[F]:
    """Merge findings that share an identity, keeping the most complete observation.

    The survivor of each group is the highest-confidence member; ties break toward the
    one with more populated fields, since that is the more informative observation.
    Complementary fields from the others are merged in.

    Confidence is **never raised** by merging: agreement between two rules does not make
    a detection more certain than the better rule already was. Raising it would let
    corroboration masquerade as stronger evidence.

    ``non_transferable`` names ``extra`` keys that describe *how one particular finding
    was detected* rather than what was observed, and so must never move between
    findings. The generic algorithm cannot know which keys those are -- ``offset`` means
    something to the firmware scanner and nothing to the dependency scanner -- so each
    scanner declares its own. Getting this wrong fabricates evidence: a constant-table
    match at confidence 0.90 that inherits a string match's ``review_reason`` ends up
    carrying a reason quoting a confidence it does not have, and an offset copied from a
    sibling points at bytes this finding never matched.

    ``sort_key`` controls the order of the returned list. Supplied by the caller because
    a stable order matters for reproducible output and only the caller knows what
    ordering is meaningful for its evidence.
    """
    groups: dict[tuple[object, ...], list[F]] = {}
    for f in findings:
        groups.setdefault(identity(f), []).append(f)

    merged: list[F] = []
    for group in groups.values():
        if len(group) == 1:
            merged.append(group[0])
            continue

        survivor = max(group, key=lambda f: (f.confidence, _populated(f)))
        others = [f for f in group if f is not survivor]

        for other in others:
            for field in MERGEABLE_FIELDS:
                if getattr(survivor, field, None) is None:
                    value = getattr(other, field, None)
                    if value is not None:
                        setattr(survivor, field, value)
            # Keep the merged rules' extra detail, without letting a weaker rule
            # overwrite what the survivor already established, and without moving
            # per-detection metadata onto an observation it does not describe.
            for key, value in other.extra.items():
                if key in non_transferable:
                    continue
                survivor.extra.setdefault(key, value)

        # Review is the one flag that must travel, because it is a *warning*: if any
        # merged observation was uncertain, the merged finding inherits the doubt. The
        # reason is stated in the survivor's own terms rather than copied, so it can
        # never quote a confidence or tier that belongs to a different finding.
        if (
            "requires_review" in non_transferable
            and not survivor.extra.get("requires_review")
            and any(f.extra.get("requires_review") for f in group)
        ):
            survivor.extra["requires_review"] = True
            survivor.extra["review_reason"] = (
                "merged with a lower-confidence observation of the same fact that "
                "required review"
            )

        survivor.extra["merged_rule_ids"] = ",".join(
            sorted({f.rule_id for f in group})
        )
        survivor.extra["merged_rule_count"] = len(group)
        merged.append(survivor)

    if sort_key is not None:
        merged.sort(key=sort_key)
    return merged


def _populated(f: Mergeable) -> int:
    """How many observation fields a finding actually filled in."""
    return sum(1 for field in MERGEABLE_FIELDS if getattr(f, field, None) is not None)


def dedupe_exact(
    findings: Sequence[F], key: Callable[[F], tuple[object, ...]]
) -> list[F]:
    """Drop findings that are identical by the caller's key.

    A rule can match twice on genuinely repeated syntax or a repeated manifest entry;
    identical position plus identical rule means one observation, not two.
    """
    seen: set[tuple[object, ...]] = set()
    out: list[F] = []
    for f in findings:
        k = key(f)
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out
