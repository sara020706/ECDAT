"""Per-file finding reconciliation -- the *normalization* step of the pipeline.

The three stages of the Stage 2 pipeline are deliberately distinct:

* **detection** (``*_rules.py``) -- a rule matches an AST node and reports what it saw.
  Rules are independent and may overlap, which is a feature: two rules covering the
  same construct from different angles catch more than either alone.
* **normalization** (this module) -- overlapping observations of the *same fact* are
  merged into one, and complementary detail from each is combined.
* **assessment** (``app.risk``) -- the merged evidence is interpreted by the versioned
  knowledge base.

Why merging is needed
---------------------
``hmac.new(key, msg, digestmod=hashlib.sha1).digest()`` contains two call expressions.
The ``hmac.new`` rule and the ``.digest`` rule both fire correctly, and both describe
one HMAC-SHA1 operation. Left alone that reports the same finding twice, once with the
inner digest recovered and once without -- so a CBOM would double-count it *and* show a
less complete version alongside the complete one.

Merging here rather than downstream keeps the CBOM layer's deduplication for its real
job: collapsing findings across files and scanners. This is the narrower case of one
source construct seen twice.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from .findings import Finding


def _identity(f: Finding) -> tuple[object, ...]:
    """Grouping key: findings sharing it describe the same construct.

    Keyed on the *line* rather than the byte range, because the overlapping rules fire
    on nested nodes that start at different offsets within one statement. Algorithm is
    included so two genuinely different primitives on one line stay separate -- a
    chained ``Cipher(algorithms.AES(key), modes.CBC(iv))`` should not collapse AES into
    the mode observation.
    """
    return (
        f.node.start_point[0],
        (f.algorithm or "").upper(),
        (f.protocol or "").upper(),
    )


#: Fields merged from a lower-confidence finding into the surviving one when the
#: survivor left them unset. Each is an independent observation, so combining them
#: loses nothing and produces more complete evidence than either rule alone.
_MERGEABLE = (
    "hash_algorithm",
    "key_size",
    "curve",
    "mode",
    "padding",
    "variant",
    "protocol",
    "library",
    "usage",
    "is_hardcoded",
    "raw_token",
)


def reconcile(findings: Iterable[Finding]) -> list[Finding]:
    """Merge overlapping findings, preserving the most complete observation.

    The survivor is the highest-confidence finding in each group; ties break toward
    the one carrying more populated fields, since that is the more informative
    observation. Confidence is never raised by merging: agreement between two rules
    does not make a detection more certain than the better rule already was.
    """
    groups: dict[tuple[object, ...], list[Finding]] = {}
    for f in findings:
        groups.setdefault(_identity(f), []).append(f)

    merged: list[Finding] = []
    for group in groups.values():
        if len(group) == 1:
            merged.append(group[0])
            continue

        survivor = max(group, key=lambda f: (f.confidence, _populated(f)))
        others = [f for f in group if f is not survivor]

        for other in others:
            for field in _MERGEABLE:
                if getattr(survivor, field) is None:
                    value = getattr(other, field)
                    if value is not None:
                        setattr(survivor, field, value)
            # Keep the merged rules' extra detail, without letting a weaker rule
            # overwrite what the survivor already established.
            for key, value in other.extra.items():
                survivor.extra.setdefault(key, value)

        survivor.extra["merged_rule_ids"] = ",".join(
            sorted({f.rule_id for f in group})
        )
        survivor.extra["merged_rule_count"] = len(group)
        merged.append(survivor)

    return sorted(merged, key=lambda f: (f.node.start_point[0], f.rule_id))


def _populated(f: Finding) -> int:
    """How many observation fields a finding actually filled in."""
    return sum(
        1
        for field in _MERGEABLE
        if getattr(f, field) is not None
    )


def dedupe_exact(findings: Sequence[Finding]) -> list[Finding]:
    """Drop byte-identical duplicates from the same rule.

    A rule can match twice on genuinely repeated syntax; identical position plus
    identical rule means one observation, not two.
    """
    seen: set[tuple[object, ...]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.node.start_byte, f.node.end_byte)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out
