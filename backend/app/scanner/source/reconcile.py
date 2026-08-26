"""Source-scanner adapter over the shared reconciliation mechanism.

The merge algorithm itself lives in :mod:`app.scanner.reconcile` so dependency and
firmware scanners reuse it rather than reimplementing it. This module supplies only the
part that is specific to source code: what "the same fact" means when the observations
came from a syntax tree.

Why merging is needed here
--------------------------
``hmac.new(key, msg, digestmod=hashlib.sha1).digest()`` contains two call expressions.
The ``hmac.new`` rule and the ``.digest`` rule both fire correctly, and both describe one
HMAC-SHA1 operation. Left alone that reports the same finding twice, once with the inner
digest recovered and once without -- so a CBOM would double-count it *and* show a less
complete version alongside the complete one.

Merging here rather than downstream keeps the CBOM layer's deduplication for its real
job: relating findings across files and scanners. This is the narrower case of one source
construct seen twice.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from ..reconcile import MERGEABLE_FIELDS
from ..reconcile import dedupe_exact as _dedupe_exact
from ..reconcile import reconcile as _reconcile
from .findings import Finding

__all__ = ["MERGEABLE_FIELDS", "dedupe_exact", "reconcile"]


def _identity(f: Finding) -> tuple[object, ...]:
    """Grouping key: findings sharing it describe the same construct.

    Keyed on the *line* rather than the byte range, because the overlapping rules fire on
    nested nodes that start at different offsets within one statement. Algorithm is
    included so two genuinely different primitives on one line stay separate -- a chained
    ``Cipher(algorithms.AES(key), modes.CBC(iv))`` should not collapse AES into the mode
    observation.
    """
    return (
        f.node.start_point[0],
        (f.algorithm or "").upper(),
        (f.protocol or "").upper(),
    )


def _sort_key(f: Finding) -> tuple[object, ...]:
    return (f.node.start_point[0], f.rule_id)


def _exact_key(f: Finding) -> tuple[object, ...]:
    """Byte-range identity: the same rule matching the same span twice."""
    return (f.rule_id, f.node.start_byte, f.node.end_byte)


def reconcile(findings: Iterable[Finding]) -> list[Finding]:
    """Merge overlapping source findings, preserving Stage 2 behaviour exactly."""
    return _reconcile(findings, identity=_identity, sort_key=_sort_key)


def dedupe_exact(findings: Sequence[Finding]) -> list[Finding]:
    """Drop byte-identical duplicates from the same rule."""
    return _dedupe_exact(findings, key=_exact_key)
