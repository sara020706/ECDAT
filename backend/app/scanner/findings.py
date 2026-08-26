"""Finding type for scanners that have no syntax tree.

The source scanner's ``Finding`` carries a tree-sitter node, which is the right shape for
AST work and the wrong shape for a manifest entry or a byte offset. Rather than force
dependency and firmware findings to invent a node they do not have, they use this type:
the same observation fields, with a plain string locator.

Both satisfy the :class:`~app.scanner.reconcile.Mergeable` protocol, so one reconciliation
mechanism serves all three scanners. That is the point -- structural typing lets the
shared merge work over both without a common base class forcing an artificial field.

Like the AST ``Finding``, this type has no field for classification, risk or
recommendation. A scanner cannot express a cryptographic judgement because there is
nowhere to put one.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..models.enums import CryptoUsage


@dataclass
class RawFinding:
    """An observation from a non-AST source: a manifest entry, a binary offset.

    ``locator`` is a human-readable position -- ``package.json:jsonwebtoken@9.0.2`` or
    ``firmware.bin:0x1a2c``. It is the analogue of the AST finding's file/line pair and
    goes on to become the evidence locator.
    """

    rule_id: str
    locator: str

    #: Provenance
    file_path: str | None = None
    line: int | None = None
    """Set only when the manifest format genuinely gives a line number."""

    #: Observation. Every field defaults to None, because a scanner reports only what it
    #: actually determined -- an absent value is information, not a gap to be filled.
    algorithm: str | None = None
    hash_algorithm: str | None = None
    key_size: int | None = None
    curve: str | None = None
    mode: str | None = None
    padding: str | None = None
    variant: str | None = None
    protocol: str | None = None
    library: str | None = None
    library_version: str | None = None
    usage: CryptoUsage | None = None
    is_hardcoded: bool | None = None

    raw_token: str | None = None
    """The token exactly as observed, when one was observed."""

    raw_evidence: str = ""
    """The literal text or excerpt the finding rests on. Never a secret value."""

    confidence: float = 0.5
    """Detection certainty only -- never severity."""

    extra: dict[str, str | int | float | bool | None] = field(default_factory=dict)

    def requires_review(self) -> bool:
        """Whether this observation should be flagged for a human.

        A scanner-level signal, distinct from the assessment layer's own
        ``requires_review``: this says "my observation is weak", not "the knowledge base
        could not classify it". Both can be true, for different reasons.
        """
        return bool(self.extra.get("requires_review", False))
