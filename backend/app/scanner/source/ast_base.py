"""Shared tree-sitter analysis machinery.

The reason ECDAT parses rather than greps is instruction 8 of the Stage 2 brief:
distinguish real API usage from comments, string literals, documentation, variable
names and unrelated identifiers. A syntax tree makes that distinction structural --
a rule matches a *call expression* node, so a comment mentioning RSA is simply not a
node the rule can match. No amount of regex tuning achieves the same thing.

What lives here: tree walking, source-location extraction, import tracking, literal
resolution and a small amount of local dataflow (following a constant binding to
recover a key size). What does not live here: any statement about what an algorithm
means.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path

from pydantic import ValidationError
from tree_sitter import Language, Node, Parser, Tree

from ...models.enums import DetectionMethod, SourceType
from ...models.evidence import CryptoEvidence
from ..base import ScanContext, ScanOutcome
from ..composite import CompositeParts, parse_composite
from .findings import Finding, ImportTable, SourceLocation
from .reconcile import dedupe_exact, reconcile

logger = logging.getLogger(__name__)

__all__ = [
    "MAX_SNIPPET",
    "Finding",
    "ImportTable",
    "SourceLocation",
    "TreeSitterAnalyzer",
]

#: Maximum characters of source kept as ``raw_evidence``. Long enough to show the
#: call, short enough that a minified line cannot bloat the database. The evidence
#: model truncates as well; this keeps the snippet readable rather than merely bounded.
MAX_SNIPPET = 240


class TreeSitterAnalyzer(ABC):
    """Base class for a per-language AST analyzer."""

    #: Language name as used in scan requests and stored evidence.
    language: str = ""
    #: File extensions this analyzer claims.
    extensions: tuple[str, ...] = ()

    def __init__(self) -> None:
        self._parser: Parser | None = None

    # ------------------------------------------------------------- subclass API
    @abstractmethod
    def _build_language(self) -> Language:
        """Return the tree-sitter Language for this analyzer."""

    @abstractmethod
    def collect_imports(self, root: Node, src: bytes) -> ImportTable:
        """Build the import table for a parsed file."""

    @abstractmethod
    def find_crypto(
        self, root: Node, src: bytes, imports: ImportTable
    ) -> Iterator[Finding]:
        """Yield findings for cryptographic API usage in this tree."""

    # ------------------------------------------------------------------- public
    @property
    def parser(self) -> Parser:
        if self._parser is None:
            self._parser = Parser(self._build_language())
        return self._parser

    def parse(self, src: bytes) -> Tree:
        return self.parser.parse(src)

    def analyze_file(
        self,
        path: Path,
        src: bytes,
        ctx: ScanContext,
        outcome: ScanOutcome,
    ) -> list[CryptoEvidence]:
        """Parse one file and convert its findings to evidence.

        A parse failure is recorded and the file skipped, never raised: one malformed
        file must not discard a repository's worth of findings. Repository content is
        untrusted, so malformed input is expected rather than exceptional.
        """
        rel = self._relative(ctx.root_path, path)

        try:
            tree = self.parse(src)
        except Exception as exc:
            logger.debug("parse failed for %s: %s", rel, exc)
            outcome.note_skip("parse_failed")
            return []

        root = tree.root_node

        # A tree riddled with errors means the grammar did not fit the file -- for
        # example a .ts file handed to the JS grammar. Reporting findings from such a
        # tree would be unreliable, so the file is skipped and counted rather than
        # silently half-analysed.
        if root.has_error and self._error_ratio(root) > 0.25:
            outcome.note_skip("unparseable_syntax")
            return []

        try:
            imports = self.collect_imports(root, src)
            raw = list(self.find_crypto(root, src, imports))
        except Exception as exc:
            logger.debug("analysis failed for %s: %s", rel, exc)
            outcome.errors.append(f"{self.language} analysis failed for {rel}: {exc}")
            return []

        # Normalization: overlapping rules that matched nested nodes of one construct
        # are merged into a single, more complete observation. Detection stays
        # deliberately overlapping; reconciliation is a separate stage.
        findings = reconcile(dedupe_exact(raw))

        # A rule that produces a finding the evidence model rejects is a rule bug.
        # It must not take the whole file down with it: the remaining findings are
        # still valid, and losing them would be a far larger loss than the one
        # malformed row. The failure is recorded so it surfaces rather than hiding.
        evidence: list[CryptoEvidence] = []
        for f in findings:
            try:
                evidence.append(self._to_evidence(f, rel, src, ctx))
            except ValidationError as exc:
                logger.debug("rule %s produced invalid evidence: %s", f.rule_id, exc)
                outcome.errors.append(
                    f"rule {f.rule_id} produced invalid evidence at {rel}:"
                    f"{f.node.start_point[0] + 1}"
                )
        return evidence

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _relative(root: Path, path: Path) -> str:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return path.name

    @staticmethod
    def _error_ratio(root: Node) -> float:
        """Fraction of top-level children that failed to parse."""
        children = root.children
        if not children:
            return 0.0
        bad = sum(1 for c in children if c.type == "ERROR" or c.is_missing)
        return bad / len(children)

    def _to_evidence(
        self, f: Finding, rel_path: str, src: bytes, ctx: ScanContext
    ) -> CryptoEvidence:
        """Assemble a finding into normalized evidence.

        Note what this does *not* do: it assigns no classification, no severity and no
        recommendation. ``CryptoEvidence`` has no fields for those, so the omission is
        structural rather than a matter of discipline.
        """
        loc = SourceLocation.from_node(f.node, rel_path)
        snippet = self._snippet(f.node, src)

        extra: dict[str, str | int | float | bool | None] = dict(f.extra)
        extra.setdefault("column", loc.column)
        extra.setdefault("end_line", loc.end_line)
        if f.raw_token and f.raw_token != f.algorithm:
            # Instruction 2: the composite token must remain available verbatim even
            # though `algorithm` now carries the structurally-extracted primary token.
            extra.setdefault("raw_algorithm_token", f.raw_token)
        if f.padding:
            extra.setdefault("padding", f.padding)

        return CryptoEvidence(
            scan_id=ctx.scan_id,
            source_type=SourceType.SOURCE_CODE,
            locator=f"{rel_path}:{loc.line}",
            file_path=rel_path,
            line=loc.line,
            language=self.language,
            component=ctx.component,
            algorithm=f.algorithm,
            variant=f.variant,
            key_size=f.key_size,
            curve=f.curve,
            mode=f.mode,
            hash_algorithm=f.hash_algorithm,
            protocol=f.protocol,
            library=f.library,
            usage=f.usage,
            is_hardcoded=f.is_hardcoded,
            detection_method=DetectionMethod.AST,
            raw_evidence=snippet,
            confidence=f.confidence,
            rule_id=f.rule_id,
            extra=extra,
        )

    @staticmethod
    def _snippet(node: Node, src: bytes) -> str:
        """Extract the source text for a node, single-lined and bounded.

        Whitespace is collapsed so a call spanning several lines stays readable in a
        table. This is source text, not a secret: rules that detect hardcoded material
        record *that* it exists, never its value.
        """
        text = src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")
        collapsed = " ".join(text.split())
        if len(collapsed) > MAX_SNIPPET:
            return collapsed[: MAX_SNIPPET - 3] + "..."
        return collapsed or "<empty>"

    # ---------------------------------------------------------- tree utilities
    @staticmethod
    def walk(node: Node) -> Iterator[Node]:
        """Depth-first traversal, skipping comment nodes.

        Comments are excluded at the traversal level, which is the cleanest possible
        answer to instruction 8: a rule cannot match a comment because a rule never
        sees one.
        """
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type in ("comment", "line_comment", "block_comment"):
                continue
            yield current
            stack.extend(reversed(current.children))

    @staticmethod
    def text(node: Node | None, src: bytes) -> str:
        if node is None:
            return ""
        return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    @classmethod
    def string_value(cls, node: Node | None, src: bytes) -> str | None:
        """Return the contents of a string literal, or None if not a plain literal.

        Returns None for template literals with interpolation and for any expression
        that is not a literal: the value is genuinely not statically known, and
        inventing one would violate the no-fabrication rule.
        """
        if node is None:
            return None
        if node.type not in (
            "string",
            "string_literal",
            "template_string",
            "raw_string_literal",
            "interpreted_string_literal",
            "concatenated_string",
        ):
            return None
        raw = cls.text(node, src)
        if "${" in raw or (node.type == "template_string" and "`" in raw and "$" in raw):
            return None
        stripped = raw.strip()
        for quote in ('"""', "'''", '"', "'", "`"):
            if stripped.startswith(quote) and stripped.endswith(quote) and len(stripped) >= 2 * len(quote):
                return stripped[len(quote) : -len(quote)]
        return stripped or None

    @classmethod
    def int_value(cls, node: Node | None, src: bytes) -> int | None:
        """Return an integer literal's value, or None.

        Handles underscores and hex. Returns None for anything non-literal -- a key
        size read from configuration is genuinely undetermined at scan time, and
        ``None`` is the honest answer (instruction 5).
        """
        if node is None:
            return None
        raw = cls.text(node, src).strip().replace("_", "")
        try:
            if raw.lower().startswith("0x"):
                return int(raw, 16)
            return int(raw)
        except ValueError:
            return None

    @classmethod
    def find_argument(cls, call: Node, index: int) -> Node | None:
        """Return the nth positional argument of a call, ignoring punctuation."""
        args = call.child_by_field_name("arguments")
        if args is None:
            return None
        positional = [
            c
            for c in args.children
            if c.type not in ("(", ")", ",", "comment", "line_comment", "block_comment")
        ]
        if index < len(positional):
            return positional[index]
        return None

    @classmethod
    def iter_arguments(cls, call: Node) -> Iterator[Node]:
        args = call.child_by_field_name("arguments")
        if args is None:
            return
        for c in args.children:
            if c.type not in (
                "(",
                ")",
                ",",
                "comment",
                "line_comment",
                "block_comment",
            ):
                yield c

    @classmethod
    def apply_composite(cls, finding: Finding, token: str) -> Finding:
        """Enrich a finding by structurally decomposing an algorithm token.

        This is where ``SHA256withRSA`` becomes ``algorithm=RSA`` plus
        ``hash_algorithm=SHA-256`` plus a signature usage hint, with the original token
        retained in ``raw_token``.

        Values already determined at the call site are never overwritten: an explicit
        observation outranks anything inferred from a token's spelling.
        """
        parts: CompositeParts = parse_composite(token)
        finding.raw_token = parts.raw_token

        if parts.parsed:
            finding.algorithm = finding.algorithm or parts.algorithm
            finding.hash_algorithm = finding.hash_algorithm or parts.hash_algorithm
            finding.mode = finding.mode or parts.mode
            finding.padding = finding.padding or parts.padding
            finding.key_size = finding.key_size or parts.key_size
            finding.curve = finding.curve or parts.curve
            finding.variant = finding.variant or parts.padding
            if finding.usage is None:
                finding.usage = parts.usage_hint
            finding.extra.setdefault("composite_grammar", parts.grammar)
            if parts.mgf:
                finding.extra.setdefault("mgf", parts.mgf)
        else:
            # Unparsed is a legitimate outcome: emit the raw token and let the
            # knowledge base attempt resolution. Guessing would be worse.
            finding.algorithm = finding.algorithm or parts.raw_token
            finding.extra.setdefault("composite_grammar", "unparsed")

        return finding
