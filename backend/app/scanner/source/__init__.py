"""Source-code scanner: repository -> language detection -> AST -> evidence.

This is the orchestration layer. It owns the walk, decides which analyzer handles each
file, and aggregates evidence and coverage. It contains no detection logic of its own
and, emphatically, no cryptographic intelligence.

Pipeline::

    Repository
        -> language detection      (languages.py)
        -> parser / AST            (per-language analyzer, tree-sitter)
        -> crypto evidence rules   (*_rules.py)
        -> normalized evidence     (CryptoEvidence)
        -> Stage 1 knowledge / assessment pipeline

The last arrow is the important one: this scanner hands off ``CryptoEvidence`` and
stops. Classification, risk and recommendations happen downstream, from the versioned
knowledge base.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path

from ...models.evidence import CryptoEvidence
from ..base import BaseScanner, ScanContext, ScanOutcome
from ..languages import (
    SUPPORTED_LANGUAGES,
    detect_language,
    extensions_for,
    looks_like_text,
)
from .ast_base import TreeSitterAnalyzer
from .java_rules import JavaAnalyzer
from .js_rules import JavaScriptAnalyzer, TsxAnalyzer, TypeScriptAnalyzer
from .python_rules import PythonAnalyzer

logger = logging.getLogger(__name__)

__all__ = [
    "JavaAnalyzer",
    "JavaScriptAnalyzer",
    "PythonAnalyzer",
    "SourceCodeScanner",
    "TsxAnalyzer",
    "TypeScriptAnalyzer",
]


class SourceCodeScanner(BaseScanner):
    """Discovers cryptographic API usage in source code."""

    name = "source_code"
    supported_languages = tuple(sorted(SUPPORTED_LANGUAGES))

    def __init__(self) -> None:
        # Analyzers are stateless after construction and cache their parser, so one
        # instance each is reused across files. Building a tree-sitter parser per file
        # would dominate scan time on a large repository.
        self._python = PythonAnalyzer()
        self._java = JavaAnalyzer()
        self._javascript = JavaScriptAnalyzer()
        self._typescript = TypeScriptAnalyzer()
        self._tsx = TsxAnalyzer()

        # Extension -> analyzer. TSX gets its own entry because `.tsx` genuinely needs
        # a different grammar from `.ts`, not merely a different file naming
        # convention.
        self._by_extension: dict[str, TreeSitterAnalyzer] = {}
        for analyzer in (
            self._python,
            self._java,
            self._javascript,
            self._typescript,
            self._tsx,
        ):
            for ext in analyzer.extensions:
                self._by_extension[ext] = analyzer

    # ------------------------------------------------------------------- public
    def scan(self, ctx: ScanContext) -> ScanOutcome:
        outcome = ScanOutcome()
        started = time.monotonic()

        requested = tuple(lang for lang in ctx.languages if lang in SUPPORTED_LANGUAGES)
        unsupported = tuple(
            lang for lang in ctx.languages if lang not in SUPPORTED_LANGUAGES
        )
        if unsupported:
            # Recorded rather than ignored: a caller asking for a language this
            # scanner cannot handle must not read the empty result as "clean".
            outcome.errors.append(
                f"unsupported language(s) requested and not scanned: "
                f"{', '.join(sorted(unsupported))}"
            )

        extensions = extensions_for(requested)

        for path, data in self.iter_files(ctx, extensions, outcome):
            language = detect_language(path)
            if language is None:
                outcome.note_skip("declaration_or_unsupported")
                continue
            if not ctx.wants_language(language):
                outcome.note_skip("language_not_requested")
                continue
            if not looks_like_text(data):
                # A `.ts` MPEG stream, or any mislabelled binary. Skipping is correct;
                # feeding it to a parser would produce meaningless output.
                outcome.note_skip("binary_content")
                continue

            analyzer = self._by_extension.get(path.suffix.lower())
            if analyzer is None:
                outcome.note_skip("no_analyzer")
                continue

            evidence = analyzer.analyze_file(path, data, ctx, outcome)
            for item in evidence:
                outcome.evidence.append(self._tag_grammar(item, analyzer))

        elapsed = int((time.monotonic() - started) * 1000)
        logger.info(
            "source scan complete: %d evidence from %d files (%d skipped) in %dms",
            len(outcome.evidence),
            outcome.files_examined,
            outcome.files_skipped,
            elapsed,
        )
        outcome.skip_reasons.setdefault("_duration_ms", elapsed)
        return outcome

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _tag_grammar(
        evidence: CryptoEvidence, analyzer: TreeSitterAnalyzer
    ) -> CryptoEvidence:
        """Record which grammar produced a finding.

        ``.ts`` and ``.tsx`` both report language ``typescript`` but are parsed by
        different grammars. Recording the grammar keeps that traceable, which matters
        when diagnosing a missed finding.
        """
        extra = dict(evidence.extra)
        extra.setdefault("grammar", type(analyzer).__name__)
        return evidence.model_copy(update={"extra": extra})

    def analyze_source(
        self,
        source: str,
        filename: str,
        ctx: ScanContext,
    ) -> list[CryptoEvidence]:
        """Analyze a single in-memory source string.

        Exists for testing and for future single-file API use. Goes through exactly
        the same analyzer path as a repository scan, so a corpus test exercises the
        real code rather than a parallel implementation.
        """
        outcome = ScanOutcome()
        analyzer = self._by_extension.get(Path(filename).suffix.lower())
        if analyzer is None:
            return []
        path = ctx.root_path / filename
        evidence = analyzer.analyze_file(path, source.encode("utf-8"), ctx, outcome)
        return [self._tag_grammar(e, analyzer) for e in evidence]
