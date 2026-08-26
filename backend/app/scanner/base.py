"""Scanner contract.

A scanner answers exactly one question: **"what cryptographic evidence did I find?"**

It does not answer "is this bad", "how bad", or "what should replace it". Those belong
to the knowledge base, the risk engine and the migration engine. The contract below is
deliberately narrow so that a scanner *cannot* express a judgement: it returns
``CryptoEvidence``, which has no field for severity or classification.

Scanners are pure over their input: no database access, no knowledge-base access, no
network. That makes them trivially unit-testable and keeps interpretation in one place.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

from ..models.enums import ScanStatus
from ..models.evidence import CryptoEvidence
from ..models.scan import ScannerRun

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ScanLimits:
    """Resource caps applied while walking untrusted input.

    Deployment policy, not detection logic -- these arrive from settings so a scanner
    never decides its own limits. Files exceeding them are *counted and reported*,
    never silently dropped: a silent skip would read as "clean".
    """

    max_file_bytes: int = 2_000_000
    max_files: int = 20_000
    max_total_bytes: int = 524_288_000

    #: Directories never worth walking. Skipping them is a performance decision, and
    #: each is either generated output or a package cache rather than project source.
    excluded_dirs: frozenset[str] = frozenset(
        {
            ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
            "dist", "build", "target", ".next", ".nuxt", "vendor", ".mypy_cache",
            ".pytest_cache", ".ruff_cache", ".tox", ".gradle", "out", "coverage",
            ".idea", ".vscode", "site-packages", ".terraform",
        }
    )


@dataclass
class ScanContext:
    """Everything a scanner needs, and nothing it does not.

    Notably absent: any database session, knowledge base handle or risk model. A
    scanner that could reach those would be able to classify, which is the thing the
    architecture forbids.
    """

    scan_id: UUID
    root_path: Path
    languages: tuple[str, ...] = ()
    """Empty means "every language this scanner supports"."""

    component: str | None = None
    limits: ScanLimits = field(default_factory=ScanLimits)

    def wants_language(self, language: str) -> bool:
        return not self.languages or language in self.languages


@dataclass
class ScanOutcome:
    """Evidence plus the coverage record for one scanner.

    Coverage is returned alongside the findings on purpose. "Zero findings" and "zero
    findings because 900 files were unreadable" are very different statements, and a
    caller must be able to tell them apart.
    """

    evidence: list[CryptoEvidence] = field(default_factory=list)
    files_examined: int = 0
    files_skipped: int = 0
    skip_reasons: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def note_skip(self, reason: str) -> None:
        self.files_skipped += 1
        self.skip_reasons[reason] = self.skip_reasons.get(reason, 0) + 1

    def merge(self, other: ScanOutcome) -> None:
        self.evidence.extend(other.evidence)
        self.files_examined += other.files_examined
        self.files_skipped += other.files_skipped
        for reason, count in other.skip_reasons.items():
            self.skip_reasons[reason] = self.skip_reasons.get(reason, 0) + count
        self.errors.extend(other.errors)

    def to_run(self, scanner_name: str, duration_ms: int) -> ScannerRun:
        """Summarise as a persistable ScannerRun.

        A scanner that hit errors reports PARTIAL, never COMPLETED, so incomplete
        coverage is never mistaken for a clean result.
        """
        return ScannerRun(
            scanner_name=scanner_name,
            status=ScanStatus.PARTIAL if self.errors else ScanStatus.COMPLETED,
            evidence_count=len(self.evidence),
            files_examined=self.files_examined,
            files_skipped=self.files_skipped,
            skip_reasons=dict(self.skip_reasons),
            error="; ".join(self.errors[:5]) if self.errors else None,
            duration_ms=duration_ms,
        )


class BaseScanner(ABC):
    """Base class for every discovery source.

    Source code, dependencies, firmware, hardware and network scanners all implement
    this and all emit the same evidence type. The assessment pipeline therefore cannot
    tell them apart -- which is what lets later phases add real hardware without
    touching the core engine.
    """

    #: Stable identifier, recorded on the ScannerRun.
    name: str = "base"

    #: Languages or ecosystems this scanner handles. Empty means not language-scoped.
    supported_languages: tuple[str, ...] = ()

    @abstractmethod
    def scan(self, ctx: ScanContext) -> ScanOutcome:
        """Produce evidence for the given context. Must not raise on bad input.

        Individual file failures are recorded in the outcome rather than propagated:
        one unparseable file must not discard an entire repository's findings.
        """

    # ------------------------------------------------------------------ helpers
    def iter_files(
        self, ctx: ScanContext, extensions: Iterable[str], outcome: ScanOutcome
    ) -> Iterator[tuple[Path, bytes]]:
        """Walk the tree yielding (path, contents) for matching files.

        Enforces the scan limits, records why anything was skipped, and refuses to
        follow symlinks or leave the root. Repository content is untrusted input, so
        every one of those is a security control rather than a nicety.
        """
        exts = {e.lower() for e in extensions}
        root = ctx.root_path.resolve()
        total_bytes = 0

        if not root.is_dir():
            outcome.errors.append(f"scan root is not a directory: {ctx.root_path}")
            return

        for path in sorted(root.rglob("*")):
            if outcome.files_examined >= ctx.limits.max_files:
                outcome.note_skip("max_files_reached")
                continue

            if any(part in ctx.limits.excluded_dirs for part in path.parts):
                continue
            if path.suffix.lower() not in exts:
                continue

            # Every filesystem probe sits inside one guard: is_symlink() and
            # is_file() also stat the path, and a failure there would otherwise
            # escape and abort the entire walk. Untrusted repositories can change
            # underneath a scan, so this is an expected path rather than a rare one.
            try:
                # Symlinks can point outside the repository; following one would let
                # a crafted repository make ECDAT read arbitrary host files.
                if path.is_symlink():
                    outcome.note_skip("symlink")
                    continue
                if not path.is_file():
                    continue

                resolved = path.resolve()
                if not resolved.is_relative_to(root):
                    outcome.note_skip("outside_scan_root")
                    continue
                size = resolved.stat().st_size
            except OSError as exc:
                logger.debug("filesystem probe failed for %s: %s", path, exc)
                outcome.note_skip("stat_failed")
                continue

            if size > ctx.limits.max_file_bytes:
                outcome.note_skip("file_too_large")
                continue
            if total_bytes + size > ctx.limits.max_total_bytes:
                outcome.note_skip("max_total_bytes_reached")
                continue

            try:
                data = resolved.read_bytes()
            except OSError as exc:
                logger.debug("read failed for %s: %s", path, exc)
                outcome.note_skip("read_failed")
                continue

            total_bytes += size
            outcome.files_examined += 1
            yield path, data

    @staticmethod
    def relative_locator(root: Path, path: Path, line: int | None = None) -> str:
        """Build a repository-relative locator, e.g. ``auth/token.py:45``.

        Relative rather than absolute so a locator is portable and does not leak the
        host filesystem layout into stored evidence.
        """
        try:
            rel = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = path.name
        return f"{rel}:{line}" if line is not None else rel
