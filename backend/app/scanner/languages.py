"""Language detection.

Extension-based, deliberately. Content sniffing would add cost and ambiguity for
little gain on the Phase 1 language set, and a misdetection is worse than a skip: a
file analysed with the wrong grammar yields an unreliable tree rather than an honest
gap in coverage.

The one case where extension alone is insufficient is `.ts`: it is TypeScript here,
but is also used for MPEG transport streams. Binary content is rejected before parsing
(see :func:`looks_like_text`), which resolves that without heuristics.
"""

from __future__ import annotations

from pathlib import Path

#: Canonical language names, as used in scan requests and stored evidence.
PYTHON = "python"
JAVA = "java"
JAVASCRIPT = "javascript"
TYPESCRIPT = "typescript"

#: Extension to language. TSX maps to typescript: a scan request names a language,
#: not a grammar, and the grammar actually used is recorded on each finding.
EXTENSION_MAP: dict[str, str] = {
    ".py": PYTHON,
    ".pyi": PYTHON,
    ".java": JAVA,
    ".js": JAVASCRIPT,
    ".mjs": JAVASCRIPT,
    ".cjs": JAVASCRIPT,
    ".jsx": JAVASCRIPT,
    ".ts": TYPESCRIPT,
    ".mts": TYPESCRIPT,
    ".cts": TYPESCRIPT,
    ".tsx": TYPESCRIPT,
}

SUPPORTED_LANGUAGES: frozenset[str] = frozenset(EXTENSION_MAP.values())

#: Files that are declaration-only. They contain type information but no executable
#: crypto calls, so scanning them produces noise rather than findings.
_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")


def detect_language(path: Path | str) -> str | None:
    """Return the language for a path, or None when unsupported."""
    p = Path(path)
    name = p.name.lower()
    if name.endswith(_DECLARATION_SUFFIXES):
        return None
    return EXTENSION_MAP.get(p.suffix.lower())


def extensions_for(languages: tuple[str, ...] | frozenset[str] | None) -> tuple[str, ...]:
    """Extensions covering the requested languages. Empty selection means all."""
    if not languages:
        return tuple(EXTENSION_MAP)
    wanted = {lang.lower() for lang in languages}
    return tuple(ext for ext, lang in EXTENSION_MAP.items() if lang in wanted)


def looks_like_text(data: bytes, sample: int = 8192) -> bool:
    """Heuristic check that bytes are plausibly source text.

    A NUL byte in the first few kilobytes means binary. This is what keeps a `.ts`
    MPEG transport stream, or a mislabelled binary, from being handed to a parser.
    """
    head = data[:sample]
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
    except UnicodeDecodeError:
        # Truncating mid-character is normal at a sample boundary; retry ignoring
        # the tail so a valid UTF-8 file is not rejected on an artefact.
        try:
            head[: max(0, len(head) - 4)].decode("utf-8")
        except UnicodeDecodeError:
            return False
    return True
