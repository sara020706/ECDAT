"""ECDAT discovery layer.

Scanners answer "what cryptographic evidence did I find?" and nothing else. They emit
:class:`~app.models.evidence.CryptoEvidence`, which has no field for severity,
classification or recommendation -- so a scanner structurally cannot express a
cryptographic judgement. Interpretation belongs to :mod:`app.knowledge` and
:mod:`app.risk`.
"""

from .base import BaseScanner, ScanContext, ScanLimits, ScanOutcome
from .composite import CompositeParts, parse_composite
from .languages import (
    SUPPORTED_LANGUAGES,
    detect_language,
    extensions_for,
    looks_like_text,
)
from .registry import ScannerRegistry, build_default_registry
from .source import SourceCodeScanner

__all__ = [
    "SUPPORTED_LANGUAGES",
    "BaseScanner",
    "CompositeParts",
    "ScanContext",
    "ScanLimits",
    "ScanOutcome",
    "ScannerRegistry",
    "SourceCodeScanner",
    "build_default_registry",
    "detect_language",
    "extensions_for",
    "looks_like_text",
    "parse_composite",
]
