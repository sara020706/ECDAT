"""Scanner registry.

Scanners are looked up by name rather than imported directly by the service layer, so
adding a scanner in a later stage is a registration rather than an edit to the
orchestration code. This is the seam that keeps the core engine indifferent to where
evidence comes from.
"""

from __future__ import annotations

import logging

from .base import BaseScanner

logger = logging.getLogger(__name__)


class ScannerRegistry:
    """Name -> scanner instance."""

    def __init__(self) -> None:
        self._scanners: dict[str, BaseScanner] = {}

    def register(self, scanner: BaseScanner) -> None:
        if scanner.name in self._scanners:
            raise ValueError(f"scanner '{scanner.name}' is already registered")
        self._scanners[scanner.name] = scanner
        logger.debug("registered scanner %s", scanner.name)

    def get(self, name: str) -> BaseScanner | None:
        return self._scanners.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._scanners))

    def all(self) -> tuple[BaseScanner, ...]:
        return tuple(self._scanners[n] for n in self.names())

    def for_language(self, language: str) -> tuple[BaseScanner, ...]:
        return tuple(
            s for s in self.all()
            if not s.supported_languages or language in s.supported_languages
        )


def build_default_registry(kb=None) -> ScannerRegistry:
    """Registry with every scanner this build implements.

    ``kb`` is optional so a caller that only wants source scanning need not load the
    knowledge base. Scanners that require it for *lookup* -- the dependency scanner
    resolves package names against library records -- are registered only when it is
    supplied, rather than being given a half-initialised knowledge base.

    Hardware and network scanners are registered here as they land, and nothing else
    needs to change: that is the point of the registry.
    """
    from .dependency import DependencyScanner
    from .firmware import FirmwareScanner
    from .source import SourceCodeScanner

    registry = ScannerRegistry()
    registry.register(SourceCodeScanner())
    if kb is not None:
        registry.register(DependencyScanner(kb))
        registry.register(FirmwareScanner(kb))
    return registry
