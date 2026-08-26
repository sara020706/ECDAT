"""Knowledge-base error types.

The loader fails loudly. A knowledge base that loads in a degraded state is worse
than one that refuses to load: silently missing algorithm entries would produce
UNKNOWN classifications that look like honest ignorance but are actually a
deployment fault, and an operator would have no signal that anything was wrong.
"""

from __future__ import annotations


class KnowledgeBaseError(Exception):
    """Base class for all knowledge-base failures."""


class ManifestNotFoundError(KnowledgeBaseError):
    """``manifest.json`` is absent from the configured knowledge path."""


class DatasetNotFoundError(KnowledgeBaseError):
    """A dataset declared in the manifest does not exist on disk."""


class MalformedDatasetError(KnowledgeBaseError):
    """A dataset exists but is not valid JSON, or violates its schema.

    Carries the offending path so an operator can find the file immediately.
    """

    def __init__(self, path: str, detail: str) -> None:
        self.path = path
        self.detail = detail
        super().__init__(f"malformed knowledge dataset '{path}': {detail}")


class DuplicateEntryError(KnowledgeBaseError):
    """Two entries claim the same canonical id or the same alias.

    Ambiguous aliases are rejected because resolution would otherwise depend on
    file load order -- making classification non-deterministic, which would break
    the reproducibility the risk model depends on.
    """


class UnknownRiskFactorError(KnowledgeBaseError):
    """The risk model references a factor the engine cannot supply a value for."""
