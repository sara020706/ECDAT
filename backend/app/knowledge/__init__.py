"""ECDAT knowledge base: the source of truth for cryptographic intelligence.

Nothing in this package classifies or scores. It loads, validates and serves
versioned facts; interpretation belongs to :mod:`app.risk`.
"""

from .errors import (
    DatasetNotFoundError,
    DuplicateEntryError,
    KnowledgeBaseError,
    MalformedDatasetError,
    ManifestNotFoundError,
)
from .loader import (
    AlgorithmFact,
    KnowledgeBase,
    KnowledgeBaseLoader,
    load_knowledge_base,
)

__all__ = [
    "AlgorithmFact",
    "DatasetNotFoundError",
    "DuplicateEntryError",
    "KnowledgeBase",
    "KnowledgeBaseError",
    "KnowledgeBaseLoader",
    "MalformedDatasetError",
    "ManifestNotFoundError",
    "load_knowledge_base",
]
