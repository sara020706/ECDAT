"""Shared FastAPI dependencies.

The knowledge base is loaded once per process and cached. It is immutable, so
sharing it across requests is safe, and reloading it per request would re-read and
re-validate every dataset on every call.
"""

from __future__ import annotations

import logging
from functools import lru_cache

from fastapi import HTTPException, status

from ..core.config import Settings, get_settings
from ..knowledge import KnowledgeBase, KnowledgeBaseError, load_knowledge_base
from ..risk import RiskEngine

logger = logging.getLogger(__name__)


@lru_cache(maxsize=4)
def _load_kb_cached(path_str: str) -> KnowledgeBase:
    return load_knowledge_base(path_str)


def get_knowledge_base(settings: Settings | None = None) -> KnowledgeBase:
    """Return the loaded knowledge base.

    A load failure surfaces as 503 rather than 500: the service is correctly
    refusing to answer with a knowledge base it could not validate, which is a
    dependency problem rather than an unexpected fault. Answering from a partially
    loaded knowledge base would be worse than answering not at all.
    """
    cfg = settings or get_settings()
    try:
        return _load_kb_cached(str(cfg.ecdat_knowledge_path))
    except KnowledgeBaseError as exc:
        logger.error("knowledge base failed to load: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                f"Knowledge base could not be loaded: {exc}. ECDAT will not serve "
                "assessments without a valid knowledge base."
            ),
        ) from exc


def get_risk_engine() -> RiskEngine:
    """Return a risk engine bound to the loaded knowledge base."""
    return RiskEngine(get_knowledge_base())


def reset_knowledge_cache() -> None:
    """Clear the cached knowledge base.

    Used by the re-evaluation flow after the operator updates datasets on disk, and
    by tests. This is what allows a knowledge base upgrade to take effect without
    restarting the service -- a prerequisite for demonstrating re-evaluation.
    """
    _load_kb_cached.cache_clear()
