"""Read-only knowledge base endpoints.

Phase 1 exposes the knowledge base for inspection but provides no write path: there
is no web editor, and datasets are changed on disk under version control. That keeps
cryptographic intelligence reviewable rather than mutable at runtime.

These endpoints matter for the explainability contract: a user shown a
classification can retrieve the exact dataset entry, rationale and citations behind
it, for the specific knowledge base version recorded on their assessment.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from ..knowledge import KnowledgeBase
from ..models.enums import CryptoUsage
from .deps import get_knowledge_base

router = APIRouter(prefix="/knowledge", tags=["knowledge"])


@router.get("/version")
def get_version(kb: KnowledgeBase = Depends(get_knowledge_base)) -> dict[str, Any]:
    """Version and content summary of the loaded knowledge base.

    Clients use this to detect that a re-evaluation would change results.
    """
    return {
        "knowledge_base_name": kb.name,
        "knowledge_base_version": kb.version,
        "schema_version": kb.schema_version,
        "risk_model_version": kb.risk_model_version,
        "updated_at": kb.updated_at,
        "contents": kb.stats(),
    }


@router.get("/algorithms")
def list_algorithms(
    kb: KnowledgeBase = Depends(get_knowledge_base),
    family: str | None = Query(default=None),
    quantum_classification: str | None = Query(default=None),
) -> dict[str, Any]:
    """Algorithm dataset, with rationale and references for every entry."""
    entries = kb.algorithms
    if family:
        entries = tuple(e for e in entries if e.family.value == family.lower())
    if quantum_classification:
        wanted = quantum_classification.upper()
        entries = tuple(
            e for e in entries if e.quantum_classification.value == wanted
        )

    return {
        "knowledge_base_version": kb.version,
        "count": len(entries),
        "algorithms": [
            {
                "id": e.id,
                "display_name": e.display_name,
                "family": e.family.value,
                "roles": [r.value for r in e.roles],
                "quantum_classification": e.quantum_classification.value,
                "quantum_rationale": e.quantum_rationale,
                "deprecated": e.deprecated,
                "deprecation_note": e.deprecation_note,
                "standard_status": e.standard_status,
                "key_size_bands": [
                    {
                        "min": b.min,
                        "max_exclusive": b.max_exclusive,
                        "classical_strength": b.classical_strength,
                        "note": b.note,
                    }
                    for b in e.key_size_bands
                ],
                "curves": list(e.curves),
                "references": [
                    {"label": r.label, "url": r.url} for r in e.references
                ],
                "notes": e.notes,
            }
            for e in entries
        ],
    }


@router.get("/algorithms/{algorithm_id}")
def get_algorithm(
    algorithm_id: str, kb: KnowledgeBase = Depends(get_knowledge_base)
) -> dict[str, Any]:
    entry = kb.algorithm_by_id(algorithm_id)
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"algorithm '{algorithm_id}' not in knowledge base {kb.version}",
        )
    return {
        "knowledge_base_version": kb.version,
        "algorithm": entry.model_dump(mode="json"),
    }


@router.get("/pqc-mappings")
def list_pqc_mappings(
    kb: KnowledgeBase = Depends(get_knowledge_base),
    from_algorithm: str | None = Query(default=None),
    role: CryptoUsage | None = Query(default=None),
) -> dict[str, Any]:
    """Migration mappings, optionally filtered by source algorithm and role.

    Role filtering is exposed because it is load-bearing: RSA-for-signing and
    RSA-for-key-transport have different targets, and presenting one mapping per
    algorithm would invite a category error.
    """
    mappings = kb.migrations
    if from_algorithm:
        mappings = tuple(
            m for m in mappings if m.from_algorithm == from_algorithm.lower()
        )
    if role is not None:
        mappings = tuple(m for m in mappings if role in m.applicable_roles)

    return {
        "knowledge_base_version": kb.version,
        "count": len(mappings),
        "mappings": [m.model_dump(mode="json") for m in mappings],
    }


@router.get("/risk-model")
def get_risk_model(kb: KnowledgeBase = Depends(get_knowledge_base)) -> dict[str, Any]:
    """The full risk model: factors, weights, thresholds, assumptions, limitations.

    Exposed in full deliberately. A score that cannot be traced to published weights
    is not explainable, and the limitations list is part of the honest answer.
    """
    if kb.risk_rules is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="risk model is not loaded",
        )
    return {
        "knowledge_base_version": kb.version,
        "risk_model": kb.risk_rules.model_dump(mode="json"),
    }


@router.get("/protocols")
def list_protocols(kb: KnowledgeBase = Depends(get_knowledge_base)) -> dict[str, Any]:
    return {
        "knowledge_base_version": kb.version,
        "count": len(kb.protocols),
        "protocols": [p.model_dump(mode="json") for p in kb.protocols],
    }


@router.get("/libraries")
def list_libraries(
    kb: KnowledgeBase = Depends(get_knowledge_base),
    ecosystem: str | None = Query(default=None),
) -> dict[str, Any]:
    libs = kb.libraries
    if ecosystem:
        libs = tuple(lib for lib in libs if lib.ecosystem == ecosystem.lower())
    return {
        "knowledge_base_version": kb.version,
        "count": len(libs),
        "libraries": [lib.model_dump(mode="json") for lib in libs],
    }


@router.get("/hardware")
def list_hardware(kb: KnowledgeBase = Depends(get_knowledge_base)) -> dict[str, Any]:
    return {
        "knowledge_base_version": kb.version,
        "count": len(kb.hardware),
        "hardware": [h.model_dump(mode="json") for h in kb.hardware],
        "notice": (
            "Phase 1 performs no physical device communication. Hardware entries "
            "exist to interpret mock evidence."
        ),
    }
