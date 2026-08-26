"""Shared test fixtures."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from app.knowledge import KnowledgeBase, load_knowledge_base
from app.models import (
    AssetContext,
    BusinessCriticality,
    CryptoEvidence,
    CryptoUsage,
    DataLifetime,
    DetectionMethod,
    Exposure,
    SourceType,
)
from app.risk import RiskEngine

#: The real knowledge base is used in tests rather than a fixture stub, because the
#: shipped datasets are part of the product: a test suite that passed against a stub
#: while the real data was malformed would be worthless.
KNOWLEDGE_ROOT = Path(__file__).resolve().parents[2] / "knowledge"


@pytest.fixture(scope="session")
def knowledge_root() -> Path:
    return KNOWLEDGE_ROOT


@pytest.fixture(scope="session")
def kb() -> KnowledgeBase:
    return load_knowledge_base(KNOWLEDGE_ROOT)


@pytest.fixture(scope="session")
def engine(kb: KnowledgeBase) -> RiskEngine:
    return RiskEngine(kb)


@pytest.fixture
def scan_id() -> UUID:
    return uuid4()


@pytest.fixture
def make_evidence(scan_id: UUID):
    """Factory for evidence rows, with sensible source-code defaults."""

    def _make(
        algorithm: str | None = "RSA",
        *,
        key_size: int | None = 2048,
        usage: CryptoUsage | None = CryptoUsage.SIGNATURE,
        source_type: SourceType = SourceType.SOURCE_CODE,
        detection_method: DetectionMethod = DetectionMethod.AST,
        locator: str = "auth/token.py:45",
        confidence: float = 0.95,
        **kwargs,
    ) -> CryptoEvidence:
        defaults = {
            "scan_id": scan_id,
            "source_type": source_type,
            "locator": locator,
            "file_path": locator.split(":")[0] if ":" in locator else locator,
            "line": int(locator.split(":")[1]) if ":" in locator else None,
            "language": "python",
            "algorithm": algorithm,
            "key_size": key_size,
            "usage": usage,
            "detection_method": detection_method,
            "raw_evidence": f"{algorithm} usage",
            "confidence": confidence,
            "rule_id": "TEST-RULE-001",
        }
        defaults.update(kwargs)
        return CryptoEvidence(**defaults)

    return _make


@pytest.fixture
def high_risk_context() -> AssetContext:
    """Long-lived data, business-critical, publicly exposed."""
    return AssetContext(
        data_lifetime=DataLifetime.LONG,
        business_criticality=BusinessCriticality.CRITICAL,
        exposure=Exposure.PUBLIC,
    )


@pytest.fixture
def low_risk_context() -> AssetContext:
    """Ephemeral data, low criticality, internal only."""
    return AssetContext(
        data_lifetime=DataLifetime.SHORT,
        business_criticality=BusinessCriticality.LOW,
        exposure=Exposure.INTERNAL,
    )


@pytest.fixture
def kb_copy(tmp_path: Path) -> Path:
    """A writable copy of the knowledge base.

    Used by re-evaluation and malformed-dataset tests, which must mutate datasets
    without touching the shipped ones.
    """
    dest = tmp_path / "knowledge"
    shutil.copytree(KNOWLEDGE_ROOT, dest)
    return dest


@pytest.fixture
def bump_kb_version(kb_copy: Path):
    """Return a helper that publishes a new knowledge base version in the copy.

    This is the mechanism behind the re-evaluation test: change the datasets, bump
    the version, reload, and re-assess *the same evidence*.
    """

    def _bump(new_version: str, mutate=None) -> Path:
        manifest_path = kb_copy / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["version"] = new_version
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        if mutate is not None:
            mutate(kb_copy)
        return kb_copy

    return _bump
