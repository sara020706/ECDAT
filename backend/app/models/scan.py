"""Scan request/response models and per-scanner execution records."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .assessment import AssetContext
from .enums import ScanStatus, ScanType

ShortStr = Annotated[str, Field(min_length=1, max_length=256)]
OptShortStr = Annotated[str | None, Field(default=None, max_length=1024)]

#: Languages with a Phase 1 analyzer. Requests naming anything else are rejected
#: rather than silently accepted and skipped -- a silent skip reads as "clean".
SUPPORTED_LANGUAGES = frozenset({"python", "java", "javascript", "typescript"})


def _utcnow() -> datetime:
    return datetime.now(UTC)


class ScanRequest(BaseModel):
    """``POST /api/v1/scans`` payload.

    Exactly one target must be given. ``repository_url`` is validated against a
    scheme allowlist by the scan service before any network access; the model only
    enforces shape, since URL policy belongs with the settings that configure it.
    """

    model_config = ConfigDict(extra="forbid")

    repository_url: OptShortStr = None
    local_path: OptShortStr = None
    scan_type: ScanType = ScanType.SOURCE_CODE
    languages: tuple[str, ...] = ()
    """Empty means "all supported languages"."""

    asset_context: AssetContext | None = None
    """Risk inputs for this target. Omitted means documented conservative defaults,
    recorded as defaulted in every resulting assessment."""

    component: OptShortStr = None

    @field_validator("languages")
    @classmethod
    def _validate_languages(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(lang.strip().lower() for lang in v if lang.strip())
        unsupported = sorted(set(normalized) - SUPPORTED_LANGUAGES)
        if unsupported:
            raise ValueError(
                f"unsupported language(s): {', '.join(unsupported)}. "
                f"Phase 1 supports: {', '.join(sorted(SUPPORTED_LANGUAGES))}"
            )
        return normalized


class ScannerRun(BaseModel):
    """Result of one scanner within a scan.

    Failures are recorded per scanner rather than failing the whole scan, so a
    broken Java analyzer does not discard good Python findings. A scan with any
    failed run reports PARTIAL, never COMPLETED -- so partial coverage is never
    mistaken for a clean result.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    scanner_name: ShortStr
    status: ScanStatus
    evidence_count: int = Field(default=0, ge=0)
    files_examined: int = Field(default=0, ge=0)
    files_skipped: int = Field(default=0, ge=0)
    skip_reasons: dict[str, int] = Field(default_factory=dict)
    """Why files were skipped (too large, unreadable, unsupported), with counts.
    Surfaced so coverage gaps are visible instead of implicit."""

    error: OptShortStr = None
    duration_ms: int = Field(default=0, ge=0)


class Scan(BaseModel):
    """A scan record."""

    model_config = ConfigDict(extra="forbid")

    scan_id: UUID = Field(default_factory=uuid4)
    status: ScanStatus = ScanStatus.QUEUED
    scan_type: ScanType
    target: ShortStr
    languages: tuple[str, ...] = ()
    asset_context: AssetContext = Field(default_factory=AssetContext.unspecified)

    knowledge_base_version: OptShortStr = None
    risk_model_version: OptShortStr = None
    """Versions in force when the scan ran. Assessments carry their own, which may
    differ after a re-evaluation."""

    runs: tuple[ScannerRun, ...] = ()
    evidence_count: int = Field(default=0, ge=0)
    error: OptShortStr = None

    created_at: datetime = Field(default_factory=_utcnow)
    started_at: datetime | None = None
    completed_at: datetime | None = None


class ScanCreatedResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    scan_id: UUID
    status: ScanStatus
