"""Application configuration.

Scanner limits live here rather than in scanner code because they are deployment
policy, not detection logic. Repository input is untrusted (brief section 31), so
the caps below are enforced defaults rather than suggestions.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-driven settings. See ``.env.example`` for the full template."""

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # ------------------------------------------------------------ application
    ecdat_env: str = "development"
    ecdat_log_level: str = "INFO"
    ecdat_api_prefix: str = "/api/v1"

    # --------------------------------------------------------------- database
    database_url: str = Field(
        default="postgresql+psycopg://ecdat:ecdat@localhost:5432/ecdat",
        description="SQLAlchemy URL. Overridden by DATABASE_URL in deployment.",
    )

    # -------------------------------------------------------- knowledge base
    ecdat_knowledge_path: Path = Field(
        default=Path(__file__).resolve().parents[3] / "knowledge",
        description="Directory containing manifest.json.",
    )

    # ------------------------------------------------- scanner safety limits
    ecdat_max_file_bytes: int = Field(default=2_000_000, ge=1024)
    """Files larger than this are skipped and counted, never silently ignored."""

    ecdat_max_files_per_scan: int = Field(default=20_000, ge=1)
    ecdat_max_repo_bytes: int = Field(default=524_288_000, ge=1024)

    ecdat_allowed_clone_schemes: str = "https"
    """Comma-separated URL scheme allowlist. Deliberately excludes file:// and
    git:// -- the former enables local file disclosure, the latter is unauthenticated
    and unencrypted."""

    # --------------------------------------------------------------- frontend
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    @field_validator("ecdat_knowledge_path")
    @classmethod
    def _resolve_knowledge_path(cls, v: Path) -> Path:
        return v.resolve()

    @property
    def allowed_clone_schemes(self) -> frozenset[str]:
        return frozenset(
            s.strip().lower() for s in self.ecdat_allowed_clone_schemes.split(",") if s.strip()
        )

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.ecdat_env.lower() in ("production", "prod")


@lru_cache
def get_settings() -> Settings:
    """Cached settings accessor. Used as a FastAPI dependency."""
    return Settings()
