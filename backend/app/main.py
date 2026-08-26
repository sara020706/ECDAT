"""ECDAT FastAPI application.

Stage 1 delivers the application shell, the knowledge endpoints and health. Scan,
CBOM, inventory, quantum-risk and topology routers arrive in Stages 2-5; their
absence is visible in ``/api/v1/capabilities`` rather than implied by a 404.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api import knowledge as knowledge_api
from .api.deps import get_knowledge_base
from .core.config import get_settings
from .knowledge import KnowledgeBaseError

logger = logging.getLogger(__name__)

#: Contractual honesty labels (see docs/ARCHITECTURE.md section 11). These strings
#: are served to clients so the UI cannot present simulated capability as real.
PHASE_1_NOTICES = {
    "firmware": "Simulated Firmware Cryptographic Evidence Analysis — Phase 1",
    "network": "SIMULATED NETWORK — DEMONSTRATION DATA",
    "hardware": "MOCK DEVICE — no physical hardware connected",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Validate the knowledge base at startup.

    Deliberately non-fatal: the service starts and reports the failure through
    ``/health`` and a 503 on knowledge endpoints. Refusing to boot would make a
    dataset typo indistinguishable from an infrastructure outage, and the operator
    could not reach the API to diagnose it.
    """
    settings = get_settings()
    logging.basicConfig(level=settings.ecdat_log_level.upper())
    try:
        kb = get_knowledge_base(settings)
        logger.info(
            "ECDAT starting: knowledge base %s, risk model %s, contents %s",
            kb.version,
            kb.risk_model_version,
            kb.stats(),
        )
    except Exception as exc:
        logger.error(
            "knowledge base did not load at startup (%s); knowledge and assessment "
            "endpoints will return 503 until this is resolved.",
            exc,
        )
    yield


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="ECDAT — Enterprise Cryptographic Discovery & Analysis Tool",
        description=(
            "Cryptographic discovery and Post-Quantum Cryptography readiness "
            "platform. ECDAT separates cryptographic discovery from cryptographic "
            "intelligence: scanners report what was found, the versioned knowledge "
            "base determines what it means, and assessments can be recomputed "
            "without rescanning."
        ),
        version="1.0.0-phase1",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    v1 = APIRouter(prefix=settings.ecdat_api_prefix)

    @v1.get("/health", tags=["system"])
    def health() -> dict[str, Any]:
        """Liveness plus knowledge base status.

        Reports degraded rather than healthy when the knowledge base is unusable,
        because ECDAT cannot produce assessments in that state.
        """
        try:
            kb = get_knowledge_base(settings)
            return {
                "status": "healthy",
                "environment": settings.ecdat_env,
                "knowledge_base_version": kb.version,
                "risk_model_version": kb.risk_model_version,
                "knowledge_base_contents": kb.stats(),
            }
        except Exception as exc:
            detail = (
                exc.detail
                if hasattr(exc, "detail")
                else str(exc)
                if isinstance(exc, KnowledgeBaseError)
                else "knowledge base unavailable"
            )
            return {
                "status": "degraded",
                "environment": settings.ecdat_env,
                "knowledge_base_version": None,
                "error": str(detail),
            }

    @v1.get("/capabilities", tags=["system"])
    def capabilities() -> dict[str, Any]:
        """What this build actually does, and what is simulated.

        Exists so a client never has to infer capability from endpoint behaviour.
        Simulated features are named as simulated here, at the source.
        """
        return {
            "phase": 1,
            "implemented": {
                "knowledge_base": True,
                "risk_model": True,
                "evidence_model": True,
                "assessment_model": True,
                "cbom_model": True,
                "source_code_scanner": True,
                "dependency_scanner": True,
                "firmware_scanner": True,
                "cbom_generation": True,
                "hardware_scanner": False,
                "cbom_export": False,
                "cbom_re_evaluation": False,
            },
            "source_languages": ["python", "java", "javascript", "typescript"],
            "dependency_ecosystems": ["npm", "pypi", "maven"],
            "simulated_in_phase_1": PHASE_1_NOTICES,
            "not_implemented": [
                "real binary reverse engineering",
                "real MQTT or network discovery",
                "physical ESP32/STM32/TPM/HSM communication",
                "distributed scanning",
            ],
            "stage": (
                "Stage 3 complete: source-code scanner (Python, Java, JavaScript, "
                "TypeScript/TSX), dependency scanner (npm, pypi, maven), static "
                "firmware evidence, and a minimal multi-source CBOM builder. CBOM "
                "export and the re-evaluation endpoint are Stage 4; the migration "
                "engine is Stage 5. See docs/IMPLEMENTATION_PLAN.md."
            ),
        }

    v1.include_router(knowledge_api.router)
    app.include_router(v1)

    @app.get("/", include_in_schema=False)
    def root() -> dict[str, str]:
        return {
            "name": "ECDAT",
            "api": settings.ecdat_api_prefix,
            "docs": "/docs",
        }

    return app


app = create_app()
