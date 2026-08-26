# ECDAT — Enterprise Cryptographic Discovery & Analysis Tool

SIH 2026 · Problem Statement ID **26164**

Cryptographic discovery and Post-Quantum Cryptography (PQC) readiness platform:
maps cryptography across source code, dependencies and firmware; generates a
Cryptographic Bill of Materials (CBOM); identifies quantum exposure; calculates
transparent risk; and recommends PQC migration paths.

---

## The founding principle

> **ECDAT separates cryptographic discovery from cryptographic intelligence.**

```text
SCANNER          "What did we find?"
KNOWLEDGE BASE   "What does it mean?"
RISK ENGINE      "How serious is it?"
MIGRATION ENGINE "What should we do?"
CBOM             "What is our current cryptographic state?"
```

Because interpretation is separated from observation, this holds:

```text
Knowledge Base v1  →  CBOM  →  Knowledge Base v2  →  Re-evaluate  →  Updated CBOM
```

Existing evidence is re-assessed under a new knowledge base **without rescanning
the repository**. That is ECDAT's core architectural differentiator.

---

## Status

**Phase 1 — Stages 1-3 complete and verified.**

| | |
|---|---|
| Knowledge base | v1.0.0 — 23 algorithms, 3 protocols, 14 libraries, 5 hardware entries, 17 PQC migration mappings, every classification cited |
| Risk model | v1.0.0 — 7 weighted factors + quantum exposure gate, deterministic, fully explainable |
| Database | PostgreSQL schema with the invariants enforced as constraints; Alembic baseline applied |
| API | Health, capabilities, 8 read-only knowledge endpoints |
| Frontend | Layout, Overview, functional Knowledge Explorer |
| Deployment | `docker compose up` — verified end to end |
| Source scanner | Python, Java, JavaScript, TypeScript/TSX — AST-based |
| Dependency scanner | npm, pip/Python, Maven/Gradle manifests |
| Firmware scanner | static binary evidence — conservative, labelled simulated |
| CBOM | multi-source, provenance preserved |
| Tests | **732 passing**, 94% coverage, ruff + mypy clean |
| Invariants | **10/10 verified** against the running system |

**Not yet implemented:** hardware and network scanners, CBOM export and the
re-evaluation HTTP endpoint (Stage 4), migration engine (Stage 5), data-bearing UI pages
(Stage 6).
`GET /api/v1/capabilities` reports precisely what this build does.

See [docs/PHASE_1_DOD.md](docs/PHASE_1_DOD.md) for per-requirement status and
[docs/PROCESS_LOG.md](docs/PROCESS_LOG.md) for every decision and the 24 defects found
and fixed along the way.

## Quick start

```bash
cp .env.example .env
docker compose up -d --build
curl -s localhost:8000/api/v1/health
```

Frontend at http://localhost:8080 · API docs at http://localhost:8000/docs

---

## Documentation

| Document | Contents |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Pipeline, evidence model, KB schema, risk interface, re-evaluation |
| [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) | Staged plan, dependencies, risk register |
| [PROCESS_LOG.md](docs/PROCESS_LOG.md) | Append-only record of every decision and why |
| [PHASE_1_DOD.md](docs/PHASE_1_DOD.md) | Definition-of-done tracker |
| [SETUP.md](docs/SETUP.md) | Running it, configuration, security notes, troubleshooting |
| [RISK_MODEL.md](docs/RISK_MODEL.md) | Formula, weights, gate, worked examples, assumptions, limitations |
| [KNOWLEDGE_BASE.md](docs/KNOWLEDGE_BASE.md) | Datasets, the no-unsourced-claims rule, name resolution |
| [CBOM.md](docs/CBOM.md) | CBOM shape, versioning, re-evaluation, CycloneDX decision |
| [DATABASE.md](docs/DATABASE.md) | Schema and the invariants it enforces |
| [API.md](docs/API.md) | Endpoints, conventions, what is not yet implemented |
| [TESTING.md](docs/TESTING.md) | What is tested and what is not |
| [SCANNER_RULES.md](docs/SCANNER_RULES.md) | Scanner rules, composite token grammar, measured accuracy |
| [HARDWARE_INTERFACE.md](docs/HARDWARE_INTERFACE.md) | Hardware plugin contract *(implementation: Stage 3)* |
| [STAGE_3_IMPLEMENTATION.md](docs/STAGE_3_IMPLEMENTATION.md) | Dependency and firmware scanners, reconciliation refactor, multi-source CBOM |
| [PHASE_2_HANDOFF.md](docs/PHASE_2_HANDOFF.md) | Extension seams, invariants to preserve, open items |

---

## Phase 1 scope honesty

Phase 1 deliberately **simulates** three capabilities, and labels them as such in
both API and UI:

- **Firmware** — *Simulated Firmware Cryptographic Evidence Analysis*. String and
  signature matching over binaries. This is **not** full binary reverse engineering.
- **Network topology** — *SIMULATED / DEMONSTRATION DATA*. No real MQTT or network
  discovery.
- **Hardware** — *MOCK DEVICE*. No physical ESP32/STM32/TPM/HSM I/O.

The architecture accepts real implementations of all three in later phases without
changes to the evidence, CBOM, or risk layers.

## Stack

React 18 · TypeScript · Vite · Tailwind · Recharts / React Flow — FastAPI ·
Python 3.11+ · SQLAlchemy · Pydantic · PostgreSQL · tree-sitter — Docker Compose
