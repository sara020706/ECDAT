# ECDAT Phase 1 — Implementation Plan

Status: **Stages 1-3 complete · Stage 4 next**
Created: 2026-08-25 · Last updated: 2026-08-26
Companion documents: [ARCHITECTURE.md](ARCHITECTURE.md) · [PROCESS_LOG.md](PROCESS_LOG.md)

---

## 0. Starting state

The `ECDAT/` working directory was **empty** at inspection time (2026-08-25). There
is no existing work to preserve, no legacy architecture to accommodate, and no
overwrite risk. The directory skeleton from §7 of the brief has been created, plus
`docs/ARCHITECTURE.md` and this plan.

The additional working directory (`CIT ERP/TRANSPORTIX/frontend/src/utils`) is an
unrelated project. It is **not** a dependency of ECDAT and will not be modified.
It does contain `jwt.ts` / `auth.ts`, which are plausible realistic scan targets if
you later want a real-world demo repository — noted only as an option, not planned.

---

## 1. Sequencing

Each stage lands as a coherent, tested increment. Tests are written alongside the
feature, not deferred to Day 14.

### Stage 1 — Foundation (Days 1–2)

| Deliverable | Path |
|---|---|
| Pydantic evidence + assessment models | `backend/app/models/evidence.py`, `assessment.py` |
| Enums (SourceType, CryptoUsage, DetectionMethod, QuantumClassification, RiskLevel) | `backend/app/models/enums.py` |
| SQLAlchemy tables + Alembic baseline | `backend/app/database/`, `backend/migrations/` |
| Settings / config | `backend/app/core/config.py` |
| FastAPI app shell + `/api/v1/health` | `backend/app/main.py`, `api/` |
| KB loader + schema validation | `backend/app/knowledge/` |
| Vite + React + TS + Tailwind shell | `frontend/` |
| docker-compose (postgres, backend, frontend) | `docker-compose.yml` |
| pytest harness, `.env.example`, docs skeleton | — |

Exit criteria: `docker compose up` serves API + frontend; KB loads and validates;
`pytest` green.

### Stage 2 — Source scanner (Days 3–5) — **COMPLETE**

Delivered: `BaseScanner`/`ScanContext`/`ScanOutcome`/`ScannerRegistry`; language
detection; the semantic composite-token parser; tree-sitter analyzers for Python, Java,
JavaScript, TypeScript and TSX; a normalization stage merging overlapping findings; a
labelled corpus with ground truth; 241 new tests.

**Exit criteria met:** all four languages functional, TSX verified, composite
expressions correctly interpreted, raw evidence preserved, source locations captured,
usage context captured, false-positive tests included, knowledge base remains the sole
source of intelligence, the Stage 1 assessment pipeline consumes scanner output
unchanged, 477 tests pass, coverage 94%, ruff and mypy clean.

**Measured:** precision 1.000, recall 1.000 against the synthetic corpus (68 true
positives, 0 false negatives, 0 false positives) — a regression baseline rather than a
general accuracy claim; see [TESTING.md](TESTING.md) §7.

**Nineteen defects found and fixed** — eleven during construction, eight more by a
multi-agent adversarial review run afterwards (24 candidates, 12 confirmed and
reproduced). Three of the eight were fresh instances of the very defect class Stage 2
was built to eliminate. Each has a regression test; narratives in
[PROCESS_LOG.md](PROCESS_LOG.md).

Original plan for this stage:

- `BaseScanner` ABC, `ScanContext`, `ScannerRegistry`.
- Tree-sitter analyzers: Python → Java → JS/TS (in that order).
- Rule table per language, each rule carrying a stable `rule_id`.
- Supplementary regex layer, explicitly lower confidence than AST hits.
- Detection targets per §16: algorithm, variant, key size, curve, mode, library,
  usage, protocol, location, confidence, hardcoded-config flag.
- Test corpus under `examples/repositories/{python,java,javascript}` including the
  false-positive set (algorithm names in comments, docstrings, variable names,
  string constants that are not crypto calls).

Exit criteria: precision/recall measured against the labelled corpus and **reported
as measured numbers with methodology**, not asserted.

### Stage 3 — Dependency + firmware evidence (Days 6–7) — **COMPLETE**

Delivered: dependency scanner (npm, pypi, maven), firmware scanner (static binary
evidence), a generalised reconciliation mechanism shared by all three scanners, a
minimal multi-source CBOM builder, a 19-signature firmware knowledge dataset, and
labelled corpora for both new sources. 255 new tests.

**Exit criteria met:** all three ecosystems parse; firmware evidence is conservative and
carries provenance; all scanners feed the common evidence model; normalization and the
knowledge base stay centralised; the CBOM holds multi-source evidence with provenance
preserved; unknown findings remain reviewable; the risk engine consumes all three source
types unchanged; every Stage 1/2 test still passes at its prior count; coverage 94%.

**The reconciliation refactor was proved behaviour-preserving** by a 126-row x 22-field
snapshot captured before the change and verified identical after. See
[STAGE_3_IMPLEMENTATION.md](STAGE_3_IMPLEMENTATION.md) §2.3.

Original plan for this stage:

- Dependency parsers: pip (`requirements.txt`, `pyproject.toml`, `poetry.lock`),
  npm (`package.json`, `package-lock.json`), Maven (`pom.xml`, Gradle).
- Separate fields kept distinct: `dependency_status`, `crypto_relevance`,
  `known_vulnerability`, `quantum_relevance`. Outdated ≠ vulnerable.
- `SimulatedFirmwareScanner` accepting binary / hex / mock-evidence JSON, labelled
  per §11 of ARCHITECTURE.md.
- `examples/firmware/` fixtures.

### Stage 4 — Knowledge base + CBOM (Days 8–9) — **NEXT**

- Full datasets: classical, symmetric, hash, PQC algorithms; TLS/SSH/JWT protocols;
  Python/Java/JS libraries; TPM/secure-element/HSM hardware; PQC mappings.
- Every algorithm entry carries `quantum_rationale` + `references`.
- Resolution logic (name aliasing, e.g. `SHA256withRSA` → RSA + SHA-256).
- CBOM builder, normalizer (dedup), JSON export, versioning.
- `reevaluate.py` + the re-evaluation endpoint.

Exit criteria: the KB-v1.0 → KB-v1.1 re-evaluation demo works end to end.

### Stage 5 — Risk + migration (Days 10–11)

- `risk_rules.json`: factors, weights, thresholds, all documented.
- `RiskEngine` with determinism and boundary tests.
- `MigrationEngine`: role-aware (signature → ML-DSA/SLH-DSA; key establishment →
  ML-KEM; symmetric → strength assessment, *not* a PQC substitution).
- Explanation chain builder.
- `docs/RISK_MODEL.md` written with the actual shipped formula.

### Stage 6 — Frontend (Days 12–13)

Overview · Crypto Inventory · CBOM Explorer · Quantum Risk · Network Topology
(React Flow, simulated banner) · Scan Results. Enterprise security aesthetic;
no score rendered without its explanation.

### Stage 7 — Integration, tests, docs, demo (Day 14)

Coverage measurement on critical backend logic, full doc set, demo script per §35.

---

## 2. Dependencies to introduce

**Backend:** fastapi, uvicorn, pydantic v2, pydantic-settings, sqlalchemy 2.x,
alembic, psycopg[binary], tree-sitter + tree-sitter-{python,java,javascript,typescript},
defusedxml, python-dotenv, requests, pytest, pytest-cov, pytest-asyncio, httpx,
ruff, mypy.

**Frontend:** react 18, react-dom, typescript, vite, tailwindcss, recharts,
reactflow, axios, @tanstack/react-query, vitest, @testing-library/react.

Nothing beyond the stack in §6 of the brief except `reactflow` (topology graphs),
`defusedxml` (XML safety), and `@tanstack/react-query` (server-state caching) —
each justified above and recorded in PROCESS_LOG.md.

---

## 3. Conflicts and risks identified

| # | Issue | Resolution |
|---|---|---|
| 1 | ~~Tree-sitter wheel availability on Windows/Python 3.12~~ | **CLOSED.** Prebuilt wheels verified for Python, Java, JavaScript (Stage 1) and TypeScript/TSX (Stage 2). No C toolchain needed. The `tree-sitter-language-pack` fallback was not required. |
| 2 | Poetry/Gradle formats have no strict schema | Best-effort parse; unparseable manifest yields a `requires_review` finding rather than being skipped silently. |
| 3 | Key size is frequently undeterminable statically | `None` → `unknown`. Never defaulted. Risk engine treats unknown as a review trigger, not as low risk. |
| 4 | Quantum timelines are speculative | The KB stores **mechanism** rationale (Shor/Grover applicability) and NIST document references. No dates, no "quantum by 20XX" claims. |
| 5 | Accuracy claims | Any precision/recall figure ships with corpus size, labelling method, and confusion matrix, or is not stated. |
| 6 | Real repository cloning is an untrusted-input path | Scheme allowlist, depth/size caps, scoped temp dir, no build-tool execution. Phase 1 demo prefers local example repos. |
| 7 | `docker compose` on Windows needs Desktop running | Documented in SETUP.md with a native-Python fallback path. |

---

## 4. Decisions taken (answered before Stage 2)

Both were approved: ECDAT-native internal model with CycloneDX as an export adapter,
and the synthetic corpus as the deterministic validation suite with one real repository
as a read-only secondary demonstration.

The original framing, kept for the record:

Only two questions are genuinely blocking-adjacent; I have conservative defaults for
both and will proceed on them if you'd rather not decide now.

1. **CBOM format** — ship ECDAT-native JSON (proposed), or target CycloneDX 1.6
   CBOM shape directly from the start? Native is faster and convertible later;
   CycloneDX is more standards-credible for judging.
2. **Demo repository** — synthetic corpus in `examples/repositories/` (proposed), or
   should the demo also scan a real-world repo?

Everything else in §14 of ARCHITECTURE.md I will decide conservatively and document.

---

## 5. Definition of done tracking

The §40 checklist is mirrored in [PHASE_1_DOD.md](PHASE_1_DOD.md) and updated at each
stage boundary, with evidence (test output, screenshots) attached per item.
