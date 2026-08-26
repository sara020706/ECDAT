# ECDAT — Phase 2 Handoff

Status: **living document** — updated at each stage boundary
Last updated: 2026-08-25 (Stage 1 complete)

This records what Phase 2 can build on, what it must not break, and where the seams
are.

---

## 1. The one thing to understand

```text
SCANNER          "What did we find?"        → CryptoEvidence
KNOWLEDGE BASE   "What does it mean?"       → versioned JSON datasets
RISK ENGINE      "How serious is it?"       → CryptoAssessment
MIGRATION ENGINE "What should we do?"       → Recommendation
CBOM             "Where do we stand?"       → evidence ⋈ current assessment
```

Evidence is **immutable and append-only**; assessment is **derived and versioned**. Any
change that couples them breaks the product's central feature. If a Phase 2 change
requires writing a classification onto an evidence row, that is a signal the design has
been misread, not that the design needs relaxing.

---

## 2. Extension seams

### 2.1 A new scanner (source, dependency, firmware, hardware, network)

Implement the ABC, register it, emit `CryptoEvidence`. Nothing else changes:

```python
class MyScanner(BaseScanner):
    name = "my_scanner"
    def scan(self, ctx: ScanContext) -> Iterable[CryptoEvidence]: ...
```

The engine does not know or care where evidence came from. This is verified by
`test_identical_observation_scores_identically_from_any_source`, which asserts an
identical observation scores identically from source code, a manifest, firmware, mock
hardware and simulated network evidence.

**Do not** add a `source_type`-specific branch to the risk engine. If one seems
necessary, the information belongs in `AssetContext` or the knowledge base instead.

### 2.2 New cryptographic intelligence

Edit JSON under `knowledge/`, bump `manifest.json` `version`, restart or clear the
cache, then `POST /api/v1/cbom/re-evaluate`. **No Python changes. No rescan.**

Adding an algorithm requires `quantum_rationale` and at least one `reference`, or the
dataset will not load. That is deliberate: it makes an unsourced security claim
impossible to ship.

### 2.3 A revised risk model

Edit `knowledge/risk/risk_rules.json`, bump `risk_model_version`, keep weights summing
to 1.0 (enforced), re-evaluate. If a scoring change cannot be expressed in the schema,
**extend the schema** — do not put the logic in `engine.py`. A severity literal in the
engine violates invariant 7, and a test greps for exactly that.

### 2.4 Real hardware

See [HARDWARE_INTERFACE.md](HARDWARE_INTERFACE.md). Constraints that must survive
Phase 2: never extract private key material, read-only by default, explicit
authorisation per device, fail visibly rather than silently.

### 2.5 A job queue

Scanning already sits behind `ScanService` rather than in the request handler
(brief §33). Swapping FastAPI `BackgroundTasks` for Celery or RQ touches one adapter.
Do not introduce Redis or Celery until scan volume actually requires it.

### 2.6 Real network discovery

`network_links.is_simulated` defaults to `true`. Real MQTT/network discovery sets it
`false` and must remove the `SIMULATED NETWORK` notice for those rows — but only for
rows genuinely discovered. Mixing real and simulated links without distinguishing them
would be worse than showing only simulated data.

---

## 3. What must not be broken

| # | Invariant | Guarded by |
|---|---|---|
| 1 | Evidence is append-only | Frozen models; no `updated_at` column; byte-identity test |
| 2 | Assessment separate from evidence | Two tables, one-to-many |
| 3 | Evidence stores raw observed tokens | Resolution tests |
| 4 | Normalisation via the knowledge base | 43 resolution cases |
| 5 | Classification from the versioned KB | Classification tests |
| 6 | Re-evaluation without rescanning | `TestInvariant6ReEvaluation` |
| 7 | No hardcoded cryptographic intelligence | Source-grep test for severity literals |
| 8 | Versions recorded on every assessment | `NOT NULL` columns |
| 9 | No fabricated claims | Model + DB check constraints |
| 10 | Internal model not distorted for CycloneDX | Export adapter at the boundary |

All ten are covered by the 206-test suite. A Phase 2 change that breaks one will fail
CI rather than degrade quietly.

---

## 4. Delivered in Stage 1

**Complete and verified:**

- Typed models: evidence, assessment, CBOM, scan, enums — with invariants enforced by
  validators
- Knowledge base v1.0.0: 23 algorithms, 3 protocols, 14 libraries, 5 hardware entries,
  17 migration mappings, all with rationale and citations
- Strict loader: schema validation, alias indexing with ambiguity rejection,
  referential integrity, path-traversal guard
- Risk engine v1.0.0: 7 weighted factors, quantum exposure gate, deterministic,
  fully explainable
- PostgreSQL schema + Alembic baseline (`fb2d24fd1f23`), applied and verified against
  a live database
- FastAPI shell: health, capabilities, 8 read-only knowledge endpoints
- React 18 + TS + Tailwind frontend: layout, Overview, functional Knowledge Explorer,
  honest placeholders for unimplemented pages
- Docker Compose: db + backend + frontend, verified end to end
- 206 tests passing; ruff clean; mypy clean; 83% overall coverage, 89–100% on
  cryptographic logic

**Not started:** scanners (Stage 2–3), CBOM generation and re-evaluation endpoints
(Stage 4), migration engine (Stage 5), data-bearing UI pages (Stage 6).

---

## 5. Open items carried forward

| # | Item | Notes |
|---|---|---|
| 1 | `tree-sitter-typescript` not probed | Python/Java/JS wheels verified on this host; TS is a separate package and the JS grammar does not cover `.ts`/`.tsx` |
| 2 | Composite-token resolver is heuristic | Handles the JCA `<hash>with<signer>` form and keyed-construction prefixes, not arbitrary vendor strings. Unresolvable → `requires_review`, which is the safe outcome |
| 3 | Risk weights and gate multipliers are reasoned judgement | Not empirically calibrated. Recorded in `risk_rules.json` `limitations`. `risk_model_version` exists so they can be revised and evidence re-scored |
| 4 | Library PQC support largely `null` | Varies by version and backend; ECDAT does not assert what it has not established |
| 5 | Hardware entries are class-level | A specific TPM or HSM model may differ |
| 6 | No CVE feed | `known_vulnerability` exists as a field but is unpopulated |
| 7 | Re-evaluation is synchronous | Fine for Phase 1 volumes; sits behind a service boundary so a queue can be added |
| 8 | No evidence retention policy | Append-only means a repeatedly scanned large repository grows indefinitely |
| 9 | Degraded-mode and PostgreSQL-specific checks are manual | Both verified by hand in Stage 1; not yet automated |
| 10 | No frontend unit tests | Vitest configured; deferred until data-bearing pages exist |

---

## 6. Phase 2 scope reminders

In scope: real ESP32/STM32/TPM/secure-element/HSM scanners, real MQTT and network
discovery, CVE feed integration, richer language coverage.

Still out of scope, and deliberately so: full SAST, malware analysis, exploit
generation, distributed scanning, Kubernetes, multi-tenant SaaS, full binary reverse
engineering.

---

## 7. Where to read next

| Question | Document |
|---|---|
| How does the whole thing fit together? | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Why was it built this way? | [PROCESS_LOG.md](PROCESS_LOG.md) — including five real defects and their fixes |
| How is risk calculated? | [RISK_MODEL.md](RISK_MODEL.md) |
| How do I add cryptographic knowledge? | [KNOWLEDGE_BASE.md](KNOWLEDGE_BASE.md) |
| How does re-evaluation work? | [CBOM.md](CBOM.md) §5 |
| What does the schema guarantee? | [DATABASE.md](DATABASE.md) §3 |
| How do I write a scanner? | [SCANNER_RULES.md](SCANNER_RULES.md) |
| How do I add hardware? | [HARDWARE_INTERFACE.md](HARDWARE_INTERFACE.md) |
| How do I run it? | [SETUP.md](SETUP.md) |
| What is tested? | [TESTING.md](TESTING.md) |
