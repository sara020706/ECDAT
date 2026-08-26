# ECDAT Phase 1 — Definition of Done tracker

Mirrors §40 of the brief. Updated at each stage boundary. An item is checked only
when it is implemented **and** verified, with the verification named.

Legend: `[ ]` not started · `[~]` in progress · `[x]` done + verified

Last updated: 2026-08-26 (Stage 3 complete — dependency + firmware scanners, multi-source CBOM)

---

## Discovery

| | Item | Verification |
|---|---|---|
| [x] | Python scanning works | 28 evidence rows from the corpus; recall 1.000 against ground truth; `cryptography`, `pycryptodome`, `hashlib`, `hmac`, `ssl`, PyJWT covered |
| [x] | Java scanning works | 37 evidence rows; JCA factories, BouncyCastle, JJWT; composite tokens decomposed; intra-method key-size dataflow |
| [x] | JavaScript scanning works | 36 evidence rows; `node:crypto`, WebCrypto, `jsonwebtoken`, `jose`, `crypto-js` |
| [x] | TypeScript scanning works | 18 evidence rows; **dedicated grammar verified necessary** — the JS grammar produces 22 ERROR nodes on `.ts` |
| [x] | TSX parsing verified | Distinct third grammar; findings from inside JSX callbacks and generic components |
| [x] | Dependency scanning works | npm, pypi, maven; 63 evidence rows from the corpus; 79 tests; zero findings claim an algorithm |
| [x] | Simulated firmware evidence works | 6 images, 26 evidence rows, 62 tests; false-signature control capped at the string tier; zero fabricated key sizes |

## Intelligence

| | Item | Verification |
|---|---|---|
| [x] | Knowledge Base exists | KB 1.0.0: 23 algorithms, 3 protocols, 14 libraries, 5 hardware, 17 mappings; 89 loader tests |
| [x] | Algorithm classifications are dataset-driven | `knowledge/algorithms/*.json`; no severity literals in `engine.py` (asserted by test) |
| [x] | PQC mappings are dataset-driven | `migration/pqc_mappings.json`, role-keyed |
| [x] | Risk rules are dataset-driven | `risk/risk_rules.json`, 7 factors + gate |
| [x] | Knowledge versions are tracked | Assessment carries both versions; DB columns `NOT NULL` |

## CBOM

| | Item | Verification |
|---|---|---|
| [x] | Evidence stored separately from assessment | Separate tables, one-to-many; 22 schema tests; verified on live PostgreSQL |
| [x] | CBOM generation works | Minimal multi-source builder: 215 entries across three source types, provenance preserved, 37 tests |
| [ ] | JSON export works | Stage 4 |
| [x] | CBOM is explainable | All 8 §32 questions answerable from evidence + assessment (asserted) |
| [x] | CBOM versioning works | `cbom_version`, `knowledge_base_version`, `risk_model_version` on every document |
| [x] | Existing CBOM re-evaluated without rescanning | KB 1.0 → 1.1 proven at engine level: 90/VULNERABLE → 0/PQC_NATIVE, evidence byte-identical |

## Risk

| | Item | Verification |
|---|---|---|
| [x] | Quantum classification works | All 5 classes tested against shipped datasets |
| [x] | Risk scoring is deterministic | 50 identical runs, single distinct score |
| [x] | Risk model is documented | `RISK_MODEL.md`: formula, weights, gate, worked examples, 8 assumptions, 6 limitations |
| [~] | Migration recommendations are explainable | Mappings are role-aware and cited; `MigrationEngine` wiring is Stage 5 |

## Hardware

| | Item | Verification |
|---|---|---|
| [~] | Hardware interface exists | Contract specified in `HARDWARE_INTERFACE.md`; ABC lands with the mocks in Stage 3 |
| [ ] | Mock hardware implementation works | Stage 3 |
| [x] | Core engine is hardware-agnostic | Identical observation scores identically from source/dependency/firmware/hardware/network origin (parametrised test) |

## Dashboard

| | Item |
|---|---|
| [~] | Overview — renders KB/risk versions and honest build status; metric tiles arrive with scan data in Stage 6 |
| [ ] | Crypto inventory — Stage 6 (needs Stage 2 scanner) |
| [ ] | CBOM explorer — Stage 6 (needs Stage 4) |
| [ ] | Quantum risk page — Stage 6 (needs Stage 5) |
| [ ] | Mock topology (labelled SIMULATED) — Stage 6 |
| [ ] | Scan results — Stage 6 |
| [x] | *Knowledge Base explorer* (beyond §40) — functional: classifications, rationale, key-size bands, citations |

## Engineering

| | Item | Verification |
|---|---|---|
| [x] | Tests pass | 732 passed, 1 skipped; ruff clean; mypy clean across 49 source files |
| [x] | Critical logic >70% coverage | 94% total; knowledge 89-94%, risk engine 95%, scanners 91-100%, CBOM 97-100%, models 93-100% |
| [x] | Docker Compose works | Verified from clean build: db + backend + frontend, migrations auto-applied |
| [~] | Documentation complete | 10 of 11 written; `SCANNER_RULES.md` now documents the shipped scanner; `HARDWARE_INTERFACE.md` still specifies a contract pending Stage 3 implementation |
| [x] | No known critical errors | 24 defects found and fixed across Stages 1-2 (5 + 11 + 8 from adversarial review), all regression-tested; open items in `PHASE_2_HANDOFF.md` §5 and `SCANNER_RULES.md` §14 |
| [x] | Phase 2 handoff document exists | `PHASE_2_HANDOFF.md` |

---

## Stage 2 (source-code scanner) — complete

| | Item | Verification |
|---|---|---|
| [x] | `tree-sitter-typescript` verified, not assumed | JS grammar control: 22 ERROR nodes on `.ts`, 8 on `.tsx`; dedicated grammars clean |
| [x] | AST-based discovery working | All rules match call expressions and imports; comment nodes excluded at traversal |
| [x] | Composite expressions correctly interpreted | 18 productions; `SHA256withRSA` → RSA + SHA-256 + signature; reversed and encoded forms handled; 88 composite tests |
| [x] | Adversarially reviewed | 24 candidates from 4 independent reviewers; 12 confirmed and reproduced; 8 distinct defects fixed |
| [x] | Raw evidence preserved | `extra.raw_algorithm_token` plus full call in `raw_evidence` |
| [x] | Source locations captured | file, line, column, end_line; repository-relative |
| [x] | Usage context captured | `usage` = role, `extra.operation` = sign/verify/keygen/encrypt/decrypt |
| [x] | False-positive tests included | 5 control files, zero findings; import-table and AST traversal suppress structurally |
| [x] | Knowledge base remains sole source of intelligence | AST-based test over every scanner module |
| [x] | Assessment pipeline consumes scanner output | 119 evidence rows flow end to end; all carry both versions |
| [x] | Full regression suite passes | 732 tests; every Stage 1 and Stage 2 suite at its exact prior count |
| [x] | Documentation updated | SCANNER_RULES, ARCHITECTURE, TESTING, PROCESS_LOG, IMPLEMENTATION_PLAN, this file |

---

## Stage 0 (foundation docs) — complete

| | Item | Verification |
|---|---|---|
| [x] | Repository inspected | empty dir confirmed; see PROCESS_LOG |
| [x] | `docs/ARCHITECTURE.md` written | — |
| [x] | Implementation plan written | `IMPLEMENTATION_PLAN.md` |
| [x] | Evidence model defined | ARCHITECTURE.md §4 |
| [x] | Knowledge Base schema defined | ARCHITECTURE.md §5 |
| [x] | CBOM schema defined | ARCHITECTURE.md §4.2 + §7 (detail deferred to `CBOM.md`) |
| [x] | Risk model interface defined | ARCHITECTURE.md §6 |
| [x] | Scanner interfaces defined | ARCHITECTURE.md §3.1 |
| [x] | Dependencies + conflicts identified | IMPLEMENTATION_PLAN.md §2–3; tree-sitter risk closed |
| [x] | Architecture presented for validation | this handoff |
