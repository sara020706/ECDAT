# ECDAT — Architecture (Phase 1)

**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool**
SIH 2026 Problem Statement ID: 26164

Document status: **Stages 1-3 implemented and verified**
Last updated: 2026-08-26

---

## 1. Founding principle

> **ECDAT separates cryptographic discovery from cryptographic intelligence.**

| Layer | Question it answers | Where it lives |
|---|---|---|
| Scanner | "What did we find?" | `backend/app/scanner/` |
| Knowledge Base | "What does it mean?" | `knowledge/` (JSON datasets) |
| Risk Engine | "How serious is it?" | `backend/app/risk/` |
| Migration Engine | "What should we do?" | `backend/app/risk/migration.py` |
| CBOM | "What is our current cryptographic state?" | `backend/app/cbom/` |

The scanner is **forbidden** from encoding cryptographic judgement. A scanner that
concludes `RSA → HIGH` is a defect. A scanner emits observations; the knowledge and
risk layers interpret them.

### 1.1 The consequence that drives the whole design

Because interpretation is separate from observation, an assessment can be **recomputed**
from stored evidence when the knowledge base changes — with no rescan of the source
repository. This is ECDAT's core architectural differentiator (see §7).

### 1.2 Detection, normalization and assessment are three stages

Within the discovery half, three stages stay distinct. Conflating them is precisely how
cryptographic intelligence leaks into scanner code.

| Stage | Question | Where | Output |
|---|---|---|---|
| **Detection** | "What did this call site say?" | `scanner/source/*_rules.py` | `Finding` — raw, deliberately overlapping |
| **Normalization** | "Which observations are the same fact?" | `scanner/source/reconcile.py`, `scanner/composite.py` | `CryptoEvidence` — deduplicated, structured |
| **Assessment** | "What does it mean, how serious is it?" | `knowledge/`, `risk/` | `CryptoAssessment` — versioned |

Detection is *allowed* to overlap: two rules covering one construct from different
angles catch more than either alone. Normalization resolves the overlap. Assessment is
where the first cryptographic judgement is made, and it happens only from the versioned
knowledge base.

Structural decomposition of a composite token (`SHA256withRSA` → RSA + SHA-256 +
signature) is **normalization, not assessment**: it reports which part fills which role,
never what the algorithm means. The distinction is enforced by a test that parses every
scanner module and fails if any string literal, identifier or import names a quantum
classification or risk level.

---

## 2. Pipeline

```text
                 ┌──────────────────────────────────────────┐
   SOURCES       │  source code · dependencies · firmware   │
                 │  hardware (mock) · network (mock)        │
                 └────────────────────┬─────────────────────┘
                                      │
                              ┌───────▼────────┐
   DISCOVERY                  │ ScannerRegistry│
                              └───────┬────────┘
                                      │  emits
                        ┌─────────────▼──────────────┐
   FACTS                │   CryptoEvidence (typed)   │  ← immutable, persisted
                        └─────────────┬──────────────┘
                                      │
        ┌─────────────────────────────▼─────────────────────────────┐
        │              ECDAT KNOWLEDGE BASE (versioned JSON)        │
        │  algorithms · protocols · libraries · hardware            │
        │  pqc_mappings · risk_rules                                │
        └─────────────────────────────┬─────────────────────────────┘
                                      │
                        ┌─────────────▼──────────────┐
   INTELLIGENCE         │   CryptoAssessment         │  ← recomputable
                        │   classification + risk    │
                        │   + recommendation         │
                        └─────────────┬──────────────┘
                                      │
                        ┌─────────────▼──────────────┐
   REPORTING            │  CBOM  →  API  →  Dashboard│
                        └────────────────────────────┘
```

Evidence flows **one way**. Assessment is a pure function of
`(evidence, knowledge_base_version, risk_model_version, asset_context)`.

---

## 3. Component responsibilities

### 3.1 `backend/app/scanner/` — **implemented (Stage 2)**

```text
base.py            BaseScanner ABC, ScanContext, ScanLimits, ScanOutcome
registry.py        ScannerRegistry — name → scanner instance
languages.py       extension → language, binary rejection
composite.py       semantic composite-token parser  (normalization)
source/
  __init__.py      SourceCodeScanner — orchestration only
  findings.py      Finding, ImportTable, SourceLocation
  ast_base.py      shared tree-sitter machinery
  reconcile.py     overlapping-finding merge          (normalization)
  python_rules.py  Python analyzer
  java_rules.py    Java analyzer
  js_rules.py      JavaScript + TypeScript + TSX analyzers
```

Contract: `scan(ctx: ScanContext) -> ScanOutcome`, carrying evidence **and** the
coverage record. Coverage travels with the findings deliberately: "zero findings" and
"zero findings because 900 files were unreadable" are different statements and a caller
must be able to tell them apart.

`ScanContext` contains no database session, knowledge base handle or risk model. A
scanner that could reach those would be able to classify.

**Three grammars for the JS family, not one.** Verified rather than assumed: the
JavaScript grammar produces 22 ERROR nodes on a representative `.ts` file and 8 on
`.tsx`. Findings in those regions would have been silently lost, so `.ts` and `.tsx` get
dedicated grammars and each finding records which one produced it.

### 3.1.1 Three sources, one contract (Stage 3)

```text
backend/app/scanner/
  reconcile.py       shared merge mechanism, parameterised by identity
  findings.py        RawFinding -- observations with no syntax tree
  dependency/        npm - pypi - maven manifests
  firmware/          static binary evidence (labelled Phase 1 simulated)
  source/            AST analyzers (Stage 2, unchanged)
```

All three emit `CryptoEvidence`. **Stage 3 added two scanners without changing the
evidence model or adding an enum member** -- `SourceType.DEPENDENCY`,
`DetectionMethod.MANIFEST`, `CryptoRelevance` and the rest were already defined in
Stage 1 and unused until now.

**One reconciliation, not three.** The merge algorithm takes an *identity function*, so
each scanner supplies the notion of "same fact" that fits its evidence -- AST line for
source, (manifest, package) for dependencies, (offset bucket, algorithm) for firmware --
while the merge itself is shared. Three merge implementations would be the same mistake
as three classifiers.

The finding types share no base class: the source scanner's carries a tree-sitter node,
the others carry a string locator. A structural `Mergeable` protocol lets one merge work
over both, so neither invents a field to satisfy the other.

**A dependency declaration is not an algorithm usage.** Dependency evidence carries
`algorithm = None`; the knowledge base's `provides_algorithms` is recorded as
*capability* metadata. Promoting capability to an observed algorithm would fabricate
evidence and double-count against source findings.

Hardware and network scanners register with the same registry when they land.

### 3.2 `backend/app/knowledge/`

```text
loader.py          KnowledgeBase — loads + validates JSON, caches by version
schema.py          Pydantic models for every dataset
lookup.py          resolve(algorithm, variant, key_size, curve) → AlgorithmFact
errors.py          MalformedDatasetError, UnknownAlgorithm handling
```

The loader is strict: a malformed dataset fails loudly at startup rather than
silently degrading classification.

### 3.3 `backend/app/risk/`

```text
engine.py          RiskEngine — deterministic scoring from risk_rules.json
factors.py         factor extraction + normalisation
migration.py       MigrationEngine — role-aware PQC recommendation
explain.py         builds the human-readable explanation chain
```

### 3.4 `backend/app/cbom/` — **builder implemented (Stage 3, minimal)**

```text
builder.py         evidence + assessment → CBOMDocument      (Stage 3)
normalize.py       cross-source relating + within-source dedup (Stage 3)
export.py          JSON / CycloneDX 1.6 export adapter        (Stage 4)
reevaluate.py      re-assessment endpoint                     (Stage 4)
```

The builder **classifies nothing**. It pairs evidence with the assessment it was given
and counts what it holds; an AST test asserts no classification literal appears in its
code. A builder computing its own view of a finding would be a fourth classification
system.

**Deduplication must not destroy provenance.** The same mechanism seen from three
sources is three facts -- source says RSA is *used*, dependency says it is *available*,
firmware says it is *present in the image*. `normalize.py` therefore **relates** rather
than merges: each observation keeps its entry and its provenance, and corroboration is a
cross-reference. Only rows sharing an `observation_key` *within one source* collapse, and
even then the absorbed evidence ids are recorded.

### 3.5 `backend/app/hardware/`

```text
base.py            HardwareScanner ABC: connect / get_device_info /
                   extract_firmware / scan_crypto
mock/
  generic.py       MockHardwareScanner
  esp32.py         MockESP32Scanner
  stm32.py         MockSTM32Scanner
```

Hardware scanners emit the **same** `CryptoEvidence` type as source scanners. The
core engine cannot tell the difference — that is the point.

---

## 4. Evidence model (normative)

The single normalized fact type. Every source of discovery produces this.

```python
class CryptoEvidence(BaseModel):
    # --- identity ---
    evidence_id: UUID
    scan_id: UUID

    # --- provenance: WHERE it came from ---
    source_type: SourceType        # source_code | dependency | firmware
                                   # | hardware | network | manual
    locator: str                   # "auth/token.py:45" | "pom.xml" | "0x08004a20"
    file_path: str | None
    line: int | None
    language: str | None
    component: str | None          # logical asset / service name

    # --- observation: WHAT was seen ---
    algorithm: str | None          # "RSA" — raw observed token, may be None
    variant: str | None            # "PKCS1v15", "OAEP", "GCM"
    key_size: int | None           # None ⇒ genuinely undetermined
    curve: str | None              # "P-256", "Curve25519"
    mode: str | None               # "CBC", "GCM", "CTR"
    hash_algorithm: str | None     # "SHA-256"
    protocol: str | None           # "TLS", "SSH", "JWT"
    library: str | None            # "cryptography", "BouncyCastle"
    library_version: str | None
    usage: CryptoUsage | None      # signature | key_establishment
                                   # | encryption | hashing | kdf | mac | random
    is_hardcoded: bool | None      # hardcoded key/IV/secret observed

    # --- detection metadata: HOW it was detected ---
    detection_method: DetectionMethod   # ast | pattern | manifest
                                        # | binary_string | simulated | mock
    raw_evidence: str              # the literal matched text/token
    confidence: float              # 0.0–1.0, scanner-assigned
    rule_id: str                   # e.g. "PY-AST-RSA-KEYGEN-001"

    # --- timing ---
    discovered_at: datetime
```

### 4.1 Rules that are non-negotiable

1. **`key_size` is never guessed.** If the AST does not reveal it, the field is
   `None` and downstream renders `unknown`. A default of 2048 would be a fabricated
   security claim (§39 of the brief).
2. **`algorithm` is the observed token**, not a normalized class. Normalization is
   the knowledge layer's job (`lookup.resolve`).
3. **Evidence is append-only.** It is never mutated by an assessment.
4. `confidence` reflects *detection certainty*, never risk severity.

### 4.2 Assessment model

```python
class CryptoAssessment(BaseModel):
    assessment_id: UUID
    evidence_id: UUID              # FK — the fact being interpreted

    knowledge_base_version: str    # e.g. "1.0.0"
    risk_model_version: str        # e.g. "1.0.0"

    resolved_algorithm: str | None # canonical KB id, e.g. "rsa"
    algorithm_family: str | None   # asymmetric | symmetric | hash | kem | pqc
    quantum_classification: QuantumClassification
    # QUANTUM_VULNERABLE | QUANTUM_IMPACT | QUANTUM_RESILIENT
    # | PQC_NATIVE | UNKNOWN

    risk_score: int                # 0–100
    risk_level: RiskLevel          # CRITICAL | HIGH | MEDIUM | LOW
    risk_factors: list[FactorContribution]   # auditable breakdown

    recommendation: Recommendation | None
    explanation: list[ExplanationStep]

    requires_review: bool          # true when KB has no confident answer
    assessed_at: datetime
```

`requires_review=True` + `UNKNOWN` is the mandated output for anything the KB
cannot answer. Silence is preferred to invention.

---

## 5. Knowledge Base schema

Every dataset carries `schema_version`. `knowledge/manifest.json` is the root:

```json
{
  "knowledge_base_name": "ECDAT Cryptographic Knowledge Base",
  "version": "1.0.0",
  "updated_at": "2026-08-25",
  "schema_version": "1.0",
  "datasets": {
    "algorithms": ["algorithms/classical.json", "algorithms/symmetric.json",
                   "algorithms/hash.json", "algorithms/pqc.json"],
    "protocols":  ["protocols/tls.json", "protocols/ssh.json", "protocols/jwt.json"],
    "libraries":  ["libraries/python.json", "libraries/java.json",
                   "libraries/javascript.json"],
    "hardware":   ["hardware/tpm.json", "hardware/secure_elements.json",
                   "hardware/hsm.json"],
    "risk":       ["risk/risk_rules.json"],
    "migration":  ["migration/pqc_mappings.json"]
  }
}
```

### 5.1 Algorithm entry shape

```json
{
  "id": "rsa",
  "names": ["RSA", "rsaEncryption", "SHA256withRSA"],
  "family": "asymmetric",
  "roles": ["signature", "key_establishment", "encryption"],
  "quantum_classification": "QUANTUM_VULNERABLE",
  "quantum_rationale": "Shor's algorithm solves integer factorisation in polynomial time on a sufficiently large fault-tolerant quantum computer.",
  "key_size_bands": [
    { "max_exclusive": 2048, "classical_strength": "inadequate" },
    { "min": 2048, "max_exclusive": 3072, "classical_strength": "acceptable_legacy" },
    { "min": 3072, "classical_strength": "acceptable" }
  ],
  "references": [
    { "label": "NIST SP 800-57 Part 1 Rev. 5", "url": "..." },
    { "label": "NIST IR 8547 (initial public draft)", "url": "..." }
  ]
}
```

`quantum_rationale` and `references` are **required** for every entry. This
enforces §39: no classification without a citable basis.

---

## 6. Risk model interface

```python
class RiskEngine:
    def __init__(self, kb: KnowledgeBase): ...

    def assess(
        self,
        evidence: CryptoEvidence,
        fact: AlgorithmFact | None,
        context: AssetContext,     # data_lifetime, business_criticality, exposure
    ) -> RiskResult:               # score, level, factors, explanation
        ...
```

Properties the engine must hold (tested):

- **Deterministic** — same inputs ⇒ identical score, always.
- **Explainable** — every point of the score traces to a named factor with a weight.
- **Fail-safe** — missing information yields `requires_review`, never a
  confidently-low score.

Weights, factors and thresholds live in `knowledge/risk/risk_rules.json`, never in
Python. Full formula in [RISK_MODEL.md](RISK_MODEL.md).

### 6.1 Asset context

Risk is not a property of an algorithm alone. RSA-2048 in a build script differs
from RSA-2048 signing long-lived firmware. `AssetContext` supplies
`data_lifetime_years`, `business_criticality`, `exposure` — defaulting to
documented, conservative values when unspecified, with the default recorded in the
explanation so the user knows a default was used.

---

## 7. Dynamic CBOM re-evaluation

The feature the architecture exists to enable.

```text
      t0                                     t1
  ┌─────────┐                          ┌─────────┐
  │ scan    │                          │ KB 1.1  │  (new dataset, no rescan)
  └────┬────┘                          └────┬────┘
       │ evidence (immutable)               │
       ▼                                    ▼
  ┌──────────────┐                  ┌──────────────────┐
  │ assessment   │  KB 1.0          │ assessment       │  KB 1.1
  │ risk = 62    │  RM 1.0          │ risk = 78        │  RM 1.0
  └──────────────┘                  └──────────────────┘
       └──────────── same evidence_id ──────────┘
```

`POST /api/v1/cbom/re-evaluate` reads stored evidence, runs the current KB + risk
model, and writes **new** assessment rows. Prior assessments are retained, so the
history of interpretation is auditable — you can show exactly what changed and why.

---

## 8. Data model

```text
scans ──┬── evidence ──── crypto_assessments ──┬── knowledge_versions
        │       │                              └── risk_model_versions
        │       └── cbom_entries (view over evidence ⋈ latest assessment)
        ├── dependencies
        ├── devices
        └── network_links
```

`evidence` and `crypto_assessments` are separate tables with a one-to-many
relationship (one evidence row, many assessments over time). See
[DATABASE.md](DATABASE.md).

---

## 9. Execution model

```text
HTTP request → ScanService.create_scan()  → returns scan_id, status=queued
                      │
                      ▼
             BackgroundTasks (Phase 1)
                      │
                      ▼
        ScannerRegistry → scanners → evidence → persist
                      │
                      ▼
             AssessmentService → assessments → CBOM
```

Scanning is decoupled from the request handler behind `ScanService`. Swapping
`BackgroundTasks` for Celery/RQ in a later phase touches one adapter and nothing
else. No Redis, no Celery, no Kubernetes in Phase 1 (§33).

---

## 10. Security posture

Repository input is treated as **untrusted data**:

- No execution of scanned code, dependency install scripts, or firmware.
- No `eval`, no subprocess invocation of project build tooling.
- Parsing only — tree-sitter over bytes, manifest parsing with safe parsers
  (`defusedxml` for `pom.xml`, `tomllib` for TOML).
- Repository URL validation: scheme allowlist, no local-file or SSRF-prone targets;
  clone into a scoped temp dir with depth limit, size cap and path-traversal guards.
- Archive/zip-slip protection on firmware upload; size limits enforced.
- Secrets never logged. Findings record that a hardcoded secret *exists* and where,
  not its value.

See §31 of the brief; details in [SETUP.md](SETUP.md) and per-module docstrings.

---

## 11. Phase 1 honesty labels

The UI and API mark simulated capability explicitly. These strings are contractual:

| Capability | Label |
|---|---|
| Firmware | `Simulated Firmware Cryptographic Evidence Analysis — Phase 1` |
| Network topology | `SIMULATED NETWORK — DEMONSTRATION DATA` |
| Hardware | `MOCK DEVICE — no physical hardware connected` |

Phase 1 performs no real binary reverse engineering, no MQTT discovery, and no
physical device I/O. The architecture accommodates all three without redesign
(see [PHASE_2_HANDOFF.md](PHASE_2_HANDOFF.md)).

---

## 12. Explainability contract

Every finding surfaced in API and UI answers all eight questions from §32:

| Question | Field |
|---|---|
| WHAT was found | `evidence.algorithm` + `variant`/`key_size`/`curve` |
| WHERE | `evidence.locator` |
| HOW detected | `evidence.detection_method` + `rule_id` + `raw_evidence` |
| WHY classified so | `assessment.explanation` + `fact.quantum_rationale` |
| Quantum impact | `assessment.quantum_classification` |
| What replaces it | `assessment.recommendation` |
| Which knowledge version | `assessment.knowledge_base_version` |
| Which risk model | `assessment.risk_model_version` |

A risk score is never rendered without its factor breakdown.

---

## 13. Deliberate exclusions (Phase 1)

SonarQube-style general SAST · malware analysis · exploit generation · real MQTT ·
real ESP32/STM32/TPM/HSM I/O · distributed scanning · Kubernetes · multi-tenancy ·
C/C++ analysis · full binary RE.

---

## 14. Open decisions requiring validation

| # | Decision | Proposal | Impact if changed |
|---|---|---|---|
| 1 | CBOM output format | ECDAT-native JSON, shaped to be CycloneDX-CBOM-convertible later | Export layer only |
| 2 | Migrations | Alembic | Low |
| 3 | Topology visual | React Flow (clearer for device graphs than Recharts) | Frontend dep |
| 4 | Asset context source | Per-scan request payload + documented defaults | Risk inputs |
| 5 | Tree-sitter binding | `tree-sitter` + prebuilt `tree-sitter-{python,java,javascript}` wheels | Scanner setup |

These are answered conservatively above and can be revisited without touching the
evidence/assessment separation.
