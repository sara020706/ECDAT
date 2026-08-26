# ECDAT — CBOM

Cryptographic Bill of Materials · format version 1.0
Status: **models complete (Stage 1); generation, export and re-evaluation land in Stage 4**
Last updated: 2026-08-25

---

## 1. What an ECDAT CBOM is

A CBOM entry is a **join**, not a new fact:

```text
CBOMEntry = one immutable evidence row  +  the assessment currently selected for it
```

Both halves are carried whole rather than flattened, so every entry can answer all
eight explainability questions (brief §32) without a second query.

Because the assessment half is versioned and recomputable, two CBOMs over *identical
evidence* can differ — which is exactly the point.

---

## 2. Decision: ECDAT-native internal model, CycloneDX as an export adapter

**Approved at Stage 1.** The internal model is ECDAT-native; CycloneDX 1.6 CBOM is
implemented as an export adapter (`app/cbom/cyclonedx.py`, Stage 4), never as the
internal representation.

The reason is concrete, not stylistic. CycloneDX serialises a **state**: here is the
cryptographic inventory as it currently stands. ECDAT must additionally retain:

- the evidence/assessment split, so observation and interpretation stay separable;
- the full history of interpretation across knowledge base versions;
- the factor-level breakdown behind every risk score;
- which knowledge base and risk model produced each classification.

Flattening to CycloneDX internally would discard precisely the structure that makes
re-evaluation possible. So the standard is targeted at the boundary, where
interoperability matters, and the richer model is kept inside.

This is the tenth architectural invariant: internal models are not distorted to match
CycloneDX.

---

## 3. Document shape

```json
{
  "cbom_id": "…",
  "cbom_version": "1.0",
  "knowledge_base_version": "1.0.0",
  "risk_model_version": "1.0.0",
  "scan_id": "…",
  "target": "examples/repositories/python",
  "generated_at": "2026-08-25T…Z",
  "supersedes_cbom_id": null,
  "reevaluated_from_kb_version": null,
  "notices": ["Simulated Firmware Cryptographic Evidence Analysis — Phase 1"],
  "entries": [
    {
      "entry_id": "…",
      "evidence": {
        "source_type": "source_code",
        "locator": "auth/token.py:45",
        "algorithm": "SHA256withRSA",
        "key_size": null,
        "usage": "signature",
        "detection_method": "ast",
        "raw_evidence": "Signature.getInstance(\"SHA256withRSA\")",
        "confidence": 0.95,
        "rule_id": "JAVA-AST-SIG-001",
        "discovered_at": "2026-08-25T…Z"
      },
      "assessment": {
        "knowledge_base_version": "1.0.0",
        "risk_model_version": "1.0.0",
        "resolved_algorithm": "rsa",
        "quantum_classification": "QUANTUM_VULNERABLE",
        "quantum_rationale": "RSA security rests on the hardness of integer factorisation…",
        "risk_score": 89,
        "risk_level": "CRITICAL",
        "risk_factors": [ { "factor_id": "quantum_classification", "weight": 0.30,
                            "raw_score": 100.0, "contribution": 30.0, "rationale": "…" } ],
        "recommendation": { "strategy": "replace", "target_algorithms": ["ml-dsa","slh-dsa"] },
        "requires_review": false,
        "assessed_at": "2026-08-25T…Z"
      },
      "merged_evidence_ids": [],
      "is_simulated": false
    }
  ],
  "summary": { "total_entries": 1, "by_risk_level": {"CRITICAL": 1}, "…": "…" }
}
```

Note `"algorithm": "SHA256withRSA"` alongside `"resolved_algorithm": "rsa"`. The raw
observed token is preserved in the evidence; normalisation is recorded in the
assessment. Improving alias handling later re-normalises this entry without a rescan.

Note also `"key_size": null` — the AST did not reveal it, so nothing was invented.

---

## 4. Versioning

Every document records three versions:

```json
{ "cbom_version": "1.0", "knowledge_base_version": "1.0.0", "risk_model_version": "1.0.0" }
```

Each entry additionally preserves its evidence's `discovered_at`, its assessment's
`assessed_at`, and both versions on the assessment itself. This is what makes two
CBOMs over the same evidence comparable.

---

## 5. Re-evaluation

```http
POST /api/v1/cbom/re-evaluate
{ "scan_id": "…", "reason": "knowledge base updated to 1.1.0" }
```

The request accepts **no repository, path or credential**. Re-evaluation reads stored
evidence only. That restriction is the API-level expression of the sixth invariant:
this endpoint cannot trigger a rescan even by accident.

```text
      t0                                    t1
  ┌─────────┐                         ┌──────────┐
  │  scan   │                         │  KB 1.1  │  (datasets updated, no rescan)
  └────┬────┘                         └────┬─────┘
       │ evidence (immutable)              │
       ▼                                   ▼
  ┌──────────────┐                 ┌──────────────────┐
  │ assessment   │ KB 1.0          │ assessment       │ KB 1.1
  │ risk = 89    │ RM 1.0          │ risk = 42        │ RM 1.0
  │ is_current=f │◄── superseded ──│ is_current=t     │
  └──────────────┘                 └──────────────────┘
       └────────── same evidence_id ─────────┘
```

Superseded assessments are **retained**, not overwritten, so the history of
interpretation is auditable — you can show exactly what changed and why.

The response is framed as a diff, because the point is not merely to recompute but to
show what moved:

```json
{
  "evidence_evaluated": 42,
  "assessments_created": 42,
  "from_knowledge_base_version": "1.0.0",
  "to_knowledge_base_version": "1.1.0",
  "risk_level_changes": 7,
  "classification_changes": 3,
  "recommendation_changes": 5,
  "newly_requires_review": 1,
  "rescan_performed": false
}
```

`rescan_performed` is always `false` and is present so the invariant is visible in the
API response itself.

Re-evaluation is idempotent: the unique constraint on
`(evidence_id, knowledge_base_version, risk_model_version)` means running it twice
under the same versions cannot duplicate rows.

### 5.1 Already proven

`tests/test_risk_engine.py::TestInvariant6ReEvaluation` is the executable proof at the
engine level, passing as of Stage 1. It:

1. assesses an RSA-2048 signature under KB 1.0.0 → `QUANTUM_VULNERABLE`, high score;
2. publishes a KB 1.1.0 that reclassifies RSA as `PQC_NATIVE` (deliberately false, as
   an unmistakable change proving the value is read from the dataset at assessment
   time rather than cached or hardcoded);
3. re-assesses **the same evidence object** → `PQC_NATIVE`, lower score;
4. asserts `evidence.model_dump()` is byte-identical before and after;
5. asserts the two assessments are distinct records with distinct version keys.

A companion test changes only the risk model weights, leaving algorithm knowledge
untouched, and confirms the score moves — the two versions are tracked separately for
exactly this reason.

---

## 6. Normalisation and deduplication

Two rules finding the same fact at the same place must produce **one** CBOM entry, not
two. `CryptoEvidence.observation_key()` is the identity used:

```text
(source_type, locator, algorithm.upper(), variant, key_size, curve, mode, usage)
```

Deliberately excludes `confidence`, `rule_id` and timestamps, so a regex rule and an
AST rule agreeing about a finding do not double-count it.

Both underlying evidence rows are **kept** (invariant 1); the surviving entry lists
them in `merged_evidence_ids`, so the audit trail survives deduplication.

---

## 7. Export

- **ECDAT-native JSON** — the full model above, including factor breakdowns and
  version history.
- **CycloneDX 1.6 CBOM** — adapter, Stage 4. A lossy projection by nature: the
  version history and factor breakdown have no standard representation. The adapter
  will state what it drops rather than implying equivalence.

---

## 8. Simulation notices

`notices[]` carries the mandatory honesty labels, and each entry exposes
`is_simulated` derived from its evidence's detection method. A CBOM containing Phase 1
firmware, network or hardware evidence must never read as though it were the product of
real analysis. Serving these as data rather than leaving them to the UI means a client
cannot omit them by accident.

---

## 9. Phase 1 status and limitations

**Complete:** `CBOMDocument`, `CBOMEntry`, `CBOMSummary`, `CBOMFilter`,
`ReEvaluationRequest`, `ReEvaluationResult` models; the database shape that supports
them; engine-level proof of re-evaluation.

**Stage 4:** builder, normaliser, JSON export, CycloneDX adapter, and the
`/api/v1/cbom` and `/api/v1/cbom/re-evaluate` endpoints.

**Limitations:**

1. `CBOMSummary` reports plain counts. No composite "security grade" is invented; the
   PQC readiness figure is computed by the risk layer from documented inputs.
2. Deduplication is exact-match on `observation_key`. Semantically equivalent findings
   at different locations are not merged — that would require call-graph analysis,
   which is out of Phase 1 scope.
3. CycloneDX export is lossy, as described in §7.
4. Re-evaluation is synchronous in Phase 1. A very large evidence set will block the
   request; the work sits behind a service boundary so a queue can be introduced later.
