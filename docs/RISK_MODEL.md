# ECDAT — Risk Model

**Risk model version: 1.0.0** · Defined entirely in `knowledge/risk/risk_rules.json`
Last updated: 2026-08-25 (Stage 1)

---

## 1. What the score means

> The ECDAT risk score expresses **priority for post-quantum migration attention**,
> on a 0–100 scale.

It is **not**:

- a measure of exploitability or likelihood of compromise,
- a CVSS score or any equivalent of one,
- a statement about when a quantum computer capable of breaking a given algorithm
  will exist. No factor in this model encodes such a prediction, because no such
  timeline is established fact.

A score of 89 does not mean "89% likely to be broken". It means this finding sits
near the top of the queue for migration work, relative to other findings scored under
the same risk model version.

---

## 2. Formula

```text
weighted_sum = Σ (factor_weight × factor_score)          for all 7 factors
gated        = weighted_sum × gate_multiplier(quantum_classification)
risk_score   = round(clamp(gated, 0, 100))
risk_level   = threshold_band(risk_score)
```

Each factor is scored 0–100 from its observed value. Weights sum to exactly **1.0**,
so the maximum achievable `weighted_sum` is 100 and a score is interpretable as a
percentage of worst case. The schema loader **rejects** a risk rules file whose
weights do not sum to 1.0 — otherwise scores would be neither bounded nor comparable
across model versions.

### 2.1 Factors and weights

| Factor | Weight | Source of the observed value |
|---|---:|---|
| `quantum_classification` | 0.30 | Knowledge base entry for the resolved algorithm |
| `data_lifetime` | 0.18 | `AssetContext` (caller-supplied) |
| `business_criticality` | 0.13 | `AssetContext` (caller-supplied) |
| `exposure` | 0.13 | `AssetContext` (caller-supplied) |
| `key_strength` | 0.13 | KB `key_size_bands`, resolved against observed key size |
| `crypto_role` | 0.09 | Scanner-observed usage, or unambiguous KB inference |
| `migration_complexity` | 0.04 | KB migration mapping metadata |
| **Total** | **1.00** | |

Quantum exposure carries the largest single weight because ECDAT's stated purpose is
post-quantum readiness rather than general application security.

### 2.2 The quantum exposure gate

```text
QUANTUM_VULNERABLE  × 1.00
QUANTUM_IMPACT      × 0.75
UNKNOWN             × 0.75
QUANTUM_RESILIENT   × 0.35
PQC_NATIVE          × 0.00
```

**Why it exists.** A plain weighted sum lets the contextual factors — data lifetime,
business criticality, exposure — contribute up to 44 points on their own, entirely
independently of quantum exposure. During Stage 1 this produced an ML-KEM finding
scoring **61/100 HIGH** in a long-lived, business-critical, public asset. ML-KEM is a
NIST-standardised post-quantum KEM; it is the migration *target*. Reporting it as
high-priority for PQC migration is incoherent.

The gate encodes the intended semantics: **contextual factors amplify existing
quantum exposure; they cannot create migration urgency where no quantum exposure
exists.** A PQC-native finding therefore scores 0 regardless of how important the
asset is.

`UNKNOWN` is damped only to 0.75, not to a low value: unclassified cryptography must
stay visible for human review rather than being filtered out of the report.

When the gate applies, each individual factor contribution is scaled by the same
multiplier, so the breakdown shown to a user still sums to the headline score. A
breakdown that did not reconcile would silently destroy the explainability contract,
and both the Pydantic model and the test suite assert the reconciliation.

### 2.3 Thresholds

| Level | Score range |
|---|---|
| CRITICAL | 80 – 100 |
| HIGH | 60 – 79 |
| MEDIUM | 35 – 59 |
| LOW | 0 – 34 |

Bands are evaluated highest-first; the lowest band must start at 0, which the schema
enforces so that every possible score lands in exactly one band.

---

## 3. Factor detail

Full value tables, per-value scores and per-value rationales live in
`knowledge/risk/risk_rules.json` and are served read-only at
`GET /api/v1/knowledge/risk-model`. Summary of the reasoning:

### quantum_classification (0.30)

`QUANTUM_VULNERABLE` 100 · `QUANTUM_IMPACT` 45 · `UNKNOWN` 40 ·
`QUANTUM_RESILIENT` 10 · `PQC_NATIVE` 0

`UNKNOWN` deliberately scores **above** `QUANTUM_RESILIENT`. Scoring ignorance as
safe would let unrecognised cryptography disappear from the report, which is the
opposite of what a discovery tool should do.

### data_lifetime (0.18)

`long` 100 · `unknown` 55 · `medium` 50 · `short` 15

Captures harvest-now-decrypt-later exposure: an adversary can record ciphertext today
and decrypt it once a capable quantum computer exists. `unknown` scores just above
`medium` because unbounded retention is a common real-world default, and assuming a
short lifetime would understate risk.

### business_criticality (0.13)

`critical` 100 · `high` 75 · `unknown` 50 · `medium` 40 · `low` 15

`unknown` sits at the midpoint so unclassified assets are not implicitly
deprioritised.

### exposure (0.13)

`public` 100 · `partner` 60 · `unknown` 55 · `internal` 30

`internal` is not zero: internal traffic can still be captured by an adversary with a
foothold.

### key_strength (0.13)

`broken` 100 · `inadequate` 85 · `unknown` 55 · `acceptable_legacy` 45 ·
`acceptable` 15

Resolved from the knowledge base's `key_size_bands` for the observed key size. This
factor exists because `quantum_classification` is deliberately **key-size-blind** —
classification is a property of an algorithm, whereas adequacy is a property of a
specific key length. Without it, RSA-1024 and RSA-4096 scored identically.

`unknown` scores 55, mid-range. ECDAT never invents a key size (see §5), so an
undetermined key size must not be scored as though it were adequate. `acceptable` is
15 rather than 0 because classical adequacy does not imply quantum adequacy.

### crypto_role (0.09)

`key_establishment` 100 · `encryption` 85 · `signature` 70 · `certificate` 70 ·
`kdf` 50 · `mac` 45 · `unknown` 45 · `hashing` 40 · `random` 35

Key establishment ranks highest because a recorded key exchange can be broken
retroactively, exposing all traffic it protected — the exposure window has already
opened. Signatures rank lower on that specific axis, since forging a signature
requires breaking the key while it is still trusted, but signature compromise still
enables impersonation of long-lived artefacts such as firmware images.

### migration_complexity (0.04)

`high` 100 · `medium` 60 · `unknown` 50 · `low` 25

Weighted lowest, and deliberately **positive**: hard-to-migrate cryptography needs to
be *started* sooner, so complexity raises priority rather than lowering it. This is a
planning signal, not a severity signal, so it contributes at most 4 points.

---

## 4. Worked examples

All computed by the shipped engine against knowledge base 1.0.0 and risk model 1.0.0.

### 4.1 RSA-2048 signature, long-lived / critical / public

| Factor | Observed | Weight | Raw | Points |
|---|---|---:|---:|---:|
| Quantum exposure | QUANTUM_VULNERABLE | 0.30 | 100.0 | 30.00 |
| Protected data lifetime | long | 0.18 | 100.0 | 18.00 |
| Business criticality | critical | 0.13 | 100.0 | 13.00 |
| Network exposure | public | 0.13 | 100.0 | 13.00 |
| Key or parameter strength | acceptable_legacy | 0.13 | 45.0 | 5.85 |
| Cryptographic role | signature | 0.09 | 70.0 | 6.30 |
| Migration complexity | medium | 0.04 | 60.0 | 2.40 |
| **Weighted sum** | | | | **88.55** |
| Gate (QUANTUM_VULNERABLE) | × 1.00 | | | 88.55 |
| **Score** | | | | **89 — CRITICAL** |

### 4.2 The same finding across contexts and algorithms

| Finding | Context | Score | Level |
|---|---|---:|---|
| RSA-1024 signature | long / critical / public | 94 | CRITICAL |
| RSA-2048 signature | long / critical / public | 89 | CRITICAL |
| ECDH P-256 key establishment | long / critical / public | 89 | CRITICAL |
| RSA-4096 signature | long / critical / public | 85 | CRITICAL |
| DES encryption | long / critical / public | 60 | HIGH |
| AES-128 encryption | long / critical / public | 54 | MEDIUM |
| SHA-1 hashing | long / critical / public | 53 | MEDIUM |
| unresolvable token | long / critical / public | 52 | MEDIUM + review |
| AES-256 encryption | long / critical / public | 51 | MEDIUM |
| SHA-512 hashing | long / critical / public | 21 | LOW |
| ML-KEM key establishment | long / critical / public | 0 | LOW |
| ML-DSA signature | long / critical / public | 0 | LOW |
| **RSA-2048 signature** | **short / low / internal** | **53** | **MEDIUM** |
| RSA-2048 signature | no context supplied | 72 | HIGH + review |

The last two rows are the point of the model: the same cryptographic fact carries
different migration priority depending on what it protects. And when context is not
supplied, the score is *higher* than the low-stakes case and flagged for review —
absent information never produces a reassuring number.

---

## 5. Handling of missing information

Every factor declares a mandatory `default_value` used when an input is unavailable.
Defaults are mid-to-upper range, never zero, so that missing information cannot
manufacture a low score.

Factors marked `triggers_review_when_defaulted` (data lifetime, business criticality,
exposure, quantum classification) set `requires_review = true` on the assessment and
add an explicit reason naming the defaulted factor. Each `FactorContribution` also
carries `was_defaulted`, and the UI marks such factors with an asterisk. A user can
therefore always tell which parts of a score rest on evidence and which rest on
assumption.

Unknown key size is never filled in. `key_size` is `None` in the evidence, renders as
`unknown` in the UI, and scores 55 on `key_strength`.

---

## 6. Determinism and reproducibility

The engine is deterministic: identical `(evidence, fact, context, rules)` always
yields an identical score. This is verified over 50 repeated invocations in
`tests/test_risk_engine.py::TestDeterminism`.

Determinism matters because re-evaluation compares scores across knowledge base
versions. A nondeterministic engine would make that diff meaningless.

`risk_model_versions` in the database snapshots the factors, weights and thresholds
in force when a version was first loaded, so an old score can still be re-derived
after the rules file has moved on.

---

## 7. Assumptions

1. The score expresses priority for PQC migration attention — not exploitability, and
   not CVSS severity.
2. Quantum exposure carries the largest weight (0.30) because ECDAT's purpose is
   post-quantum readiness rather than general application security.
3. Weights sum to 1.0, so the maximum score is exactly 100 and scores are comparable
   across findings assessed under the same risk model version.
4. Missing contextual inputs resolve to documented mid-to-upper-range defaults rather
   than to zero.
5. Grover-based reasoning uses the conventional square-root model for symmetric key
   search. Real quantum adversaries face substantial overheads and Grover's algorithm
   parallelises poorly, so this treatment is conservative.
6. The quantum exposure gate encodes that contextual factors amplify existing quantum
   exposure rather than creating it.
7. Key or parameter strength is modelled separately from quantum classification,
   because classification is a property of an algorithm while adequacy is a property
   of a specific key length.
8. No factor encodes a prediction about when a cryptographically relevant quantum
   computer might exist.

---

## 8. Limitations

1. Scores are **relative prioritisation aids**, not absolute probabilities of
   compromise.
2. Asset context is caller-supplied and unverified. ECDAT cannot confirm data
   lifetime, business criticality or exposure by scanning.
3. Migration complexity in Phase 1 derives from knowledge base mapping metadata, not
   from measured analysis of the target codebase.
4. Each finding is scored in isolation. Aggregate architectural risk — one weak
   component undermining an otherwise strong system — is not modelled in Phase 1.
5. Compensating controls (network segmentation, an HSM protecting a key, defence in
   depth) are not modelled.
6. **The factor weights and gate multipliers are reasoned judgement, not empirically
   calibrated values.** They are not derived from incident data. The
   `risk_model_version` field exists precisely so they can be revised and all stored
   evidence re-scored — see [CBOM.md](CBOM.md) on re-evaluation.

---

## 9. Changing the model

Risk rules are data. To revise the model:

1. Edit `knowledge/risk/risk_rules.json`.
2. Bump `risk_model_version` (semantic versioning).
3. Ensure weights still sum to 1.0 — the loader rejects the file otherwise.
4. `POST /api/v1/cbom/re-evaluate` (Stage 4) to re-score existing evidence.

No Python changes are required, and no rescan of any repository is needed. If a
change to scoring behaviour requires editing `app/risk/engine.py`, that is a signal
the model has outgrown its schema — extend the schema rather than hardcoding the
behaviour, because a severity literal in the engine violates the project's seventh
architectural invariant.
