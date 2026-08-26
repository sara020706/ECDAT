# ECDAT — Testing

Last updated: 2026-08-26 (Stage 2) · **447 tests passing**

---

## 1. Running

```bash
cd backend
.venv/Scripts/python.exe -m pytest                                    # all
.venv/Scripts/python.exe -m pytest --cov=app --cov-report=term-missing
.venv/Scripts/python.exe -m ruff check app tests
.venv/Scripts/python.exe -m mypy app

cd ../frontend
npm run lint && npm run build
```

No database is required: schema tests use in-memory SQLite via the `GUID`/`JSONType`
dialect adapters.

---

## 2. Results

| Suite | Tests | Stage | Focus |
|---|---:|---|---|
| `test_knowledge_base.py` | 89 | 1 | Loading, validation, resolution, classifications, mappings, integrity, versioning |
| `test_scanner_source.py` | 78 | 2 | Per-language detection, false positives, plumbing |
| `test_composite.py` | 71 | 2 | Composite token grammar, **Stage 1 regression** |
| `test_scanner_libraries.py` | 47 | 2 | Additional libraries, reconciliation, evidence shape |
| `test_risk_engine.py` | 46 | 1 | Determinism, gate, key strength, explainability, **re-evaluation** |
| `test_scanner_base.py` | 42 | 2 | Registry, file walking, limits, error paths |
| `test_models.py` | 28 | 1 | Model-level invariants |
| `test_database.py` | 22 | 1 | Schema-level invariant enforcement |
| `test_api.py` | 21 | 1 | Health, capabilities, knowledge endpoints |
| `test_corpus_accuracy.py` | 3 | 2 | Measured precision and recall |
| **Total** | **447** | | 1 skipped (symlink test, OS-dependent) |

**Every Stage 1 suite is at its exact original count.** Stage 2 added tests without
weakening any existing one; the per-suite counts were compared before and after.

### Coverage of critical backend logic

| Module | Coverage |
|---|---:|
| `models/enums.py` | 100% |
| `models/evidence.py` | 99% |
| `models/assessment.py` | 99% |
| `knowledge/errors.py` | 100% |
| `risk/engine.py` | 95% |
| `api/knowledge.py` | 98% |
| `knowledge/schema.py` | 94% |
| `models/cbom.py` | 93% |
| `knowledge/loader.py` | 89% |
| `scanner/js_rules.py` | 95% |
| `scanner/reconcile.py` | 95% |
| `scanner/python_rules.py` | 94% |
| `scanner/composite.py` | 93% |
| `scanner/java_rules.py` | 93% |
| `scanner/registry.py` | 100% |
| `scanner/base.py` | 90% |
| **Overall** | **93%** |
| **Target (brief §28)** | **>70%** |

Coverage held at 93% across Stage 2 despite roughly 1,500 lines of new scanner code.

Every module carrying cryptographic logic exceeds the target. The brief cautions
against optimising for the percentage alone, so the emphasis below is on *what* is
asserted rather than how many lines are touched.

---

## 3. Tests against the shipped knowledge base

The suite validates `knowledge/` itself, not a fixture stub. The datasets are product
content: an unsourced classification or a broken cross-reference is a defect whether or
not the loader code is correct.

- **No unsourced claims.** Every algorithm with a classification other than `UNKNOWN`
  must carry `quantum_rationale` and at least one reference. Asserted for every entry,
  and the schema is separately shown to *reject* a dataset missing either.
- **No timeline predictions.** Every JSON file is scanned for phrases predicting when
  quantum computers will arrive.
- **Referential integrity.** Every migration target, protocol-implied algorithm,
  library-provided algorithm and hardware-supported algorithm resolves to a known id.
- **Role-aware mappings.** RSA-for-signature targets only signature schemes;
  ECDH targets only `ml-kem`; AES is `parameter_upgrade` to AES, never a PQC
  substitution; PQC-native algorithms map to `no_action`.

---

## 4. Invariant tests

Each architectural invariant has tests that fail if it is violated.

| # | Invariant | Where asserted |
|---|---|---|
| 1 | Evidence is append-only | Models frozen; DB has no `updated_at`; re-assessment leaves evidence byte-identical |
| 2 | Assessment separate from evidence | Distinct tables; one-to-many verified |
| 3 | Raw observed tokens stored | `SHA256withRSA` survives into evidence unchanged |
| 4 | Normalisation via the KB | 43 resolution cases, including 15 composite tokens |
| 5 | Classification from the versioned KB | Classification tests + no-severity-literals check |
| 6 | Re-evaluation without rescanning | `TestInvariant6ReEvaluation` (see §5) |
| 7 | No hardcoded intelligence | Engine source grepped for severity literals; evidence model and table have no interpretation fields |
| 8 | Versions recorded | Model requires both; DB columns `NOT NULL` |
| 9 | No fabricated claims | `UNKNOWN` requires review; classification requires rationale; `key_size` never defaulted |
| 10 | Internal model not distorted for CycloneDX | ECDAT-native models; adapter deferred to the boundary |

### Notable checks

**No severity literals in the engine.** `test_engine_source_has_no_severity_literals`
reads `app/risk/engine.py` and fails if it contains `"HIGH"` or `"CRITICAL"`. A mapping
like `{"RSA": "HIGH"}` in code would mean intelligence had leaked out of the datasets.

**Score reconciliation.** `CryptoAssessment` rejects a score that does not equal the sum
of its factor contributions. Asserted across all five classification classes, including
gated ones — a breakdown that did not add up would silently break the explainability
contract.

**Hardware-agnostic assessment.** The same observation is asserted to score identically
whether it arrives from source code, a dependency manifest, firmware, mock hardware or
simulated network evidence. This is what lets Phase 2 add real hardware scanners without
touching the core engine.

**DB-level enforcement.** Verified against a live PostgreSQL 16 that
`ck_assessment_unknown_requires_review` rejects an `UNKNOWN` insert with
`requires_review = false`, so even a direct SQL write cannot bypass the rule.

---

## 5. The re-evaluation test

`tests/test_risk_engine.py::TestInvariant6ReEvaluation` is the executable proof of
ECDAT's central architectural claim:

1. Assess an RSA-2048 signature under knowledge base 1.0.0 → `QUANTUM_VULNERABLE`.
2. Publish a 1.1.0 in a temp copy that reclassifies RSA as `PQC_NATIVE`. This is
   cryptographically false **on purpose**: an extreme, unmistakable change proves the
   classification is read from the dataset at assessment time rather than cached or
   hardcoded. It touches only a `tmp_path` copy.
3. Re-assess **the same evidence object** — no rescan, no re-parse.
4. Assert the classification and score changed, and that the version stamp moved.
5. Assert `evidence.model_dump()` is byte-identical before and after.
6. Assert the two assessments are distinct records with distinct version keys.

A companion test changes only the risk model weights, leaving algorithm knowledge
untouched, and confirms the score moves — the two versions are tracked separately for
exactly this reason. A third asserts that re-evaluating with *no* knowledge change does
not move scores.

---

## 6. Regression tests for defects found during development

Each of these was a real bug in this codebase, not a hypothetical. Full narratives in
[PROCESS_LOG.md](PROCESS_LOG.md).

### Stage 2

| Defect | Regression test |
|---|---|
| `SHA256withRSA` resolved to the digest rather than the signing algorithm | `TestStage1CompositeRegression` (10 parametrised cases plus 5 direct assertions) |
| Naive substring matching would split `connectWithRetry` | `TestNotNaiveSubstringMatching` |
| `des-ede3-cbc` reported as DES with mode EDE3 | `test_triple_des_is_not_reported_as_des` |
| `HS256` reported as a signature rather than a MAC | `test_hmac_algs_are_macs_not_signatures` |
| `HmacSHA1` unresolvable because `hmac` and `sha1` tie on length | `test_hmac_sha1_resolves_despite_equal_alias_length` |
| Overlapping rules double-counted one operation | `TestReconciliation` |
| Java key size orphaned from its algorithm | `test_key_size_linked_across_statements` |
| Same variable name in two methods abandoned the link | `test_key_size_scoped_per_method` |
| `signer.sign()` reported as a JWT operation | `test_node_signer_is_not_a_jwt_finding` |
| `CryptoJS.MD5(x)` missed | `test_cryptojs_direct_digest` |
| Ed25519/X25519 key generation missed entirely | `test_single_role_algorithm_infers_usage`, `test_ed448_and_x448` |
| Aliased and renamed imports silently undetected | `test_import_with_alias`, `test_renamed_require_destructure`, `test_wildcard_import_still_attributes` |
| A malformed finding aborted the whole file | `test_rule_exception_is_recorded_not_raised` |
| OS error during a filesystem probe aborted the walk | `test_stat_failure_is_skipped_and_counted` |

### Stage 1

| Defect | Regression test |
|---|---|
| `SHA1withRSA` declared an alias of both `rsa` and `sha1`, making resolution order-dependent | `test_duplicate_alias_is_rejected` |
| `SHA256withRSA` resolved to `sha256`, classifying an RSA signature as `QUANTUM_IMPACT` instead of `QUANTUM_VULNERABLE` | `test_resolves_composite_tokens_to_signing_algorithm` (15 cases) |
| Contextual factors alone pushed ML-KEM to 61/HIGH | `TestQuantumExposureGate` |
| Key size did not influence the score at all | `TestKeyStrengthFactor` |
| AES-128 and AES-256 shared a strength band | `test_aes_128_and_256_have_different_bands` |

Full narrative in [PROCESS_LOG.md](PROCESS_LOG.md).

---

## 7. Scanner accuracy measurement (Stage 2)

Measured against the labelled synthetic corpus in `examples/repositories/`, with
ground truth in `expected.json` per language directory.

| Metric | Value |
|---|---|
| Corpus files | 10 (5 positive, 5 false-positive controls) |
| Evidence rows | 121 |
| Measurement unit | (file, algorithm) pairs |
| True positives | 66 |
| False negatives | 0 |
| False positives | 0 |
| Precision | 1.000 |
| Recall | 1.000 |
| F1 | 1.000 |

### What this figure means, and what it does not

The corpus is **synthetic and was authored alongside the rules**. It measures whether
the scanner does what it was designed to do — not how it behaves on code nobody
anticipated. It is a regression baseline, not a general accuracy claim, and
`test_corpus_accuracy.py` prints that caveat with every run so the number cannot be
quoted without it.

The measurement unit is (file, algorithm) pairs rather than evidence rows, because a
file legitimately contains several calls to the same primitive and counting rows would
let a duplicate inflate recall.

`test_ground_truth_exists_for_every_corpus_file` fails if a corpus source file has no
ground-truth entry — an unmeasured file is a gap in the measurement, not a neutral
absence.

### Corpus composition

Each language directory contains clearly vulnerable primitives (RSA, ECDSA, ECDH, DH,
DSA, MD5, SHA-1, DES, 3DES), comparatively resilient ones (AES-256, SHA-256/384/512,
SHA-3), composite tokens, ambiguous cases where a property is genuinely undeterminable,
and a **false-positive control file** containing algorithm names in comments,
commented-out call sites, docstrings, string constants, enum members, variable and class
names, type unions, and objects whose methods are named exactly like `node:crypto`.

The control files are what make the precision figure meaningful. Any finding in one is
a false positive regardless of performance elsewhere.

### Real-repository demonstration

A real TypeScript codebase was scanned as the approved secondary target — read-only, and
it did not influence any rule. Nine files including `jwt.ts` and `auth.ts` produced
**zero findings**, which was verified correct by reading the source: the code uses
`jwt-decode`, a decode-only library that base64-decodes a token payload and performs no
cryptographic operation. A scanner matching on "jwt" or "decode" would have reported a
false positive.

**Approved constraint:** the synthetic corpus is the deterministic validation suite; the
real repository is a demonstration only and must not inform rule design. Otherwise a
measured figure would describe the demo rather than the scanner.

---

## 8. Known gaps

1. **No dependency, firmware or hardware scanner tests** — those scanners land in
   Stage 3.
2. **`database/session.py` at 0%** — engine and session plumbing is exercised by the
   Compose stack, not by unit tests.
3. **No frontend unit tests.** Vitest is configured; the effort is better spent once the
   data-bearing pages exist in Stage 6.
4. **The corpus is synthetic.** See §7 — it is a regression baseline, and a real-world
   accuracy figure would need a labelled corpus written by someone other than the rule
   author.
5. **Degraded-mode and PostgreSQL-specific constraint checks were verified manually**
   against a live container; they are not yet automated.
6. **Schema tests run on SQLite**, with PostgreSQL behaviour verified by hand.
7. **The symlink test skips** where the OS disallows symlink creation without elevation,
   so that path is unverified on such hosts.
8. **Confidence values are not calibrated.** They are reasoned judgement about detection
   certainty, not measured error rates, so no test asserts a specific value is *correct*
   — only that ordering and bounds hold.
