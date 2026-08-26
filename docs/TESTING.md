# ECDAT — Testing

Last updated: 2026-08-26 (Stage 3) · **732 tests passing**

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
| `test_composite.py` | 88 | 2 | Composite token grammar, **Stage 1 regression**, reversed/encoded forms |
| `test_scanner_dependency.py` | 79 | **3** | npm/pypi/maven parsing, directness, unknown packages, XXE, field independence |
| `test_scanner_source.py` | 78 | 2 | Per-language detection, false positives, plumbing |
| `test_scanner_firmware.py` | 62 | **3** | Detection tiers, offsets, false signatures, Intel HEX, nothing fabricated |
| `test_scanner_libraries.py` | 59 | 2 | Additional libraries, reconciliation, receiver/factory resolution |
| `test_risk_engine.py` | 46 | 1 | Determinism, gate, key strength, explainability, **re-evaluation** |
| `test_scanner_base.py` | 42 | 2 | Registry, file walking, limits, error paths |
| `test_stage3_invariants.py` | 42 | **3** | Re-evaluation across all sources, one pipeline, no leaked intelligence |
| `test_cbom_multisource.py` | 37 | **3** | Provenance, corroboration, summary, builder does not classify |
| `test_reconcile.py` | 29 | **3** | Shared merge mechanism, per-scanner identities |
| `test_models.py` | 28 | 1 | Model-level invariants |
| `test_database.py` | 22 | 1 | Schema-level invariant enforcement |
| `test_api.py` | 22 | 1 | Health, capabilities, knowledge endpoints |
| `test_stage2_snapshot.py` | 6 | **3** | **The refactor gate** -- see §9 |
| `test_corpus_accuracy.py` | 3 | 2 | Measured precision and recall |
| **Total** | **732** | | 1 skipped (symlink test, OS-dependent) |

**Every Stage 1 and Stage 2 suite is at its exact prior count.** No existing test has
been weakened at any stage; the per-suite counts are compared before and after each
stage. Stage 3 added 255 tests and changed none.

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
| `scanner/languages.py` | 100% |
| `scanner/js_rules.py` | 95% |
| `scanner/reconcile.py` | 95% |
| `scanner/python_rules.py` | 94% |
| `scanner/composite.py` | 94% |
| `scanner/java_rules.py` | 94% |
| `scanner/registry.py` | 100% |
| `scanner/base.py` | 95% |
| **Overall** | **94%** |
| **Target (brief §28)** | **>70%** |

Coverage held at 94% across Stage 3, which added roughly 1,900 lines. New modules:
`cbom/builder.py` 100%, `cbom/normalize.py` 97%, `dependency/__init__.py` 96%,
`dependency/mapping.py` 96%, `dependency/maven.py` 96%, `firmware/strings.py` 96%,
`firmware/signatures.py` 95%, `firmware/__init__.py` 94%, `dependency/npm.py` 92%,
`dependency/pypi.py` 91%, `firmware/metadata.py` 91%.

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
| **Found by adversarial review:** JS receiver check was dead code, so any same-named method in a crypto-importing file became a finding with a fabricated algorithm | `test_same_named_method_with_crypto_imported_in_file` |
| Java factory resolved by simple name, so a user class named `Signature` had its argument treated as an algorithm | `test_user_class_sharing_a_jca_simple_name`, `test_unimported_simple_name_is_rejected` |
| Python cipher mode never captured; AES-ECB reported as plain AES | `test_python_cipher_mode_is_captured` (6 modes) |
| Reversed BouncyCastle spelling `ECDSAWITHSHA1` reported the digest as the algorithm | `test_reversed_spelling_still_yields_the_signing_algorithm` (5 cases) |
| Any token containing `/` forced into the cipher-transformation production | `test_signature_with_encoding_suffix` |
| `SHA-512/256` truncated and a mode fabricated | `test_truncated_sha2_is_one_digest_not_a_transformation` |
| `HmacSHA512/224` split at the slash | `test_hmac_over_a_truncated_digest` |
| `Poly1305` split into `Poly` plus a fabricated hash `1305` | `test_poly1305_is_a_whole_primitive_name` |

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
| Evidence rows | 126 |
| Measurement unit | (file, algorithm) pairs |
| True positives | 68 |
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

## 9. The refactor gate (Stage 3)

Stage 3 generalised the reconciliation mechanism so dependency and firmware scanners
could reuse it. That refactor existed for **architectural reuse, not behavioural
change**, so the burden of proof was that source-scanner output was unchanged.

The method:

1. **Before touching any code**, `tests/snapshot_tool.py` captured every field of every
   evidence row the source scanner produced over the corpus -- **126 rows x 22 fields**
   -- to `tests/snapshots/stage2_corpus.json`.
2. The refactor was made.
3. Verification: **IDENTICAL, 126 rows matching field for field.**

`test_stage2_snapshot.py` makes it a permanent gate. Its docstring states that a failure
is a defect to investigate, **never** a snapshot to regenerate: regenerating would
convert a silent behaviour change into a permanent one, which is the failure mode the
file exists to prevent.

`evidence_id`, `scan_id` and `discovered_at` are excluded because they are generated per
run. Everything the evidence *contract* promises is included.

---

## 10. Stage 3 corpora

### Dependency corpus — `examples/dependencies/`

Labelled manifests across all three ecosystems. Deliberately mixes:

- KB-mapped crypto libraries (`jsonwebtoken`, `cryptography`, `bcprov-jdk18on`);
- crypto-adjacent packages (`requests` -- uses TLS, implements nothing);
- **packages whose names merely sound cryptographic** (`fast-sha256`,
  `my-custom-crypto`, `rsa-utils`, `quantum-safe-crypto`, `sha256-tools`,
  `rsa-toolkit`), all of which must resolve to `unknown` + review;
- pinned, unpinned, property-substituted and unresolved-variable versions;
- pip directives, continuation lines, environment markers and URL requirements;
- Gradle declarations built from variables, which are honestly not recovered.

The name-only cases are what make the dependency scanner's precision meaningful. They
are the dependency form of the Stage 2 `logger.createHash` defect.

### Firmware corpus — `examples/firmware/`

Six images, generated reproducibly by `examples/firmware_corpus_generator.py` rather
than committed as opaque blobs, so a reviewer can read exactly what each contains:

| Image | Contents | Expected |
|---|---|---|
| `gateway_v2.bin` | AES S-boxes, SHA-256 constants, RSA and P-256 OIDs, mbedTLS banner, symbols | constant-table and banner tiers |
| `legacy_sensor.bin` | MD5 T-table, SHA-1 initial values, DES S-box | deprecated primitives found |
| `false_signatures.bin` | **algorithm names as text only** -- copyright notice, help text, config key, and *"does not implement RSA, AES or SHA-256"* | string tier only, all `requires_review` |
| `random_noise.bin` | 8 KB uniform random | **zero findings** |
| `bootrom.hex` | Intel HEX with a real AES S-box | offsets in the `0x08000000` address space |
| `esp32_device.mockfw.json` | supplied mock evidence | marked `SIMULATED` |

Measured: `false_signatures.bin` yields 12 findings, **every one string-tier at 0.35 with
review flagged**; `random_noise.bin` yields none.

The negation case is pinned by a test: *"does not implement RSA"* still matches, because
the scanner reads bytes rather than sentences. Low confidence plus review is the honest
response, and the test keeps that limitation visible rather than letting it be mistaken
for correctness.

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
9. **Part of the Stage 2 adversarial review is unverified.** Two verify agents on the
   false-positive and robustness dimensions hit a session limit before completing, so
   candidate findings there were neither confirmed nor refuted. Worth re-running.
10. **A corpus written by the rule author misses what the author did not think of.**
    Eight real defects came from an adversarial review supplying cases absent from the
    corpus — including one the corpus *structurally could not* have caught, because the
    control file omitted the very import that would have exercised the gate. Corpus
    size does not fix this; independent case generation does.
