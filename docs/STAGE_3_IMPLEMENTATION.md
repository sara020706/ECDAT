# ECDAT Stage 3 — Implementation

**Status: implemented and verified.**
Last updated: 2026-08-26
Baseline entering Stage 3: 477 tests, 94% coverage (Stage 2 complete)
State at completion: **732 tests, 94% coverage**, Stage 2 snapshot byte-identical

---

## 1. What Stage 3 added

Two new discovery sources and the plumbing to relate them, without a new pipeline:

```text
  SourceCodeScanner ──┐
  DependencyScanner ──┼──→  CryptoEvidence  ──→ reconcile ──→ KnowledgeBase ──→ RiskEngine ──→ CBOM
  FirmwareScanner ────┘      (unchanged)        (generalised)    (unchanged)      (unchanged)   (new builder)
```

What Stage 3 did **not** add: any classifier, any severity mapping, any risk logic in a
scanner, any new evidence field, any new enum member.

That last point is worth dwelling on. Stage 1 defined `SourceType.DEPENDENCY`,
`SourceType.FIRMWARE`, `DetectionMethod.MANIFEST`, `DetectionMethod.BINARY_STRING`,
`CryptoRelevance`, `DependencyStatus`, a `dependencies` table with four independent
status fields, and `CBOMSummary.by_source_type` — all unused until now. **Two entire
scanners were added without touching the evidence model.** That is the strongest
available evidence that the evidence/assessment separation is holding.

---

## 2. The reconciliation refactor

### 2.1 Why it was necessary

`scanner/source/reconcile.py` keyed on `f.node.start_point[0]` — a tree-sitter node.
Dependency and firmware findings have no syntax tree, so that key does not exist for
them. The options were:

| Option | Verdict |
|---|---|
| Give each scanner its own reconciliation | **Rejected.** Three reconciliation systems is the same architectural mistake as three classifiers. |
| Fake a `Node` for non-AST findings | **Rejected.** Lying about provenance to satisfy a type. |
| Extract the algorithm to take an *identity function* | **Chosen.** |

### 2.2 What moved

`app/scanner/reconcile.py` (new) holds the merge algorithm, parameterised by identity.
`app/scanner/source/reconcile.py` became a 60-line adapter supplying the AST identity.

Each scanner supplies the notion of "same fact" that fits its evidence:

| Scanner | Identity | Reasoning |
|---|---|---|
| source code | (line, algorithm, protocol) | Overlapping rules fire on nested nodes of one statement |
| dependency | (manifest path, package name) | The same package twice in one manifest is one dependency |
| firmware | (offset bucket, algorithm, library) | A forward and inverse S-box in one table is one implementation |

The merge itself is identical for all three, because "these two observations describe one
fact" means the same thing regardless of origin.

The findings types share no base class. `Finding` carries a tree-sitter node;
`RawFinding` carries a string locator. A structural `Mergeable` protocol lets one merge
work over both — so neither type invents a field to satisfy the other.

### 2.3 How behaviour preservation was proved

The refactor existed for architectural reuse, **not** behavioural change, so the burden
of proof was that source-scanner output was unchanged.

1. **Before touching anything**, `tests/snapshot_tool.py` captured every field of every
   evidence row the source scanner produced over the corpus: **126 rows × 22 fields**,
   written to `tests/snapshots/stage2_corpus.json` (sha256 `8a216704…`).
2. The refactor was made.
3. Verification: **IDENTICAL — 126 evidence rows match the snapshot field for field.**

`tests/test_stage2_snapshot.py` makes this a permanent gate. Its docstring says
explicitly that a failure is a defect to investigate, never a snapshot to regenerate —
regenerating would convert a silent behaviour change into a permanent one, which is the
failure mode the file exists to prevent.

Volatile fields (`evidence_id`, `scan_id`, `discovered_at`) are excluded because they are
generated per run; everything the evidence *contract* promises is included.

---

## 3. Dependency scanner

### 3.1 The central distinction

**A manifest declares that a library is present. It does not establish that any
algorithm is used.**

So every dependency finding carries `algorithm = None`. The knowledge base's
`provides_algorithms` is recorded in `extra.kb_capability_algorithms` as *capability*
metadata, never promoted to an observed algorithm.

Promoting it would do two concrete harms:

1. **Fabricate evidence.** A project listing `jsonwebtoken` and never calling it would
   appear to use RSA.
2. **Double-count in the CBOM.** The source scanner already reports actual usage; adding
   a capability-derived RSA row would inflate every summary.

```json
{
  "source_type": "dependency",
  "locator": "package.json:jsonwebtoken@^9.0.2",
  "library": "jsonwebtoken",
  "library_version": "^9.0.2",
  "algorithm": null,
  "detection_method": "manifest",
  "confidence": 0.95,
  "rule_id": "DEP-NPM-MANIFEST-001",
  "extra": {
    "ecosystem": "npm",
    "dependency_type": "runtime",
    "is_direct": true,
    "dependency_status": "unpinned",
    "crypto_relevance": "uses_crypto",
    "resolved_library_id": "js-jsonwebtoken",
    "kb_capability_algorithms": "rsa,ecdsa,hmac",
    "knowledge_base_version": "1.0.0"
  }
}
```

### 3.2 Manifests supported

| Ecosystem | Files | Transitive | Notes |
|---|---|---|---|
| npm | `package.json`, `package-lock.json` (v1/v2/v3) | yes, from lockfiles | |
| pypi | `requirements*.txt`, `pyproject.toml` (PEP 621 + Poetry), `poetry.lock` | yes, from `poetry.lock` | `setup.py` **not** supported — reading it means executing it |
| maven | `pom.xml`, `build.gradle`, `build.gradle.kts` | no | needs POM fetching, which a scanner does not do |

`requirements-dev.txt`, `requirements.prod.txt` and similar variants are all picked up.

### 3.3 Directness, and why depth is not enough

npm **hoists** transitive dependencies to `node_modules/` root, so a lockfile v3 entry at
depth 1 may be either a declared dependency or a hoisted transitive. Reading depth alone
reported `jws` — pulled in by `jsonwebtoken` — as a direct dependency.

Directness now comes from the lockfile's own root entry (key `""`), which lists what the
project actually declares. Nested entries are unambiguously transitive. When a lockfile
omits the root entry, directness is **not determinable** and is reported as `None` rather
than guessed from depth.

Lockfile v1 nests properly, so depth *is* reliable there — hence the two code paths.

### 3.4 The four independent fields

| Field | Answers | Does **not** mean |
|---|---|---|
| `dependency_status` | current / outdated / deprecated / unpinned / unknown | anything cryptographic |
| `crypto_relevance` | the KB's own value for this library | vulnerable |
| `known_vulnerability` | *unpopulated in Stage 3* | quantum exposure |
| `quantum_relevance` | derived from KB capability | a risk score |

**`known_vulnerability` is deliberately unpopulated.** There is no CVE feed in this
build, and inventing vulnerability data would be worse than the documented gap.
Cryptographic quantum exposure and conventional software vulnerability remain separate
concepts; a future vulnerability layer can populate this field without disturbing the
cryptographic assessment.

**`outdated` is never asserted.** Establishing it needs the latest release from a package
registry, and a scanner makes no network requests. So the honest value is `unknown`, and
a test asserts `outdated` never appears.

### 3.5 Unknown packages

The knowledge base has 14 library records; a real project has hundreds of dependencies.
An unmapped package is still inventoried, with `crypto_relevance: "unknown"`,
`requires_review: true`, and a stated reason.

It is **never** guessed from the name. `fast-sha256`, `my-custom-crypto`, `rsa-utils`,
`quantum-safe-crypto`, `sha256-tools` and `rsa-toolkit` are all name-only signals and all
resolve to unknown. This is the dependency-scanner form of the Stage 2
`logger.createHash` defect, and it is tested for each name.

### 3.6 Security

`pom.xml` is parsed with `defusedxml`. That is not optional hardening: a plain XML parser
on untrusted input is vulnerable to entity expansion (billion laughs) and external entity
(XXE) attacks, and a repository under analysis is untrusted by definition. Both attacks
have tests.

TOML uses the standard library's `tomllib`. Nothing is executed — no `npm install`, no
`setup.py`, no Gradle evaluation. Gradle scripts are *programs*, so they are matched
textually at reduced confidence (0.70 versus 0.95 for a POM), and a declaration built
from a variable is honestly not recovered.

---

## 4. Firmware scanner

### 4.1 Scope, stated plainly

String, constant-table, OID and identifier matching over binary content. **No
disassembly, no control-flow analysis, no emulation.** A match indicates a pattern is
present in the image, not that the cryptography is reachable or used.

The Phase 1 label travels on every finding, in the evidence itself rather than only in a
UI: `Simulated Firmware Cryptographic Evidence Analysis — Phase 1`.

### 4.2 Detection tiers

Confidence lives in `knowledge/firmware/signatures.json`, not in scanner code, for the
same reason algorithm classifications do: it is a judgement about evidence strength, and
judgements belong where they can be reviewed and versioned.

| Tier | Example | Confidence | Why |
|---|---|---|---|
| `constant_table` | AES S-box, SHA-256 round constants | 0.80–0.90 | The table exists only to serve that algorithm |
| `library_banner` | `mbedTLS 3.5.2` | 0.85 | A build system embeds a versioned banner deliberately |
| `oid` | DER `rsaEncryption` | 0.70–0.72 | Structured and unambiguous, but may sit in unreached certificate-parsing code |
| `symbol` | `mbedtls_ecdsa_sign` | 0.68 | Linked in, but presence is not invocation |
| `library_identifier` | `tinycrypt` | 0.65 | No version; could be a path or a comment |
| `string` | the text `AES` | **0.35, capped at 0.55** | Could be a log message, help text, config key, or a negation |

The schema **enforces** the string ceiling: a dataset declaring a string-tier signature
above 0.55 fails to load. The dataset itself refuses to let a bare string be presented as
strong evidence — the firmware analogue of the source scanner's false-positive controls.

Anything at or below 0.55 sets `requires_review`.

### 4.3 Nothing fabricated

A binary pattern never establishes a key size, a usage role or a protocol, so those
fields stay `None` — including for supplied mock evidence that tries to set one. Each has
a test.

The scanner reports the *observed* algorithm token; the knowledge base resolves it. A
curve OID sets `curve` but not `key_size`, because the OID names a curve, not a key
length in the sense the risk model's `key_strength` factor uses.

### 4.4 The false-signature control

`examples/firmware/false_signatures.bin` contains algorithm names only as text: a
copyright notice, help output, a config key, a log message, and the sentence *"This
product does not implement RSA, AES or SHA-256."*

Measured result: **12 findings, every one string-tier, every one at 0.35, every one
`requires_review`.** No finding exceeds the string ceiling.

`random_noise.bin` (8 KB of uniform random bytes) yields **zero findings**.

The negation case is instructive and is pinned by a test: *"does not implement RSA"*
still matches, because the scanner reads bytes rather than sentences. The honest response
is low confidence plus review, not a claim to understand English. The test exists so this
limitation stays visible rather than being mistaken for correctness.

### 4.5 Formats and offsets

Container detection is by **magic bytes, not extension**: a file named `.bin` is often an
ELF, and reporting offsets into an ELF as though they were flash addresses would make
every finding unverifiable. ELF, UBI, SquashFS, gzip, bzip2, xz, lz4, uImage, DTB and UF2
are recognised.

Intel HEX is decoded to its payload **and base address**, so offsets are reported in the
device's own address space — `bootrom.hex:0x800007f`, not a byte position in a text file.
Records with bad checksums are rejected, and a sparse image that would expand beyond
64 MB is refused rather than allocated.

A file with a `.hex` extension whose content is not valid Intel HEX is recorded as a skip
rather than silently scanned as raw, because the mismatch is itself a coverage gap.

An `entropy_hint` of `high` is attached where a sample is near-uniform, with a note that
static matching sees little of a compressed or encrypted image. That way a low finding
count reads as a property of the input rather than a scanner failure.

### 4.6 Metadata is provenance, not evidence

A firmware version string names no cryptography. `CryptoEvidence` requires an algorithm,
protocol or library — and correctly rejected a row carrying only a version string when
that was first attempted.

The version therefore travels as `extra.firmware_version_string` on the findings from
that image, alongside container format, size and entropy hint. A reviewer gets the build
identity they need without the CBOM gaining non-cryptographic rows.

---

## 5. CBOM builder

### 5.1 Minimal by intent

Enough to demonstrate multi-source evidence with provenance: grouping, entries,
summary, notices, and the version triple. Full export, the CycloneDX adapter and the
re-evaluation HTTP endpoint remain later work.

The builder **classifies nothing**. It has no algorithm table, no severity mapping and no
risk logic; it pairs evidence with the assessment it was given and counts what it holds.
An AST test asserts no classification literal appears in its code — a builder computing
its own view of a finding would be a fourth classification system.

It reads `CBOMEntry.risk_level` and `.quantum_classification` (the model's computed
fields) rather than deriving them, so there is no second place for that logic to drift.

### 5.2 Provenance is preserved, not merged

The same mechanism seen from three sources is **three facts**:

| Source | Establishes |
|---|---|
| source code | RSA is **used**, at this line |
| dependency | RSA is **available**, from this library |
| firmware | RSA is **present in the image**, at this offset |

Collapsing them into one entry loses all three answers. So `cbom/normalize.py`
**relates** rather than merges: each observation keeps its own entry with its own
provenance, and corroboration is recorded as a cross-reference.

Deduplication is confined to rows sharing an `observation_key` *within one source*, and
even then the absorbed evidence ids are recorded on the surviving entry — nothing is lost
from the evidence store, which stays append-only.

Measured on the full corpus: 16 mechanisms corroborated across sources, including RSA
(source 27, dependency 20, firmware 3) — as three sets of entries, not one merged row.

### 5.3 Multi-source result

```text
source_code  -> 126 evidence from 10 files
dependency   ->  63 evidence from  8 manifests
firmware     ->  26 evidence from  6 images
                ───
                215 CBOM entries

by_source_type   : {dependency: 63, firmware: 26, source_code: 126}
by_risk_level    : {CRITICAL: 59, HIGH: 4, MEDIUM: 143, LOW: 9}
by_quantum_class : {QUANTUM_VULNERABLE: 63, QUANTUM_IMPACT: 66,
                    QUANTUM_RESILIENT: 9, UNKNOWN: 77}
requires_review  : 152
simulated        : 3
```

The 77 `UNKNOWN` are almost entirely dependency rows, which is correct: a manifest
declares availability, so there is nothing for the knowledge base to classify. Reporting
them as UNKNOWN + review is the honest outcome, not a gap.

Notices are attached to the document for each source type present, so a caveat cannot be
lost when a CBOM is exported or forwarded.

Entry ordering is deterministic (source, path, locator, rule), because two CBOMs over the
same evidence must be diffable — that is what makes a re-evaluation legible.

---

## 6. Knowledge base additions

One new dataset, registered in `manifest.json` under a distinct `firmware_signatures`
key (the existing `hardware` key means device records, and conflating two dataset
families would be worse than a slightly longer manifest).

`knowledge/firmware/signatures.json` — 19 signatures across 6 tiers. Every entry carries
a `rationale` explaining what the pattern means and why at that confidence, plus
references to the standard that defines the constant where applicable (FIPS 197, FIPS
180-4, RFC 1321, RFC 5480, RFC 5758, RFC 8017).

The `FirmwareSignature` schema enforces:

- a signature must name an algorithm, library or curve, or capture one — otherwise it
  cannot produce evidence;
- hex patterns must be valid hex, even-length, and **at least 4 bytes** (a shorter
  pattern matches any large binary by coincidence);
- regex patterns must compile;
- string-tier confidence must not exceed 0.55;
- the dataset must carry a `notice` stating the analysis scope.

The library datasets were **not** restructured. Stage 3 consumes the existing
`LibraryEntry` records — `ecosystem`, `package_names`, `crypto_relevance`,
`provides_algorithms`, `pqc_support` — exactly as Stage 1 defined them.

---

## 7. Files added and modified

### Added

```text
backend/app/scanner/reconcile.py                 shared merge mechanism
backend/app/scanner/findings.py                  RawFinding (non-AST)
backend/app/scanner/dependency/__init__.py       orchestrator
backend/app/scanner/dependency/mapping.py        KB lookup (no classification)
backend/app/scanner/dependency/npm.py
backend/app/scanner/dependency/pypi.py
backend/app/scanner/dependency/maven.py
backend/app/scanner/firmware/__init__.py         orchestrator
backend/app/scanner/firmware/signatures.py       pattern matching
backend/app/scanner/firmware/strings.py          bounded string extraction
backend/app/scanner/firmware/metadata.py         format detection, Intel HEX
backend/app/cbom/builder.py
backend/app/cbom/normalize.py
knowledge/firmware/signatures.json               19 signatures
backend/tests/snapshot_tool.py                   regression capture tool
backend/tests/snapshots/stage2_corpus.json       126-row behavioural snapshot
backend/tests/test_stage2_snapshot.py            the refactor gate
backend/tests/test_scanner_dependency.py         79 tests
backend/tests/test_scanner_firmware.py           62 tests
backend/tests/test_reconcile.py                  29 tests
backend/tests/test_cbom_multisource.py           37 tests
backend/tests/test_stage3_invariants.py          42 tests
examples/dependencies/{npm,pypi,maven}/          labelled manifest corpus
examples/firmware/                               6 labelled images
examples/firmware_corpus_generator.py            reproducible generator
docs/STAGE_3_IMPLEMENTATION.md                   this document
```

### Modified

```text
backend/app/scanner/source/reconcile.py   now a thin adapter (behaviour identical)
backend/app/scanner/registry.py           registers the new scanners when a KB is given
backend/app/cbom/__init__.py              exports the builder
backend/app/knowledge/schema.py           + FirmwareSignature, FirmwareSignatureDataset
backend/app/knowledge/loader.py           loads the firmware signature dataset
knowledge/manifest.json                   + firmware_signatures dataset
```

Not modified: `models/evidence.py`, `models/assessment.py`, `models/cbom.py`,
`models/enums.py`, `risk/engine.py`, `database/models.py`, or any source-scanner rule
module.

---

## 8. Verification

**732 passed, 1 skipped.** Ruff clean, mypy clean across 49 source files.

| Suite | Tests | Stage |
|---|---:|---|
| `test_knowledge_base.py` | 89 | 1 |
| `test_composite.py` | 88 | 2 |
| `test_scanner_dependency.py` | 79 | **3** |
| `test_scanner_source.py` | 78 | 2 |
| `test_scanner_firmware.py` | 62 | **3** |
| `test_scanner_libraries.py` | 59 | 2 |
| `test_risk_engine.py` | 46 | 1 |
| `test_scanner_base.py` | 42 | 2 |
| `test_stage3_invariants.py` | 42 | **3** |
| `test_cbom_multisource.py` | 37 | **3** |
| `test_reconcile.py` | 29 | **3** |
| `test_models.py` | 28 | 1 |
| `test_database.py` | 22 | 1 |
| `test_api.py` | 22 | 1 |
| `test_stage2_snapshot.py` | 6 | **3** (gate) |
| `test_corpus_accuracy.py` | 3 | 2 |

**Every Stage 1 and Stage 2 suite is at its exact prior count.** No existing test was
weakened, and the counts were compared before and after.

**Coverage: 94%** overall. New modules: `cbom/builder.py` 100%, `cbom/normalize.py` 97%,
`dependency/__init__.py` 96%, `dependency/mapping.py` 96%, `dependency/maven.py` 96%,
`firmware/strings.py` 96%, `firmware/signatures.py` 95%, `firmware/__init__.py` 94%,
`dependency/npm.py` 92%, `dependency/pypi.py` 91%, `firmware/metadata.py` 91%.

### Invariants verified

| # | Invariant | How |
|---|---|---|
| 1 | Evidence append-only | Frozen models; assessment and CBOM building leave evidence byte-identical, tested for both new source types |
| 2 | Assessment separate from evidence | Unchanged; new scanners emit evidence only |
| 3 | Raw observed tokens stored | Firmware reports the matched token; the KB resolves it |
| 4 | Normalisation via the KB | `mapping.py` returns KB records; no scanner-side canonicalisation |
| 5 | Classification from the versioned KB | New scanners assign none; assessment records both versions |
| 6 | **Re-evaluation without rescanning** | Firmware evidence assessed under KB 1.0.0 → QUANTUM_VULNERABLE, then 1.1.0 → PQC_NATIVE, evidence byte-identical |
| 7 | No hardcoded intelligence | AST test over all 13 new/changed modules |
| 8 | Versions recorded | Every assessment and CBOM document carries both |
| 9 | No fabricated claims | Unmapped packages and weak firmware evidence stay UNKNOWN + review |
| 10 | Internal model not CycloneDX-shaped | Builder produces the ECDAT-native document |
| — | **One reconciliation** | Adapter-delegation test; no `dependency_crypto_classifier.py` etc. exists |
| — | **Source-agnostic assessment** | An identical observation scores identically from source, dependency or firmware |

---

## 9. Limitations

### Dependency scanner

1. **No transitive Maven resolution.** Needs fetching parent and dependency POMs; a
   scanner makes no network requests. Direct declarations and `dependencyManagement`
   only.
2. **`outdated` is never asserted.** No package registry is consulted, so the honest
   value is `unknown`.
3. **No vulnerability data.** `known_vulnerability` is unpopulated; there is no CVE feed.
4. **`setup.py` is unsupported.** Reading its dependencies means executing it.
5. **Gradle is matched textually.** A declaration built from a variable
   (`"g:a:$version"`) recovers the package but not the version; one from a version
   catalog (`libs.some.library`) is not recovered at all. Confidence is 0.70 to reflect
   this, and under-reporting is the correct failure direction.
6. **14 KB library records.** Most real dependencies will be `unknown` + review. That is
   honest, but it means the signal-to-noise ratio on a large project is low until the
   dataset grows.
7. **Direct URL and VCS requirements are skipped**, because a distribution name is not
   reliably recoverable from a URL.

### Firmware scanner

1. **Not reverse engineering.** No disassembly, no control flow, no emulation. Presence,
   not reachability.
2. **Compressed and encrypted images yield little.** Static matching cannot see inside
   them. The `entropy_hint` says so rather than leaving a low count unexplained.
3. **No unpacking.** A gzip or SquashFS container is detected but not extracted, so its
   contents are not scanned.
4. **Text is read as bytes, not language.** *"does not implement RSA"* still matches at
   the string tier. Low confidence plus review is the honest response.
5. **19 signatures.** Constant-table layouts vary between implementations, so a
   non-match does not mean an algorithm is absent.
6. **Match cap of 12 per signature.** A pattern occurring more often is truncated.
7. **`SHA-512/256` and `Poly1305` parse correctly but have no KB entries**, so they
   become UNKNOWN + review. Carried over from Stage 2.

### CBOM builder

1. **Minimal.** No JSON/CycloneDX export, no persistence, no re-evaluation endpoint.
2. **Corroboration is computed, not stored.** It is recomputed per build rather than
   persisted on the entry.
3. **Cross-source correlation is by mechanism token**, so a KB alias difference between
   two sources could split a group. The KB resolves aliases at assessment time, but
   grouping happens before that.

---

## 10. Accuracy and security statements

**What is claimed:** the scanners *detect* declared dependencies and *identify* binary
patterns; the knowledge base *assesses* the evidence; the risk engine *estimates*
migration priority; the migration engine *recommends*. Uncertain findings *require
review*.

**What is not claimed:** complete cryptographic discovery, 100% detection, guaranteed
quantum security, guaranteed migration correctness, or production readiness. None of
those has been independently verified.

The corpora are synthetic and authored alongside the rules. They measure whether the
scanners do what they were designed to do — not how they behave on code and firmware
nobody anticipated. That distinction is stated in
[TESTING.md](TESTING.md) and printed by the accuracy test on every run.

**Security posture:** no code execution, no network access, safe XML and TOML parsing,
symlink and path-traversal guards, bounded memory and time, no secret values stored, and
every skip counted with a reason so a coverage gap is visible rather than silent.
