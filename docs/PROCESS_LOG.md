# ECDAT — Process Log

A chronological record of every stage of the ECDAT Phase 1 build: what was done,
what was decided, why, what was rejected, and what remains uncertain.

This document is append-only. Entries are never rewritten to look tidier in
hindsight — a superseded decision gets a new entry that supersedes it, and the
original stays.

Format of each entry:

```
## <date> — Stage <n> — <title>
**Did:**        what changed
**Decided:**    the decision and its rationale
**Rejected:**   alternatives considered and why not
**Verified:**   how it was checked (command, test, output)
**Open:**       what is still unknown
```

---

## 2026-08-25 — Stage 0 — Repository inspection

**Did:**
- Inspected `c:\Users\e parthasarathy\Music\ECDAT`. Result: **completely empty** —
  no files, no `.git`, no prior work.
- Inspected the additional working directory
  `CIT ERP/TRANSPORTIX/frontend/src/utils` — an unrelated TRANSPORTIX frontend
  utility folder (`jwt.ts`, `auth.ts`, `auth-callback.ts`, etc.).
- Verified toolchain: Python 3.12.9, Node v25.2.1, npm 11.6.2, Docker 29.1.3,
  git 2.52.0.
- Created the §7 directory skeleton (backend/frontend/knowledge/examples/docs).

**Decided:**
- Greenfield build. No overwrite risk, no legacy constraints, so §38's
  "do not overwrite existing work" is satisfied trivially.
- The TRANSPORTIX directory is treated as **read-only and out of scope**. It is
  not an ECDAT dependency. Noted as a *possible* future real-world scan target
  only because it contains genuine JWT/auth code.
- Followed §42 literally: architecture and plan documents before implementation.

**Rejected:**
- Generating the full project immediately. The brief forbids it (§42), and the
  evidence/assessment separation is worth validating on paper before code depends
  on it.

**Verified:**
- `find . -maxdepth 3` on ECDAT returned only `.` before skeleton creation.
- Tool versions captured above from `--version` output.

**Open:**
- Python 3.12 was found; the brief specifies 3.11+, so this satisfies it. Tree-sitter
  wheel availability on Windows + CPython 3.12 is **not yet verified** — this is the
  single largest technical risk to Stage 2 and is the first thing to test.

---

## 2026-08-25 — Stage 0 — Architecture definition

**Did:**
- Wrote `docs/ARCHITECTURE.md`: pipeline, component responsibilities, normative
  evidence model, assessment model, KB schema, risk interface, re-evaluation
  mechanism, data model, execution model, security posture, honesty labels,
  explainability contract, exclusions, open decisions.
- Wrote `docs/IMPLEMENTATION_PLAN.md`: 7 stages mapped to the §37 timeline, with
  exit criteria per stage, dependency list, and a risk register.

**Decided (each with rationale):**

| Decision | Rationale |
|---|---|
| `CryptoEvidence` is immutable and append-only; `CryptoAssessment` is a separate table with many-per-evidence | This is the *only* way §13 dynamic re-evaluation works without rescanning. Mutating evidence in place would destroy the audit trail. |
| `key_size: int \| None`, never defaulted | §16 and §39. A defaulted 2048 is a fabricated security claim. `None` renders as `unknown`. |
| `evidence.algorithm` stores the **raw observed token**, not a normalized class | Normalization is knowledge-layer work. Keeping the raw token means a KB update can re-normalize old evidence — e.g. learning that `SHA256withRSA` implies RSA + SHA-256 — without a rescan. |
| Every KB algorithm entry **requires** `quantum_rationale` + `references` | Makes §39 structurally enforceable: the schema rejects an unsourced classification. |
| Risk factors/weights/thresholds live in `risk_rules.json` only | §12 and §3. Any Python conditional encoding severity is a defect. |
| `requires_review` + `UNKNOWN` for anything the KB can't answer | §39 mandates this over invention. |
| Asset context (data lifetime, criticality, exposure) is an explicit input with documented conservative defaults, and the explanation records when a default was used | Risk is not an algorithm property. RSA-2048 in a build script ≠ RSA-2048 signing firmware. Silent defaults would make scores look more informed than they are. |
| Scanning behind `ScanService` + `BackgroundTasks`, not in the request handler | §33: allows a job queue later by swapping one adapter. No Redis/Celery/K8s now. |
| Hardware/firmware/network scanners emit the identical `CryptoEvidence` type | §36: the core engine must not know or care about evidence origin. |
| Simulated capabilities carry contractual UI/API labels | §18, §20, §31: no unsupported capability claims. |

**Rejected:**
- **Storing classification on the evidence row.** Fatally breaks re-evaluation —
  the whole point is that classification is versioned and recomputable.
- **A single `findings` table** merging observation and judgement. Simpler, but
  it makes §13 impossible.
- **Recharts for the topology graph.** It is a charting library; device-link graphs
  are a poor fit. Proposing React Flow (§26 explicitly permits it).
- **CycloneDX as the internal model.** Proposed as an *export target* instead;
  ECDAT's evidence/assessment split is richer than CBOM-as-serialized and forcing
  the internal model into the standard's shape would lose the versioning trail.
  Flagged for your decision in IMPLEMENTATION_PLAN.md §4.
- **Defaulting unknown key size to a conservative-looking high risk.** Tempting,
  but it manufactures precision. `requires_review` is the honest output.

**Verified:**
- Documents cross-checked against the brief's §3, §13, §14, §15, §16, §21, §32,
  §39, §40, §41 requirements. Nothing in the architecture places cryptographic
  intelligence inside scanner logic.
- No code written yet, so no tests to run. Nothing is claimed as working.

**Open / awaiting your input:**
1. CBOM format — ECDAT-native JSON (proposed) vs. CycloneDX 1.6 CBOM from the start.
2. Demo repository — synthetic corpus only (proposed) vs. also scanning a real repo.
3. Tree-sitter wheel availability on this Windows/Python 3.12 host — to be tested
   at the start of Stage 1, not assumed.

**Explicitly not yet done** (so nothing here is overstated): no models, no scanners,
no knowledge datasets, no API, no frontend, no tests, no Docker. Stage 1 has not
begun.

---

## 2026-08-25 — Stage 0 — Tree-sitter feasibility probe

**Did:**
- Probed wheel availability with `pip download --no-deps` (download only; nothing
  installed into the project yet) for `tree-sitter`, `tree-sitter-python`,
  `tree-sitter-java`, `tree-sitter-javascript`.

**Verified:** prebuilt `win_amd64` wheels resolved for all four on CPython 3.12:

| Package | Version | Wheel |
|---|---|---|
| tree-sitter | 0.26.0 | `cp312-cp312-win_amd64` |
| tree-sitter-python | 0.25.0 | `cp310-abi3-win_amd64` |
| tree-sitter-java | 0.23.5 | `cp39-abi3-win_amd64` |
| tree-sitter-javascript | 0.25.0 | `cp310-abi3-win_amd64` |

**Decided:** AST-based analysis is viable on this host for all Phase 1 languages.
No C toolchain or source build is required. The `tree-sitter-language-pack`
fallback named in IMPLEMENTATION_PLAN.md risk #1 is **not needed** and that risk
is closed. Note that TypeScript needs `tree-sitter-typescript` (separate package,
to be probed in Stage 2) — the JS grammar alone does not cover `.ts`/`.tsx` syntax.

**Open:** versions above are the current resolutions and will be pinned exactly in
`backend/requirements.txt` at Stage 1 so scanner behaviour is reproducible.

---

## 2026-08-25 — Stage 1 — Decisions approved, knowledge base built

**Approved decisions recorded:**
1. **CBOM format** — ECDAT-native internal model; CycloneDX 1.6 as an export/adapter
   layer (Stage 4, `app/cbom/cyclonedx.py`). Invariant 10: the internal model is not
   distorted to match CycloneDX. Rationale captured in `app/models/cbom.py` docstring:
   CycloneDX serializes a *state*, whereas ECDAT must retain the evidence/assessment
   split and the history of interpretation across KB versions.
2. **Validation corpus** — synthetic corpus is the deterministic scanner validation
   suite; one real repository is a secondary demonstration only, read-only, and must
   not influence scanner rules or assumptions. Recorded so Stage 2 cannot drift into
   tuning rules against the real repo.

**Did:**
- Wrote typed models: `enums.py`, `evidence.py`, `assessment.py`, `cbom.py`, `scan.py`.
- Wrote KB schema (`knowledge/schema.py`), loader (`loader.py`), errors (`errors.py`).
- Authored the full Phase 1 knowledge base: 23 algorithms across 4 datasets,
  3 protocols, 14 libraries, 5 hardware entries, 17 migration mappings, 6 risk factors.
- Installed and pinned backend dependencies.

**Verified:** knowledge base loads and validates against the strict schema:
`{'algorithms': 23, 'protocols': 3, 'libraries': 14, 'hardware': 5, 'migrations': 17,
'risk_factors': 6}`, KB 1.0.0, risk model 1.0.0. Referential integrity across
datasets passes (every migration target and implied algorithm resolves).

### Two defects the strict validation caught in my own work

**Defect 1 — ambiguous composite aliases (caught by the loader's duplicate guard).**
I had listed `SHA1withRSA` as an alias of *both* `rsa` and `sha1`. The loader refused
to build the index, correctly: resolution would have depended on file load order and
therefore been non-deterministic. Fix applied to the **data**, not the guard —
composite tokens were removed from all alias lists, since a token naming two
primitives cannot be a unique alias of either.

**Defect 2 — composite signature tokens resolved to the wrong algorithm (caught by
explicit verification, not by any schema rule).** After fix 1, `SHA256withRSA`
resolved to `sha256` rather than `rsa`, because my fallback used longest-substring
matching and hash aliases are longer than `rsa`. The consequence was material:
an RSA signature would have been classified QUANTUM_IMPACT instead of
QUANTUM_VULNERABLE — silently under-reporting exactly the finding ECDAT exists to
surface. Fixed by parsing the `<hash>with<signer>` form structurally and taking the
signer half; the longest-alias match remains only for non-`with` composites such as
`AES/GCM/NoPadding`. Verified across 13 cases, all correct.

**Decided:** prose fields in the KB schema (`notes`, `deprecation_note`,
`standard_status`, `compatibility_notes`, key-size band `note`) widened from 256 to
4096 chars. These are human-read justifications, not matched identifiers, and the
substantive caveats that make the KB honest do not fit in 256 characters. Matched
fields (`id`, `names`, `display_name`) remain bounded.

**Open:** the composite-token resolver is heuristic. It handles the JCA
`<hash>with<signer>` convention and simple substring composites; it is not a general
parser for arbitrary vendor algorithm strings. Stage 2 will add regression cases as
real tokens are encountered, and unresolvable tokens correctly yield
`requires_review` rather than a guess.

---

## 2026-08-25 — Stage 1 — Risk model: two modelling defects found by inspection

Building the engine against the real datasets exposed two flaws in the risk model I
had authored. Both were visible only by running it and reading the output; neither
would have been caught by schema validation.

### Defect 3 — contextual factors manufactured urgency for PQC-native crypto

**Symptom:** an ML-KEM finding in a long-lived, business-critical, public asset scored
**61/100 HIGH**. ML-KEM is a NIST-standardised post-quantum KEM (FIPS 203); it is the
migration *target*. Reporting it as HIGH priority for PQC migration is incoherent.

**Cause:** a plain weighted sum lets data lifetime (0.20), business criticality (0.15)
and exposure (0.15) contribute up to 61 points on their own, entirely independent of
quantum exposure. Those factors were measuring *asset importance*, but the score is
defined as *priority for PQC migration attention*.

**Fix (in data, not code):** added a `quantum_exposure_gate` to `risk_rules.json` — a
multiplier keyed on quantum classification, applied to the weighted sum:
QUANTUM_VULNERABLE 1.0, QUANTUM_IMPACT 0.75, UNKNOWN 0.75, QUANTUM_RESILIENT 0.35,
PQC_NATIVE 0.0. This encodes the intended semantics: contextual factors *amplify*
existing quantum exposure and cannot create it. The engine reads the gate from the
dataset and scales each factor contribution by the same multiplier, so the displayed
breakdown still reconciles with the headline score.

**Result:** ML-KEM and ML-DSA now score 0/LOW, and the explanation states the gate
multiplier, the pre-gate weighted sum (56.0) and the reason.

### Defect 4 — key size did not influence the score

**Symptom:** AES-128 and AES-256 both scored 76, and RSA-1024, RSA-2048 and RSA-4096
were indistinguishable.

**Cause:** `quantum_classification` is deliberately key-size-blind — classification is
a property of an *algorithm*, not of one key length — so nothing in the model carried
key adequacy. The knowledge base held the information (`key_size_bands`) but the risk
model never consumed it.

**Fix:** added a `key_strength` factor (weight 0.13) fed by the KB's resolved
`key_size_band`, with all other weights rebalanced to keep the sum at exactly 1.0.
`unknown` scores 55 — mid-range, so an undetermined key size is never scored as if it
were adequate, consistent with invariant 9.

### Defect 5 — AES-128 and AES-256 shared a band label

After adding `key_strength`, AES-128 and AES-256 *still* scored identically: my
dataset banded both as `acceptable`, even though the AES-128 band note in the same
file states its effective quantum security is approximately 64 bits versus 128 for
AES-256. Corrected the band to `acceptable_legacy` with the reasoning recorded in the
note. AES-128 now scores 54 against AES-256's 51.

**Verified after all three fixes** (worst-case context: long-lived / critical / public):

| Finding | Score | Level |
|---|---|---|
| RSA-1024 signature | 94 | CRITICAL |
| RSA-2048 signature | 89 | CRITICAL |
| RSA-4096 signature | 85 | CRITICAL |
| ECDH P-256 key establishment | 89 | CRITICAL |
| DES encryption | 60 | HIGH |
| AES-128 encryption | 54 | MEDIUM |
| SHA-1 hashing | 53 | MEDIUM |
| AES-256 encryption | 51 | MEDIUM |
| unresolvable token | 52 | MEDIUM (requires_review) |
| SHA-512 hashing | 21 | LOW |
| ML-KEM / ML-DSA | 0 | LOW |

Same RSA-2048 finding in a short-lived, low-criticality, internal asset: **53 MEDIUM**
(down from 89), confirming context still drives the score where exposure is real.
Determinism verified over 20 identical runs. Factor breakdown reconciles: 88.55 → 89.

**Decided:** all three fixes landed in `risk_rules.json` and the algorithm dataset,
not in Python. The engine gained only the *mechanism* to apply a dataset-declared
gate. Invariant 7 holds: `grep` for a severity literal in `app/risk/engine.py` still
returns nothing.

**Open:** the gate multipliers, like the factor weights, are reasoned judgement rather
than empirically calibrated values. This is now recorded in the `limitations` array of
`risk_rules.json` and will be restated in `docs/RISK_MODEL.md`. The `risk_model_version`
field exists precisely so these can be revised and existing evidence re-scored.

---

## 2026-08-25 — Stage 1 — EXIT CRITERIA RUN

Stage 1 exit criteria, as defined in `IMPLEMENTATION_PLAN.md`:

> `docker compose up` serves API + frontend; KB loads and validates; `pytest` green.

All criteria met. Results below are measured output, not assertions.

### EC-1 — `docker compose up` serves API and frontend

```
backend: running          db: running          frontend: running
backend  /api/v1/health            -> healthy
frontend /                         -> HTTP 200
frontend /knowledge (SPA fallback) -> HTTP 200
frontend /api/v1/health (proxied)  -> healthy
```

Built from clean, `docker compose up -d`, backend healthy after 12s. Migrations applied
automatically before uvicorn start: 9 tables present in the container database,
alembic head `fb2d24fd1f23`.

### EC-2 — Knowledge base loads and validates

```
KB 1.0.0  schema 1.0  risk model 1.0.0
{'algorithms': 23, 'protocols': 3, 'libraries': 14,
 'hardware': 5, 'migrations': 17, 'risk_factors': 7}
```

Strict validation, referential integrity across datasets, and alias-ambiguity
rejection all pass against the shipped datasets.

### EC-3 — Tests green

```
206 passed in 2.01s
```

| Suite | Tests |
|---|---:|
| `test_knowledge_base.py` | 89 |
| `test_risk_engine.py` | 46 |
| `test_models.py` | 28 |
| `test_database.py` | 22 |
| `test_api.py` | 21 |

### EC-4 — Lint and type checks

```
ruff check app tests  ->  All checks passed!
mypy app              ->  Success: no issues found in 25 source files
frontend tsc --noEmit ->  clean
frontend npm run build->  built in 2.82s
```

### EC-5 — Coverage of critical backend logic (target >70%)

```
app/models/enums.py         100%      app/models/assessment.py     99%
app/knowledge/errors.py     100%      app/models/evidence.py       99%
app/api/knowledge.py         98%      app/risk/engine.py           95%
app/knowledge/schema.py      94%      app/models/cbom.py           93%
app/knowledge/loader.py      89%
TOTAL                        93%
```

Every module carrying cryptographic logic is well above the 70% target.

### EC-6 — Architectural invariants (all ten)

Verified by a script exercising the shipped code and datasets end to end:

```
[PASS]  1. Evidence is append-only              frozen model rejects mutation
[PASS]  2. Assessment separate from evidence    evidence vs crypto_assessments
[PASS]  3. Evidence stores raw observed token   'SHA256withRSA' not normalised
[PASS]  4. Normalisation via knowledge base     'SHA256withRSA' -> 'rsa' by KB 1.0.0
[PASS]  5. Classification from versioned KB     QUANTUM_VULNERABLE + rationale + citation
[PASS]  6. Re-evaluation without rescanning     KB1.0 -> 90/VULNERABLE;
                                                KB1.1 -> 0/PQC_NATIVE;
                                                evidence unchanged = True
[PASS]  7. No hardcoded intelligence            no severity literals in engine.py
[PASS]  8. Versions recorded                    KB 1.0.0 / RM 1.0.0, both NOT NULL
[PASS]  9. No fabricated claims                 unknown -> UNKNOWN + review;
                                                23/23 algorithms sourced;
                                                undetermined key_size stayed None
[PASS] 10. Internal model not CycloneDX-shaped  CBOMEntry keeps both halves whole
10/10 invariants hold
```

Invariant 6 is the substantive one: the same evidence object, unmodified, assessed at
90/QUANTUM_VULNERABLE under KB 1.0.0 and 0/PQC_NATIVE under KB 1.1.0, with
`evidence.model_dump()` byte-identical before and after. No rescan occurred.

### Additional verification beyond the stated criteria

**Invariants enforced by PostgreSQL itself**, not only by Python. Against a live
PostgreSQL 16:

```
knowledge_base_version nullable=NO     risk_model_version nullable=NO
interpretation columns on `evidence`: 0
INSERT of UNKNOWN with requires_review=false
  -> ERROR: violates check constraint "ck_assessment_unknown_requires_review"
```

**Degraded-mode behaviour.** A container started with an invalid
`ECDAT_KNOWLEDGE_PATH` reports `status: degraded`, `knowledge_base_version: null`, and
returns **503** on knowledge endpoints — correctly refusing to answer rather than
serving assessments from an unvalidated knowledge base.

**Role-aware migration mappings, served live:**

```
rsa/signature         -> ['ml-dsa', 'slh-dsa']
rsa/key_establishment -> ['ml-kem']
```

**UI verified by screenshot.** The Knowledge Explorer renders all 23 algorithms with
correct classification badges; expanding RSA shows the Shor rationale, standardisation
status, five key-size bands with their notes, and four clickable citations. The sidebar
shows KB 1.0.0 / Risk 1.0.0 persistently.

---

### Stage 1 deliverables

| Scope item | Status |
|---|---|
| Evidence models | Complete — `models/evidence.py` |
| Assessment models | Complete — `models/assessment.py` |
| CBOM models | Complete — `models/cbom.py` (generation is Stage 4) |
| PostgreSQL schema | Complete, applied to a live database |
| SQLAlchemy models | Complete — `database/models.py` |
| Migrations | Complete — Alembic baseline `fb2d24fd1f23` |
| KB loader + schema validation | Complete — strict, fails loudly |
| Version handling | Complete — KB and risk model versioned independently |
| Risk model interface | Complete — plus a working deterministic engine |
| API shell | Complete — health, capabilities, 8 knowledge endpoints |
| Frontend shell | Complete — layout, Overview, functional Knowledge Explorer |
| Docker Compose | Complete — verified end to end |
| Foundational tests | Complete — 206 tests |

### Defects found and fixed during Stage 1

Five, all in my own work, all now regression-tested. Full detail in the entries above:

1. Ambiguous composite aliases (`SHA1withRSA` claimed by both `rsa` and `sha1`) — caught
   by the loader's own duplicate guard.
2. `SHA256withRSA` resolving to `sha256` rather than `rsa`, which would have classified
   RSA signatures as QUANTUM_IMPACT instead of QUANTUM_VULNERABLE.
3. Contextual factors alone scoring ML-KEM at 61/HIGH, contradicting the meaning of the
   score. Fixed with a dataset-declared quantum exposure gate.
4. Key size not influencing the score at all. Fixed with a `key_strength` factor.
5. AES-128 and AES-256 sharing a strength band, so they scored identically.

Defects 3–5 were fixed in the **datasets**, not in Python. The engine gained only the
mechanism to apply a dataset-declared gate, so invariant 7 still holds.

### Carried into Stage 2

1. `tree-sitter-typescript` not yet probed — Python/Java/JS wheels are verified on this
   host, but the JS grammar does not cover `.ts`/`.tsx`.
2. The composite-token resolver is heuristic; unresolvable tokens correctly yield
   `requires_review` rather than a guess.
3. Risk weights and gate multipliers are reasoned judgement, not empirically calibrated.
   Recorded in the `limitations` array of `risk_rules.json` and in `docs/RISK_MODEL.md`.
4. Degraded-mode and PostgreSQL-specific constraint checks were verified manually; they
   are not yet part of the automated suite.
5. No frontend unit tests yet — deferred until data-bearing pages exist in Stage 6.

**Stage 1 is complete. Stage 2 (source-code scanner) has not begun.**

---

## 2026-08-26 — Stage 2 — Source-code scanner

Stage 1 approved. Stage 2 objective: a source-code discovery pipeline for Python, Java,
JavaScript and TypeScript producing raw evidence only.

### First action: verify tree-sitter-typescript rather than assume it

Instruction 1 was explicit about not assuming TypeScript works because JavaScript does.
Tested directly, with the JavaScript grammar as a control:

| Grammar | on `.ts` | on `.tsx` |
|---|---|---|
| `language_typescript` | **clean** — no ERROR/MISSING nodes | — |
| `language_tsx` | — | **clean** |
| `language` (JavaScript, control) | **22 ERROR nodes** | **8 ERROR nodes** |

The assumption would have been wrong. The JavaScript grammar fails on interfaces, type
annotations, enums, generics, access modifiers, `as` assertions, assertion signatures
and `declare module` — findings inside those regions would have been silently lost.
Crypto call sites were then confirmed reachable in both TS and TSX trees.

`tree-sitter-typescript==0.23.2` pinned. Three grammars, three analyzer subclasses;
each finding records which grammar produced it.

**Decided:** `.ts` and `.tsx` both report `language: "typescript"` — a scan request
names a language, not a grammar — with the grammar in `extra.grammar` so a missed
detection remains traceable.

### The composite parser: replacing longest-substring matching

Instruction 3 forbade naive longest-substring matching, which was the Stage 1 defect
(`SHA256withRSA` resolving to SHA-256 because `sha256` is longer than `rsa`).

**Decided:** a grammar-based parser with explicit productions tried most-specific
first, rather than any scoring or length heuristic. Fourteen productions covering JCA,
OpenSSL, OID and JOSE conventions. Length is not a proxy for cryptographic
significance; these tokens have a grammar, and each production says which part fills
which role.

**Decided:** this is *parsing*, not classification, and therefore belongs in the
scanner. It reports "the signing algorithm token is RSA and the digest token is
SHA-256"; it never says RSA is quantum-vulnerable. Verified by an AST-based test that
no scanner module names a classification in code.

### Eleven defects found and fixed during Stage 2

All were in my own Stage 2 work unless noted. Each now has a regression test.

**1 — `SHA256withRSA` resolved to the digest (Stage 1 carry-over, the target defect).**
Fixed by the structural parser. Verified end to end: evidence `algorithm=RSA`,
`hash_algorithm=SHA-256`, `usage=signature`, raw token preserved, resolving to `rsa`,
classified `QUANTUM_VULNERABLE`, scored 90/100 CRITICAL.

**2 — `des-ede3-cbc` reported as DES with mode "EDE3".** Ordered regex alternation
matched `des` before `des-ede3`. DES and Triple DES are different algorithms with
different classifications, so this was a misidentification rather than a cosmetic slip.
Fixed by ordering the alternation longest-first.

**3 — `HS256` reported as a digital signature.** JWS names the field "signature", but
HMAC authenticates with a shared key and provides no non-repudiation. The role feeds
the risk model's `crypto_role` factor (signature 70, mac 45), so this inflated scores.
Now reported as `mac`.

**4 — Duplicate findings from overlapping rules.** `hmac.new(...).digest()` contains
two call expressions; both rules fired correctly and both described one operation,
producing a double count *and* a less complete row beside the complete one. Fixed with
a normalization stage (`reconcile.py`) that merges findings sharing
`(line, algorithm, protocol)`, keeping the most complete and never raising confidence.
Corpus evidence dropped 19 to 17 for Python with no loss of information.

**5 — Java key size orphaned from its algorithm.** `KeyPairGenerator.getInstance("RSA")`
and `g.initialize(2048)` were two disconnected findings: RSA with no key size, plus an
orphan key size with no algorithm the assessment layer cannot interpret. Fixed with
intra-procedural dataflow linking `initialize`/`init` back to the `getInstance` finding.

**5a — and the first fix was too coarse.** Scoping the variable map by name alone meant
two methods both using `generator` with different sizes registered as a conflict, and
the link was abandoned for both. Re-scoped to the enclosing method declaration. A
genuine conflict *within* one scope is still dropped rather than guessed at.

**6 — `signer.sign(privateKey)` reported as a JWT operation.** The JWT rule required
only that `jsonwebtoken` appear somewhere among a file's imports, so a `node:crypto`
signer in the same file matched — a false positive *inside* a genuine crypto file.
Fixed by checking the call receiver against the import table rather than file-level
imports.

**7 — `CryptoJS.MD5(x)` and `CryptoJS.SHA256(x)` missed entirely.** The rule read
`parts[-2]`, correct for `CryptoJS.AES.encrypt` but wrong for a direct digest call.
Both shapes now handled.

**8 — Ed25519 and X25519 key generation missed entirely.** The
`generate_private_key`/`generate` branch returned early when the module prefix did not
map to an algorithm, which made the class-form `X25519PrivateKey.generate()` branch
below it unreachable dead code. Found by a test, not by reading. Fixed by ordering the
class form first. This one is worth dwelling on: the corpus contained both calls and I
had not noticed they produced nothing, because I had not yet written ground-truth
files. It is the clearest argument for `expected.json`.

**9 — Aliased imports silently undetected.** `import { createHash as digest }` and
`const { createHash: mkHash } = require('crypto')` produced no findings. The import
table correctly recorded `digest -> (node:crypto, createHash)`; the rules then matched
the *local* name against the factory table and missed. The mapping existed and was
never consulted. Fixed with `ImportTable.original_name()`. Python wildcard imports
(`from hashlib import *`) had the same class of gap and are now tracked separately.

**10 — A rule could abort a whole file.** The Python sign/verify rule can produce a
finding with padding and hash but no algorithm, protocol or library — which
`CryptoEvidence` correctly rejects — and the `ValidationError` escaped the analyzer
guard, discarding every other finding in the file. Two fixes: the rule now records the
crypto library that gated it (accurate attribution, since that import is why the rule
fired), and evidence conversion is per-finding so a malformed one is recorded and
dropped rather than fatal.

**11 — Filesystem probes outside the error guard.** `is_symlink()` and `is_file()` both
stat the path and sat *before* the `try`, so an OS error there aborted the entire walk.
A repository can change underneath a scan (a file removed between `rglob` and `stat`),
so this is an expected path rather than a rare one. All probes now sit inside one guard.

### Decisions worth recording

| Decision | Rationale |
|---|---|
| Detection / normalization / assessment as three separate modules | Instruction 16. Conflating them is how intelligence leaks into scanner code. Detection is deliberately *overlapping*; normalization resolves the overlap; assessment is the first judgement and happens only in the knowledge layer. |
| `usage` carries the cryptographic **role**; `extra.operation` carries the operation | Instruction 7 asks for sign/verify/keygen/encrypt/decrypt detection. Adding those to `CryptoUsage` would have broken the Stage 1 risk model, whose `crypto_role` factor is keyed on roles. Both survive without distorting either. |
| Composite decomposition fills `algorithm`/`hash_algorithm`; the raw token goes to `extra.raw_algorithm_token` | Instruction 2 requires the composite to remain available. `raw_evidence` also carries the whole call. Nothing is lost, and the structured fields are what the knowledge base can act on. |
| Import tracking gates every rule | The single largest false-positive suppressor. `helper.createHash('sha256')` on an unrelated object is not a finding, structurally rather than by filtering. |
| Comment nodes excluded during traversal | Instruction 8, answered at the traversal level: a rule cannot match a comment because it never sees one. |
| TLS asserts no algorithm | A TLS call site does not reveal the negotiated suite. Consistent with the knowledge base declaring no `implied_algorithms` for TLS. |
| The invariant-7 test walks the AST, not the raw text | A first attempt grepped for classification strings and flagged the *docstring* in `composite.py` that explains the Stage 1 defect. Documentation legitimately discusses classifications; code must not contain them. Docstrings are identified by position, because `ast.get_docstring()` returns a dedented string that no longer equals the raw constant. |

### Verification

**Tests: 447 passed, 1 skipped** (the symlink test skips where the OS disallows
symlink creation).

| Suite | Tests | Stage |
|---|---:|---|
| `test_knowledge_base.py` | 89 | 1 — unchanged |
| `test_risk_engine.py` | 46 | 1 — unchanged |
| `test_models.py` | 28 | 1 — unchanged |
| `test_database.py` | 22 | 1 — unchanged |
| `test_api.py` | 21 | 1 — unchanged |
| `test_composite.py` | 71 | 2 |
| `test_scanner_source.py` | 78 | 2 |
| `test_scanner_libraries.py` | 47 | 2 |
| `test_scanner_base.py` | 42 | 2 |
| `test_corpus_accuracy.py` | 3 | 2 |

Every Stage 1 suite is at its exact original count. Instruction 12 (do not weaken
existing tests) verified by comparing per-suite counts before and after.

**Coverage: 93%**, matching the Stage 1 figure exactly despite roughly 1,500 lines of
new scanner code. Per module: composite 93%, js_rules 95%, java_rules 93%,
python_rules 94%, reconcile 95%, registry 100%, base 90%.

**Lint and types:** ruff clean, mypy clean across 36 source files.

**Corpus accuracy** — 10 files, 121 evidence rows, 66 true positives, 0 false
negatives, 0 false positives, precision 1.000, recall 1.000.

**This figure is not a general accuracy claim.** The corpus is synthetic and was
authored alongside the rules, so it measures whether the scanner does what it was
designed to do — not how it behaves on unanticipated code. It is a regression baseline.
The measurement unit is (file, algorithm) pairs rather than evidence rows, so a
duplicate cannot inflate recall.

**End-to-end pipeline** — 119 evidence rows across all four languages flow into the
Stage 1 assessment pipeline unchanged: 50 QUANTUM_VULNERABLE, 50 QUANTUM_IMPACT, 8
QUANTUM_RESILIENT, 11 UNKNOWN (all correctly `requires_review`). Every assessment
carries both versions.

**Real-repository demonstration** (approved secondary target, read-only, did not
influence any rule): a real TypeScript codebase, 9 files including `jwt.ts` and
`auth.ts`, produced **zero findings**. Verified correct by reading the source — it uses
`jwt-decode`, a decode-only library that base64-decodes a payload and performs no
cryptographic operation. A scanner matching on "jwt" or "decode" would have
false-positived here. Whether JWT *consumption* without verification belongs in a CBOM
is a genuine open question, recorded in SCANNER_RULES.md section 14.

### Open items carried forward

1. Dataflow is intra-procedural only; a key size set in another method reports `unknown`.
2. No cross-file analysis — a crypto wrapper module is detected at the wrapper, not at
   each caller.
3. No rule targets a specific PQC library API, because no dominant binding exists. PQC
   surfaces via composite tokens and, from Stage 3, dependency manifests.
4. The composite parser covers four naming conventions; anything outside them reports
   `unparsed`, which yields `requires_review`.
5. `DESede` and `3DES` can both appear as observed tokens for one algorithm. Both
   resolve to the same knowledge base entry, so the assessment is unaffected.
6. Confidence values are reasoned judgement, not calibrated against measured error rates.
7. `SHA1PRNG` and similar RNG algorithm names do not resolve in the knowledge base, so
   `SecureRandom` findings currently require human review.

**Stage 2 is complete. Stage 3 has not begun.**

---

## 2026-08-26 — Stage 2 — Adversarial review, and eight further defects

After Stage 2 was otherwise complete, I ran a multi-agent adversarial review over the
~1,500 lines of new scanner code: four independent reviewers on distinct dimensions
(composite parsing, fabrication/mis-attribution, false positives and negatives,
robustness on untrusted input), each finding then handed to a separate agent whose
brief was to *refute* it by running the code.

**Result: 24 candidate findings, 12 confirmed and reproduced.** Eight were distinct
real defects. I reproduced every one myself before fixing it, rather than taking a
report at face value.

Two of the review's verify agents hit a session limit and did not complete, so a
portion of the false-positive and robustness dimensions is unverified. That is recorded
as an open item rather than treated as a clean result.

### The uncomfortable finding

**Three of the eight defects were the same class as the Stage 1 defect that Stage 2 was
built to eliminate**: the composite parser picking the wrong half of a token, or
inventing a field. Having written a grammar-based parser specifically to prevent that,
I had introduced fresh instances of it in productions I had not thought to test. The
lesson is not that the grammar approach was wrong — it is that token grammars need
exhaustive adversarial testing, not testing by example.

### Defects 12–14: fabricated algorithms from non-cryptographic code

**12 — JS receiver check was dead code.** `_has_node_crypto` short-circuited on
`imports.has_module("node:crypto")` *before* examining the receiver, so in any file
importing crypto, `logger.createHash('user-label')` became a 0.95-confidence finding
with `algorithm='user-label'`. This directly contradicted what I had written in
`SCANNER_RULES.md` §6 — that requiring the import "removes that whole false-positive
class structurally". It did not; the check below the short-circuit never ran.

Worse, **my false-positive corpus could not have caught it**: `false_positives.js`
never imported node:crypto, so the gate was never exercised. The corpus now imports it
for genuine use in the same file, and adds a `logger` object exposing `createHash` and
`createHmac`. The doc claim is corrected.

**13 — Java factory resolved by simple name only.** `factory = obj.split(".")[-1]`
meant any class whose simple name matched a JCA factory was treated as JCA. A user
class named `Signature`, or an import of `com.example.audit.Signature`, had its string
argument written into `algorithm` at full confidence. Now resolved through the import
table: fully-qualified names are checked against JCA package prefixes, imported simple
names against where the import points, and an unimported simple name is rejected —
since JCA classes always require an import, so an unimported `Signature` is a
same-package user class. The Java corpus gained an `AuditSignature.getInstance()`
control.

**14 — Python cipher mode never captured.** `_CIPHER_MODES` was defined and consulted
nowhere. `Cipher(algorithms.AES(key), modes.ECB())` reported plain AES with `mode=None`,
while Java and JS both captured the mode — so evidence was inconsistent across
languages, and ECB, the classic weak-mode finding, was dropped despite being stated
literally in the source.

### Defects 15–19: the composite parser, again

**15 — Reversed signature spelling took the digest as the algorithm.** BouncyCastle
registers `ECDSAWITHSHA1` and `DSAWITHSHA1`. The regex is order-blind and my guard
validated only the *right* half, so `_looks_like_primitive("SHA1")` returned True and
the parser emitted `algorithm="SHA1", hash_algorithm="ECDSA"` — asserting that ECDSA is
a hash function, and classifying an ECDSA signature as QUANTUM_IMPACT rather than
QUANTUM_VULNERABLE. This is the Stage 1 defect verbatim, in a spelling I had not
considered. Fixed by classifying both halves by shape (`_is_digest_token`) and flipping
when the signer is on the left. When *both* halves look like digests the parser now
declines rather than guessing.

**16 — Any token containing "/" was forced into the cipher-transformation
production.** `SHA256withRSA/PSS` (a BouncyCastle signature) yielded
`algorithm="SHA256withRSA"` undecomposed with `mode="PSS"` — a signature encoding
recorded as a cipher mode. Now the head is parsed first, and a signature head takes the
signature production with the suffix as its encoding.

**17 — `SHA-512/256` truncated and a mode invented.** It is a single NIST digest, but
the transformation rule split it into `algorithm="SHA-512"` and `mode="256"`. Both
wrong, and the second fabricated. Now matched by a dedicated `digest_truncated`
production before the transformation rule.

**18 — `HmacSHA512/224` split at the slash.** Same cause; a MAC over a truncated
digest. Now re-parsed as a keyed construction with the full digest spelling.

**19 — `Poly1305` split into `algorithm="Poly"` + fabricated `hash_algorithm="1305"`.**
`Poly` was listed as a MAC constructor prefix. Poly1305 is a whole primitive name, not
a construction wrapping a digest. The MAC regex now requires a digest-family tail, and
Poly1305 has its own production.

### Method note

`str.replace()` silently no-ops when its pattern does not match. A batch of these
fixes reported success while changing nothing, because an earlier `ruff --fix` had
reformatted the target regions. I only noticed because I re-ran the verification script
and saw the defects still reproducing. Subsequent edits used a tool that fails loudly
on a non-match. **Verifying that an edit landed is not the same as trusting the script
that made it.**

### Verification after the fixes

**Tests: 477 passed, 1 skipped** (up from 460).

| Suite | Tests | Stage |
|---|---:|---|
| `test_knowledge_base.py` | 89 | 1 — unchanged |
| `test_composite.py` | 88 | 2 |
| `test_scanner_source.py` | 78 | 2 |
| `test_scanner_libraries.py` | 59 | 2 |
| `test_risk_engine.py` | 46 | 1 — unchanged |
| `test_scanner_base.py` | 42 | 2 |
| `test_models.py` | 28 | 1 — unchanged |
| `test_database.py` | 22 | 1 — unchanged |
| `test_api.py` | 22 | 1 — one test added for the new `source_languages` field |
| `test_corpus_accuracy.py` | 3 | 2 |

**Coverage: 94%** (up from 93%). Ruff clean, mypy clean.

**Corpus accuracy after adding the harder forms:** 10 files, 126 evidence rows, 68 true
positives, 0 false negatives, 0 false positives. The corpus now contains the reversed
BouncyCastle spellings, the encoded signature form, `SHA-512/256`, `Poly1305`, a
`logger.createHash` decoy in a file that genuinely imports node:crypto, and a Java
class whose simple name collides with a JCA factory.

The same caveat stands: the corpus is synthetic and authored alongside the rules. Its
value went up because the adversarial review supplied cases I would not have written
myself — which is the strongest argument in this log for having run it.

### Open items added

1. Two verify agents (false-positive and robustness dimensions) hit a session limit,
   so part of those dimensions is unverified. Worth re-running.
2. The composite parser now has 18 productions. Their interaction order is
   load-bearing and every reordering risks a regression of the class seen four times
   here; the 88 composite tests are the guard.
3. `_looks_like_primitive` remains a shape heuristic. It is now backed by
   `_is_digest_token` for the reversed case, but a provider spelling outside both
   heuristics would still report `unparsed` — the safe outcome, and a gap.

---

## Stage 3 — Adversarial review checkpoint

Stage 3 was fully green (733 tests, 94% coverage) before this review. Every defect below
was found after that point. Full detail, including the ten confirmed-but-unfixed defects
and the sequence to resume, is in [STAGE_3_REVIEW.md](STAGE_3_REVIEW.md).

**Method:** 25 targeted hostile-input probes, plus a four-dimension adversarial workflow
(fabrication, false-positives, robustness, provenance) with independent refutation-prompted
verification. 15 candidates verified: 12 confirmed, 1 refuted, 2 verifiers session-limited.

**Defects 10-16 fixed at this checkpoint:**

10. A 10,000-character package name exceeded the evidence model's field bound and the
    `ValidationError` aborted the entire scan, discarding every other manifest's findings.
    Both new scanners lacked the per-finding guard the source scanner got in Stage 2.
11. **CRITICAL** — firmware's `_OFFSET_BUCKET = 0x100` merged findings up to 256 bytes
    apart, and field-filling then attached a `prime256v1` curve to an `ecdsa-with-SHA256`
    OID 128 bytes away. Fabricated cryptographic evidence. Identity now keys on the exact
    offset.
12. `extra.setdefault` transferred per-detection metadata between merged findings: a 0.90
    constant-table row carried a 0.35 string tier's review reason; a pinned
    `cryptography==41.0.0` carried another declaration's `ssh` extra and win32 marker; a
    compile-scope dependency was reported optional. `reconcile()` now takes a
    `non_transferable` set that each scanner declares for its own keys.
13. Maven identity keyed on artifactId, so `com.acme.notcrypto:bcprov-jdk18on` collapsed
    into `org.bouncycastle:bcprov-jdk18on` and vanished from the inventory entirely.
14. `_normalise` reduced Maven coordinates to the artifactId before lookup, so any package
    named `bcprov-jdk18on` resolved to Bouncy Castle with its full capability list. The
    "full coordinate also tried" path the docstring described was dead code.
15. Duplicate declarations were silently discarded rather than surfaced, contrary to the
    identity function's stated intent.
16. Mock firmware findings set `offset` but not `offset_decimal`, so all bucketed to -1 and
    same-algorithm entries in one file collapsed. 4 entries produced 2 rows.

**Three tests rewritten.** All three were written in Stage 3 and asserted the defective
behaviour — the suite was green because it checked for the wrong thing. This is the
opposite of weakening tests to make code pass: the code was wrong and the assertions were
corrected. Each rewritten test states in its docstring what it used to assert and why that
was a defect. Nine regression tests added alongside.

**Ten confirmed defects remain unfixed**, tabulated in STAGE_3_REVIEW.md §4. Two are
missed detections and should be fixed first: hash-pinned and direct-URL requirements are
silently dropped (0 findings from 3 real crypto dependencies), and firmware images under
`build/`, `dist/`, `out/` and `target/` are skipped by an exclusion list written for source
code.

**State at checkpoint:** 750 tests passing, 1 skipped, exit 0. ruff clean, mypy clean
(49 source files), 94% coverage. Stage 2 snapshot gate IDENTICAL — 126 evidence rows match
field for field, so none of these fixes changed source-scanner behaviour.

**Verification debt:** Stage 2's two session-limited agents, plus `review:robustness` and
`verify:falsepos` session-limited in this review, plus defects 17-26 confirmed and unfixed.
