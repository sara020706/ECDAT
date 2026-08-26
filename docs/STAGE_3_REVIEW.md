# Stage 3 Adversarial Review — Findings, Fixes, and Remaining Work

**Status at this checkpoint:** clean. 750 tests passing, 1 skipped, exit 0. ruff clean,
mypy clean (49 source files), 94% coverage. Stage 2 snapshot gate **IDENTICAL** — 126
evidence rows match field for field.

This document records the adversarial review of Stage 3, what it found, what has been
fixed, and what has not. It exists so the next session can resume without re-deriving any
of it.

---

## 1. Why this review happened

Stage 3 was functionally complete and fully green (733 tests, 94% coverage) before this
review began. Every defect below was found *after* that point, in code that passed its own
test suite. Two of the three tests that had to be rewritten were tests **I wrote in Stage
3 that asserted the defective behaviour** — the suite was green because it was checking
for the wrong thing.

That is the reusable lesson: a green suite over self-authored tests is not evidence of
correctness. It is evidence of internal consistency.

## 2. Method

Two independent passes, run against the real scanners and the real knowledge base:

1. **Targeted probes** (`backend/tests/probe_stage3.py`, 25 checks) — hostile and edge-case
   inputs: 5000-package manifests, 300-deep lockfiles, XXE, billion-laughs, 10k-character
   package names, pathological Intel HEX, control bytes, UTF-16, empty images.
2. **Four-dimension adversarial workflow** — fabrication, false-positives, robustness,
   provenance. Each candidate finding was then independently verified by an agent
   prompted to *refute* it. 15 candidates reached verification; **12 confirmed, 1
   refuted, 2 verifiers hit the session limit.**

The refuted one is worth recording because the refutation was correct: a claim that
`group_by_mechanism` should key resolved dependencies by library name was refuted on the
grounds that it is a uniform most-specific-key cascade applied identically to source rows,
and that an existing test asserts the current behaviour deliberately. No change made.

## 3. Defects fixed at this checkpoint

Numbering continues Stage 3's defect log (1–9 are in `PROCESS_LOG.md`).

### 10. A hostile manifest or image aborted the entire scan — *found by probe*

A 10,000-character package name produced a `locator` and `library` past the evidence
model's 256-character bound. The `ValidationError` escaped `scan()` and destroyed the whole
run — every other manifest's findings lost with it. The source scanner had a per-finding
guard from Stage 2; neither new scanner did.

**Fix:** `_bounded()` truncation of untrusted strings in both scanners, plus per-finding
evidence conversion with the failure recorded in `outcome.errors` rather than propagated.
**Regression tests:** 7 (5 dependency, 2 firmware).

### 11. Firmware merge fabricated a curve — *CRITICAL, review, confirmed*

`_OFFSET_BUCKET = 0x100` grouped findings up to 256 bytes apart as "the same fact", and
`MERGEABLE_FIELDS` then filled the survivor's empty fields from its neighbours. An
`ecdsa-with-SHA256` OID at 0x20 and a `prime256v1` OID at 0xa0 — two different DER objects
— merged, and the merged row asserted `curve = P-256` at an offset where no curve OID
exists.

This is precisely the fabrication class the architecture exists to prevent.

**Fix:** `_identity` keys on the **exact** offset. Two rules matching the same bytes still
merge; different offsets are different observations, because that is what an offset means.
Findings with no offset (mock evidence) fall back to the locator.

**Verified after fix:** the 0x20 row reports `curve=None, hash=SHA-256`; the 0xa0 row
reports `curve=P-256, hash=None`. Two honest findings.

### 12. Per-detection metadata transferred between merged findings — *review, confirmed*

`survivor.extra.setdefault(key, value)` filled in every key the survivor merely lacked,
including keys describing *how a different finding was detected*. Observed:

- A 0.90 constant-table AES row carrying `review_reason: "detection tier 'string' at
  confidence 0.35 …"` — self-contradictory, and it inflated the CBOM's review-required
  count against a finding that did not need review.
- A pinned `cryptography==41.0.0` carrying `extras: ssh` and `environment_marker:
  sys_platform == "win32"` from a second, unrelated declaration.
- A compile-scope Bouncy Castle dependency reported as `optional: true`, inherited from an
  unrelated `com.acme` dependency.

**Fix:** `reconcile()` takes a `non_transferable` parameter; each scanner declares which of
its own `extra` keys are per-detection. The generic module stays generic — `offset` means
something to firmware and nothing to dependency, so the algorithm cannot know the list.
`requires_review` is the one flag that still travels (a warning should be conservative),
but the *reason* is restated in the survivor's own terms so it can never quote a confidence
or tier belonging to another finding.

### 13. Maven identity keyed on artifactId, dropping declared dependencies — *review, confirmed*

`org.bouncycastle:bcprov-jdk18on:1.77` and `com.acme.notcrypto:bcprov-jdk18on:0.0.1`
collapsed to one row. The second **vanished entirely** — no locator, nothing recording it
existed. artifactId collisions across groups are real (`jcip-annotations`, `servlet-api`,
shaded forks), and a CBOM that drops a declared library reads as clean.

**Fix:** identity includes version, manifest section, and Maven coordinate. Two
coordinates sharing an artifactId are two findings.

### 14. An unrelated groupId resolved to Bouncy Castle — *review, confirmed*

`PackageMapper._normalise` reduced Maven coordinates to the artifactId before lookup, so
`com.totally.unrelated:bcprov-jdk18on` resolved to `java-bouncycastle` with
`crypto_relevance: provides_crypto` and Bouncy Castle's full capability list. The
docstring claimed "the full coordinate also tried" — it was never passed to the lookup at
all, so that path was dead code.

**Fix:** `resolve()` takes the coordinate and tries it first. It also *rejects*: when the
KB records a `group:artifact` coordinate for this artifact under a different group, the
match is refused and the package is reported `unknown` + review. Derived entirely from KB
data — no crypto knowledge added to scanner code.

Both legitimate cases still resolve: the real `org.bouncycastle` coordinate, and a bare
artifactId the KB lists with no group to contradict.

### 15. Duplicate declarations silently discarded — *review, confirmed*

`_identity` keyed on `(file, package)`, intending to surface a duplicate declaration as
one finding carrying both constraints. It did not: the merge kept one version and dropped
the other. `jsonwebtoken` in both `dependencies` and `devDependencies` lost one; two
`cryptography` constraints lost one; two lockfile versions lost one.

**Fix:** covered by the identity change in defect 13.

### 16. Mock firmware entries collapsed by algorithm — *review, confirmed*

Mock findings set `offset` (a string) but never `offset_decimal`, so every one bucketed to
`-1`. Four mock entries became two; three AES observations at 0x1000/0x9000/0xF000 became
one. **Fix:** covered by the locator fallback in defect 11. Verified: 4 entries → 4 rows.

## 4. Confirmed defects NOT yet fixed

These are real, reproduced, and outstanding. Ordered by severity.

| # | Severity | Defect | Location |
|---|---|---|---|
| 17 | HIGH | Hash-pinned and PEP 508 direct-URL requirements silently dropped. `cryptography==42.0.5 --hash=…`, `paramiko @ https://…`, `pycryptodome==3.20.0 --hash=…` → **0 findings from 3 real crypto dependencies.** | `dependency/pypi.py:102` |
| 18 | HIGH | Firmware images under `build/`, `dist/`, `out/`, `target/` silently skipped. The base scanner's exclusion list is right for source code and wrong for firmware — those directories are exactly where images land. Verified: 3 images, only the one outside a build directory scanned. | `scanner/base.py:167` |
| 19 | MEDIUM | UTF-16LE firmware strings never matched; `extract_utf16_strings` is dead code. | `firmware/__init__.py:184` |
| 20 | MEDIUM | Intel HEX provenance (architecture, entropy, version string) computed from the **undecoded ASCII text** rather than the decoded payload. | `firmware/__init__.py:162` |
| 21 | MEDIUM | The entropy/compression coverage note is emitted only when there are findings — so never for a compressed or encrypted image, which is exactly when a reviewer needs it. | `firmware/__init__.py:210` |
| 22 | MEDIUM | Cross-source corroboration is computed by `corroboration_index()`, logged at debug, then discarded. It never reaches the CBOM document; `CBOMEntry` has no field for it. | `cbom/builder.py:108` |
| 23 | MEDIUM | `merged_evidence_ids` are attributed by locator, so a sibling entry at the same locator claims absorbed ids it never absorbed. Reproduces on real scanner output: `hashlib.md5(hashlib.sha1(x).digest())` yields two rows at one locator. | `cbom/normalize.py:185` |
| 24 | MEDIUM | CBOM entry ordering is input-order dependent when locator and rule_id tie, so two CBOMs over the same evidence are not byte-diffable. `_entry_sort_key`'s own docstring asserts the opposite. The existing determinism test cannot catch it — its four rows all have distinct locators. | `cbom/builder.py:247` |
| 25 | LOW | `poetry.lock` hardcodes `is_direct=False`, contradicting its docstring and mislabelling direct crypto dependencies as transitive. Reproduces on the shipped corpus. | `dependency/pypi.py:263` |
| 26 | LOW | The signature match cap (`MAX_MATCHES_PER_SIGNATURE = 12`) truncates silently while documenting the opposite. A silent cap reads as complete coverage. | `firmware/signatures.py:21` |

Defects 17 and 18 are **missed detections** — the most consequential kind here, because a
scanner that misses evidence produces a CBOM that reads as clean. They should be fixed
first.

## 5. Tests rewritten, and why that is not test-weakening

Three tests failed after the fixes. All three were mine, from Stage 3, and all three
asserted behaviour the review proved defective:

| Test | Asserted | Why it was wrong |
|---|---|---|
| `test_firmware_identity_buckets_offsets` | offsets within 0x100 share an identity | this is the mechanism that fabricated the curve |
| `test_duplicate_declaration_reconciles` | two declarations reconcile to one finding | they did, by discarding one declaration and leaking the other's attributes |
| `test_nearby_patterns_for_one_algorithm_merge` | a forward and inverse S-box merge to one AES finding | that reading belongs to the correlation layer; in the evidence layer it made one row stand for bytes it did not cover |

The standing rule is *do not weaken a test to make code pass*. This is the opposite case: the
code was wrong, the tests encoded the wrong behaviour, and the assertions were corrected to
the behaviour the architecture requires. Each rewritten test carries a docstring stating
what it used to assert and why that was a defect, so the history is not lost. Nine
regression tests were added alongside them.

On the third: a forward and inverse S-box in one table genuinely *is* one AES
implementation — but that is an interpretation, and interpretations belong in
`app.cbom.normalize`, not in the evidence rows. Evidence records what was observed where.

## 6. Sequence to resume

1. Fix defects 17 and 18 (missed detections) with regression tests.
2. Fix 19–21 (firmware fidelity).
3. Fix 22–24 (CBOM provenance and determinism). 22 needs a decision: adding a
   corroboration field to `CBOMEntry` touches a Stage 1 model, so it may belong in Stage 4
   rather than here.
4. Fix 25–26 (documentation-contradicting behaviour).
5. Re-run: full suite, snapshot gate, ruff, mypy, and `backend/tests/probe_stage3.py`.
6. Re-run the adversarial review over the changed modules — including the two dimensions
   whose verifiers hit the session limit (`review:robustness`, `verify:falsepos`).
7. Then deliver the Stage 3 completion report in the 17-item format.

## 7. Verification debt

Carried forward and still open:

- Stage 2: two verification agents reached session limits.
- Stage 3: `review:robustness` and `verify:falsepos` reached session limits in this review.
  The robustness dimension is partly covered by the 25 probes, which are independent of the
  workflow; false-positive coverage is the thinner of the two.
- Defects 17–26 are confirmed but unfixed.

No claim is made here of complete cryptographic discovery, 100% detection, guaranteed
quantum security, guaranteed migration correctness, or production readiness.

## 8. Artefacts

- `backend/tests/snapshots/stage2_corpus.json` — the Stage 2 regression gate, sha256
  `8a21670467f428bc8e555f504bfed24b40f39a64b21391f7b1b551acec4d2933`. **A failure here is a
  defect to investigate, never a snapshot to regenerate.**
- `backend/tests/probe_stage3.py` — 25 adversarial probes. Worth promoting into the permanent
  suite.
- Workflow journal: `subagents/workflows/wf_ce0e73de-808/journal.jsonl` — one result line
  per agent, with each verifier's full reasoning.
