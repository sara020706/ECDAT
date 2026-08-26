# ECDAT — Scanner Rules

**Source-code scanner: implemented and verified (Stage 2).**
Dependency, firmware and hardware scanners: Stage 3.
Last updated: 2026-08-26

---

## 1. Detection, normalization, assessment

Three distinct stages. Conflating them is how cryptographic intelligence leaks into
scanner code, so they are kept in separate modules with separate responsibilities.

| Stage | Question | Where | Output |
|---|---|---|---|
| **Detection** | "What did this call site say?" | `source/*_rules.py` | `Finding` (raw, may overlap) |
| **Normalization** | "Which observations are the same fact?" | `source/reconcile.py`, `composite.py` | `CryptoEvidence` (deduplicated, structured) |
| **Assessment** | "What does it mean and how serious is it?" | `app/knowledge`, `app/risk` | `CryptoAssessment` |

**Detection** is deliberately overlapping. Two rules may match the same construct from
different angles, which catches more than either alone.

**Normalization** does two jobs: merging overlapping findings that describe one fact,
and decomposing composite algorithm tokens into structural roles. Neither judges.

**Assessment** is where the first cryptographic *judgement* is made, and it happens
entirely from the versioned knowledge base — never in scanner code.

The boundary is enforced by test:
`test_scanner_source.py::TestNoIntelligenceInScanner` parses every scanner module and
fails if any string literal, identifier or import names a quantum classification or
risk level. Docstrings are exempt (they explain *why* a rule exists), which is why the
check walks the AST rather than searching text.

---

## 2. Pipeline

```text
Repository
    │
    ├─ language detection      languages.py       extension → language, binary reject
    │
    ├─ parser / AST            tree-sitter        one grammar per language
    │
    ├─ crypto evidence rules   *_rules.py         call expressions + imports only
    │
    ├─ normalization           reconcile.py       merge overlaps
    │                          composite.py       decompose composite tokens
    │
    └─ normalized evidence     CryptoEvidence  ──→  Stage 1 knowledge/assessment pipeline
```

---

## 3. Language and grammar coverage

| Language | Extensions | Grammar | Version |
|---|---|---|---|
| Python | `.py` `.pyi` | `tree-sitter-python` | 0.25.0 |
| Java | `.java` | `tree-sitter-java` | 0.23.5 |
| JavaScript | `.js` `.mjs` `.cjs` `.jsx` | `tree-sitter-javascript` | 0.25.0 |
| TypeScript | `.ts` `.mts` `.cts` | `tree-sitter-typescript` (`language_typescript`) | 0.23.2 |
| TSX | `.tsx` | `tree-sitter-typescript` (`language_tsx`) | 0.23.2 |

### 3.1 TypeScript needs its own grammars — verified, not assumed

The Stage 2 brief was explicit about not assuming TypeScript works because JavaScript
does. It was tested directly, and the assumption would have been wrong:

| Grammar | on a representative `.ts` file | on `.tsx` |
|---|---|---|
| TypeScript | **clean** — no ERROR or MISSING nodes | — |
| TSX | — | **clean** |
| JavaScript *(control)* | **22 ERROR nodes** | **8 ERROR nodes** |

The JavaScript grammar fails on interfaces, type annotations, enums, generics, access
modifiers, `as` assertions, assertion signatures and `declare module`. Findings inside
those regions would have been silently lost.

`.ts` and `.tsx` both report `language: "typescript"` — a scan request names a
language, not a grammar — but each finding records which grammar produced it in
`extra.grammar`, so a missed detection can be traced to the right parser.

`.d.ts` declaration files are skipped: they carry types only, so scanning them produces
noise rather than findings.

---

## 4. What a finding records

Per instruction 6 and 7, and the brief's §16:

```json
{
  "source_type": "source_code",
  "language": "java",
  "file_path": "src/main/java/auth/TokenSigner.java",
  "line": 42,
  "locator": "src/main/java/auth/TokenSigner.java:42",
  "algorithm": "RSA",
  "hash_algorithm": "SHA-256",
  "key_size": null,
  "curve": null,
  "mode": null,
  "usage": "signature",
  "library": "java.security",
  "protocol": null,
  "detection_method": "ast",
  "raw_evidence": "Signature.getInstance(\"SHA256withRSA\")",
  "confidence": 0.95,
  "rule_id": "JAVA-AST-SIGNATURE-001",
  "extra": {
    "raw_algorithm_token": "SHA256withRSA",
    "composite_grammar": "jca_signature",
    "jca_factory": "Signature",
    "column": 23,
    "end_line": 42,
    "grammar": "JavaAnalyzer"
  }
}
```

Three points worth drawing out:

1. **`algorithm` is RSA, and the composite token is preserved.** The structurally
   extracted primary algorithm goes in `algorithm`; the token exactly as written stays
   in `extra.raw_algorithm_token`, and the full call in `raw_evidence`. Nothing is lost.
2. **`key_size` is `null`.** The call site does not state it. See §7.
3. **No classification, no risk, no recommendation.** `CryptoEvidence` has no field for
   them, so their absence is structural rather than a matter of discipline.

### 4.1 Source locations

`file_path` is repository-relative (an absolute path would leak the host filesystem
layout into stored evidence). `line` is one-based. `extra.column` and `extra.end_line`
carry the precise span. `raw_evidence` is the source text of the matched node,
whitespace-collapsed and bounded to 240 characters so a minified line stays readable.

### 4.2 Usage versus operation

`usage` is the cryptographic **role** — signature, key establishment, encryption,
hashing, KDF, MAC, certificate, random. The role drives migration recommendations, so
it must match the risk model's `crypto_role` factor vocabulary.

The specific **operation** — sign, verify, encrypt, decrypt, key generation, key
agreement — is recorded in `extra.operation`. Signing and verifying share the signature
*role* while remaining distinguishable, which satisfies instruction 7 without distorting
the Stage 1 risk model.

Protocol context (JWT, TLS) is recorded in `protocol`.

---

## 5. Composite algorithm tokens

This is the heart of Stage 2, and the direct fix for the Stage 1 defect.

### 5.1 The defect being prevented

Stage 1 resolved composites by finding the longest known alias inside the token. That
resolved `SHA256withRSA` to **SHA-256**, because `sha256` (6 characters) is longer than
`rsa` (3). An RSA signature would have been classified `QUANTUM_IMPACT` instead of
`QUANTUM_VULNERABLE` — a silent under-report of exactly the finding ECDAT exists to
surface. In Java, where the JCA selects algorithms by string, that would have affected
essentially every RSA signature in a codebase.

**Length is not a proxy for cryptographic significance.** These tokens have a grammar,
and each production says which part fills which role.

### 5.2 Grammars parsed

| Grammar | Example | → algorithm | → hash | → other |
|---|---|---|---|---|
| `jca_signature` | `SHA256withRSAandMGF1` | RSA | SHA-256 | mgf=MGF1, padding=PSS |
| `oid_signature` | `sha256WithRSAEncryption` | RSA | SHA-256 | |
| `openssl_signature` | `RSA-SHA256` | RSA | SHA-256 | |
| `ecdsa_with_digest` | `ecdsa-with-SHA256` | ECDSA | SHA-256 | |
| `jca_transformation` | `AES/GCM/NoPadding` | AES | | mode=GCM, padding=NoPadding |
| `jca_mac` | `HmacSHA256` | HMAC | SHA-256 | usage=mac |
| `jca_kdf` | `PBKDF2WithHmacSHA256` | PBKDF2 | SHA-256 | usage=kdf |
| `openssl_cipher` | `aes-256-gcm` | AES | | key_size=256, mode=GCM |
| `openssl_aead` | `chacha20-poly1305` | ChaCha20 | | mode=Poly1305 |
| `jose_jws_alg` | `RS256` / `ES256` / `HS256` | RSA / ECDSA / HMAC | SHA-256 | curve, padding |
| `jose_jwe_alg` | `A256GCM` / `RSA-OAEP-256` | AES / RSA | | key_size, mode |
| `jose_jwe_composite` | `ECDH-ES+A128KW` | ECDH | | usage=key_establishment |
| `cipher_with_keysize` | `AES-256` | AES | | key_size=256 |
| `digest` | `sha3_256` | SHA3-256 | | usage=hashing |
| `jca_signature_encoded` | `SHA256withRSA/PSS` | RSA | SHA-256 | padding=PSS |
| `digest_truncated` | `SHA-512/256` | SHA-512/256 | | usage=hashing |
| `poly1305` | `Poly1305-AES` | Poly1305 | | usage=mac |
| `unparsed` | `Wobblecrypt` | *(raw token)* | | flagged unparsed |

### 5.3 Ordering matters

Productions are tried most-specific first, because several forms overlap:

- **Keyed constructions before the `with` split.** `PBKDF2WithHmacSHA256` contains
  "With", but the outer KDF is the informative answer: "this is PBKDF2" tells a reviewer
  more than "this uses HMAC".
- **KDF/MAC/OpenSSL forms before the generic JCA split**, for the same reason.
- **Longest regex alternation first.** `des-ede3` must be tried before `des`, or Triple
  DES is reported as DES with mode "EDE3". They are different algorithms with different
  classifications, so that is a misidentification rather than a cosmetic slip.

### 5.4 Order and shape, not position

The `<digest>with<signer>` regex is **order-blind**, and some providers register the
reverse spelling — BouncyCastle has `ECDSAWITHSHA1` and `DSAWITHSHA1`. Taking the
right-hand half unconditionally emitted `algorithm="SHA1", hash_algorithm="ECDSA"`,
asserting that ECDSA is a hash function and classifying an ECDSA signature as
QUANTUM_IMPACT instead of QUANTUM_VULNERABLE. That is the Stage 1 defect verbatim, in a
spelling not originally considered.

So both halves are classified **by shape** (`_is_digest_token`, which recognises the
SHA/SHA3/SHAKE/MD/RIPEMD families) before either is trusted:

| Left | Right | Result |
|---|---|---|
| digest | non-digest | Normal order: right half is the signer |
| non-digest | digest | Reversed spelling: **left** half is the signer, noted in the finding |
| digest | digest | **Declines.** Neither half can be identified as the signer, and picking one would be a guess |
| non-digest | non-digest | Falls through to the shape guard for English identifiers |

Similarly, a bare `"/" in token` test is not sufficient to identify a cipher
transformation. Three token classes contain a slash without being transformations:
`SHA256withRSA/PSS` (a signature plus its encoding), `SHA-512/256` (one NIST digest),
and `HmacSHA512/224` (a MAC over a truncated digest). Each is matched before the
transformation production, because forcing them into it truncated the algorithm and
recorded a fabricated mode.

### 5.5 Rules that are load-bearing

- **The signing algorithm is the primary algorithm**, never the digest.
- **The construction is the algorithm**, never the inner digest. HMAC-SHA1 is not broken
  by the SHA-1 collision attacks, because HMAC does not rely on collision resistance
  alone; reporting SHA-1 would misstate the security properties.
- **`HS256` is a MAC, not a signature.** JWS names the field "signature", but HMAC
  authenticates with a shared key and provides no non-repudiation. The role feeds risk
  scoring, so overstating it would inflate the score.
- **An ordinary identifier containing "with" must not split.** `connectWithRetry`,
  `dealWithIt`, `runWithTimeout` are all rejected by a shape guard on the candidate
  algorithm half.
- **A whole primitive name is not a construction.** `Poly1305` was split into
  `algorithm="Poly"` plus a fabricated `hash_algorithm="1305"` because `Poly` was
  treated as a MAC constructor prefix. The MAC production now requires a
  digest-family tail.
- **Unparsed is a legitimate outcome.** The raw token still becomes evidence and the
  knowledge base gets its chance to resolve it. Guessing would be worse than declining.

---

## 6. Detection rules by language

Rule ids follow `<LANG>-<METHOD>-<SUBJECT>-<NNN>` and are recorded on every finding, so
a noisy rule is identifiable from the findings alone.

### Python — `python_rules.py`

| Rule | Matches |
|---|---|
| `PY-AST-HASHLIB-DIGEST-001` | `hashlib.md5/sha1/sha256/sha384/sha512/sha3_*/shake_*/blake2*` |
| `PY-AST-HASHLIB-NEW-001` | `hashlib.new("sha3_256")` |
| `PY-AST-HMAC-001` | `hmac.new(..., digestmod=hashlib.sha256)` — recovers the inner digest |
| `PY-AST-ASYM-KEYGEN-001` | `rsa/ec/dsa/dh.generate_private_key(...)` |
| `PY-AST-ASYM-KEYGEN-002` | `Ed25519PrivateKey.generate()`, `X25519PrivateKey.generate()` |
| `PY-AST-ASYM-TYPE-001` | key type constructions (`RSAPublicNumbers(...)`) |
| `PY-AST-ECDH-001` / `-EXCHANGE-001` | `ec.ECDH()`, `private_key.exchange(...)` |
| `PY-AST-SYMMETRIC-001` | `algorithms.AES/TripleDES/ARC4`, `AESGCM`, `ChaCha20Poly1305` |
| `PY-AST-SIG-SIGN-001` / `-VERIFY-001` | `.sign()` / `.verify()` with padding or hash stated |
| `PY-AST-JWT-ENCODE-001` / `-DECODE-001` | `jwt.encode/decode(..., algorithm=...)` |
| `PY-AST-TLS-CONTEXT-001` | `ssl.SSLContext`, `ssl.create_default_context`, `wrap_socket` |
| `PY-AST-KDF-001` / `-PBKDF2-001` | `PBKDF2HMAC`, `Scrypt`, `HKDF`, `hashlib.pbkdf2_hmac` |

### Java — `java_rules.py`

JCA factories map to roles because the *factory* is a strong structural signal:
`Signature.getInstance` is a signature regardless of the string it receives.

| Rule | Factory / construct |
|---|---|
| `JAVA-AST-SIGNATURE-001` | `Signature.getInstance` |
| `JAVA-AST-CIPHER-001` | `Cipher.getInstance` |
| `JAVA-AST-DIGEST-001` | `MessageDigest.getInstance` |
| `JAVA-AST-MAC-001` | `Mac.getInstance` |
| `JAVA-AST-KEYPAIRGEN-001` / `KEYGEN-001` | `KeyPairGenerator` / `KeyGenerator` |
| `JAVA-AST-SECRETKEYFACTORY-001` | `SecretKeyFactory.getInstance` |
| `JAVA-AST-KEYAGREEMENT-001` | `KeyAgreement.getInstance` |
| `JAVA-AST-TLS-001` / `-INIT-001` | `SSLContext` |
| `JAVA-AST-CERT-001`, `-TRUSTMANAGER-001`, `-KEYMANAGER-001` | certificate factories |
| `JAVA-AST-RANDOM-001` | `SecureRandom.getInstance` |
| `JAVA-AST-EC-CURVE-001` | `new ECGenParameterSpec("secp384r1")` |
| `JAVA-AST-RSA-PARAMS-001` | `new RSAKeyGenParameterSpec(3072, F4)` |
| `JAVA-AST-SECRETKEYSPEC-001`, `-DES-KEYSPEC-001`, `-GCM-PARAMS-001`, `-PBE-PARAMS-001` | key and parameter specs |
| `JAVA-AST-JWT-001` | JJWT `signWith(key, SignatureAlgorithm.RS256)` |

**Local dataflow.** The JCA idiom splits algorithm and key size across statements:

```java
KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
g.initialize(3072);
```

The scanner links `initialize(N)` / `init(N)` back to the `getInstance` finding for the
same variable, **scoped to the enclosing method**. File-wide name scoping was tried and
is too coarse — reusing `generator` across two methods with different key sizes is
entirely normal, and a file-wide map either guesses or abandons the link. A genuine
conflict within one scope is still dropped rather than guessed at.

### JavaScript / TypeScript / TSX — `js_rules.py`

One rule set, three grammars.

| Rule | Matches |
|---|---|
| `JS-AST-CREATEHASH-001` / `CREATEHMAC-001` | `crypto.createHash/createHmac` |
| `JS-AST-CIPHER-001` / `DECIPHER-001` (+ `-LEGACY-`) | `createCipheriv` / `createDecipheriv` / `createCipher` |
| `JS-AST-SIGN-001` / `VERIFY-001` | `createSign` / `createVerify` |
| `JS-AST-ECDH-001` / `DH-001` | `createECDH(curve)` / `createDiffieHellman(bits)` |
| `JS-AST-KEYGEN-001` | `generateKeyPair(Sync)` with `modulusLength` / `namedCurve` |
| `JS-AST-KDF-001` | `pbkdf2(Sync)`, `scrypt(Sync)`, `hkdf(Sync)` |
| `JS-AST-WEBCRYPTO-001` | `crypto.subtle.*` with an algorithm options object |
| `JS-AST-JWT-001` | `jsonwebtoken` and `jose` |
| `JS-AST-CRYPTOJS-001` | `CryptoJS.AES.encrypt(...)` and `CryptoJS.MD5(...)` |

**Receiver checking is what suppresses false positives.** A rule requires the call to
be made *on* the relevant module — not merely that the module appears somewhere among
the file's imports. `helper.createHash('sha256')` and `logger.createHash(label)` are
therefore not findings even in a file that genuinely uses `node:crypto`.

An earlier version gated on file-level imports and short-circuited before the receiver
check, so in any crypto-using file every same-named method call became a
0.95-confidence finding whose `algorithm` was whatever string was passed. The
false-positive corpus did not catch it because that control file imported nothing; it
now imports `node:crypto` for genuine use *and* defines a decoy `logger.createHash`, so
the gate is actually exercised.

Aliased and renamed imports resolve through the import table to the API's real name —
`import { createHash as digest }` and `const { createHash: mkHash } = require(...)`
both work.

---

## 7. Unknown rather than invented

Instruction 5, and the project's ninth invariant. Every one of these is tested.

| Situation | Result |
|---|---|
| `key_size=CONFIGURED` (a variable) | `key_size: null`, `extra.key_size_source: "non-literal kwarg key_size"` |
| `Cipher.getInstance(transformation)` (a variable) | `algorithm: null`, `usage` from the factory, `confidence` 0.55, `extra.algorithm_determinable: false` |
| `createHash(algorithm)` (a parameter) | `algorithm: null`, `confidence` 0.60 |
| `jwt.encode(..., algorithm=alg)` | `protocol: "JWT"`, `algorithm: null` |
| A TLS context | `protocol: "TLS"`, **no algorithm asserted** |
| An unrecognised token | raw token emitted, `composite_grammar: "unparsed"` |

A key size implied by a named curve *is* recorded — `secp384r1` → 384 — but
`extra.key_size_source` says `"implied by curve P-384"` so a reviewer can see it was
derived rather than stated.

**TLS deserves emphasis.** A TLS call site does not reveal the negotiated cipher suite.
The scanner records the protocol and version where stated and asserts no algorithm; the
knowledge base correspondingly declares no `implied_algorithms` for TLS. Inferring
"TLS therefore ECDHE + AES-256-GCM" would be fabricated evidence.

---

## 8. Confidence

Detection certainty only — never severity. A high-confidence AES-256 finding is
high-confidence *that AES-256 is there*, which says nothing about risk.

| Range | Meaning |
|---|---|
| 0.90 – 0.97 | Unambiguous AST match with the algorithm stated as a literal |
| 0.80 – 0.89 | AST match with the algorithm inferred from context (JWT options, key specs) |
| 0.55 – 0.75 | Role established but the algorithm is not statically determinable |
| < 0.55 | Not currently emitted by any Stage 2 rule |

Merging never raises confidence: agreement between two rules does not make a detection
more certain than the better rule already was.

---

## 9. False positives

The corpus deliberately includes files that *mention* cryptography without using it:
algorithm names in comments, commented-out call sites, docstrings, string constants,
list and map literals, enum members, variable and field names, class and function names,
type unions, interfaces, `const` assertions, and objects whose methods are named exactly
like `node:crypto`.

Two structural properties do the work, and neither is a filter applied after the fact:

1. **Comment nodes are excluded during traversal.** A rule cannot match a comment
   because a rule never sees one.
2. **Rules match call expressions and imports.** A string literal in a list is not a
   call expression. A type union is not a call expression.

Measured result on the corpus: **zero findings across all five false-positive files**.

---

## 10. Untrusted input handling

Repository content is untrusted (brief §31).

- **Nothing is executed.** No scanned code, no `setup.py`, no build tooling. Parsing only.
- **Symlinks are skipped and counted** — a symlink could point outside the repository,
  letting a crafted repo make ECDAT read arbitrary host files.
- **Resolved paths must stay inside the scan root**; anything else is skipped as
  `outside_scan_root`.
- **All filesystem probes sit inside one guard.** `is_symlink()` and `is_file()` also
  stat the path; a failure there previously escaped and aborted the entire walk. A
  repository can change underneath a scan, so this is an expected path.
- **Binary content is rejected before parsing** — a `.ts` MPEG transport stream never
  reaches a parser.
- **Size and count caps** (`max_file_bytes`, `max_files`, `max_total_bytes`) come from
  settings, since they are deployment policy rather than detection logic.
- **Every skip is counted with a reason** and surfaces on the `ScannerRun`. A silent skip
  would read as "clean".
- **Parse and rule failures are recorded, never raised.** One malformed file must not
  discard a repository's findings. A scanner with any error reports `PARTIAL`, never
  `COMPLETED`.
- **A rule producing invalid evidence is recorded and dropped**, not allowed to abort the
  file.
- **Trees that are mostly ERROR nodes are skipped**, since a grammar that did not fit the
  file yields unreliable findings.

---

## 11. Normalization: merging overlapping findings

`hmac.new(key, msg, digestmod=hashlib.sha1).digest()` contains two call expressions.
The `hmac.new` rule and the `.digest` rule both fire correctly, and both describe one
HMAC-SHA1 operation. Reported separately that double-counts the finding *and* shows a
less complete version beside the complete one.

Findings are grouped by `(line, algorithm, protocol)`. The highest-confidence member
survives, ties break toward the one with more populated fields, and complementary
fields are merged in. `extra.merged_rule_ids` records what contributed.

Algorithm is part of the grouping key so two genuinely different primitives on one line
stay separate — `Cipher(algorithms.AES(key), modes.CBC(iv))` must not collapse AES into
the mode observation.

This is narrower than the CBOM layer's deduplication, which collapses findings across
files and scanners. This one handles a single source construct seen twice.

---

## 12. Measured accuracy

Against the labelled synthetic corpus (`examples/repositories/`, ground truth in
`expected.json` per language):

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

**What this figure does and does not mean.** The corpus is synthetic and was authored
alongside the rules, so it measures whether the scanner does what it was designed to do
— not how it behaves on code nobody anticipated. It is a regression baseline, not a
general accuracy claim, and must never be presented as one.

Counting is by (file, algorithm) pair rather than per evidence row, because a file
legitimately contains several calls to the same primitive and counting rows would let a
duplicate inflate recall.

The corpus was strengthened after an adversarial review supplied cases the author would
not have written: reversed BouncyCastle spellings, an encoded signature form,
`SHA-512/256`, `Poly1305`, a `logger.createHash` decoy in a file that genuinely imports
`node:crypto`, and a Java class whose simple name collides with a JCA factory. Every one
of those exposed a real defect. A corpus written only by the rule author systematically
misses the cases the author did not think of, and that limitation is not fixed by
making it larger.

### 12.1 Real-repository demonstration

A real TypeScript codebase was scanned as a secondary demonstration (read-only; it did
not influence any rule). Nine files including `jwt.ts` and `auth.ts` produced **zero
findings** — which is correct: the code uses `jwt-decode`, a decode-only library that
base64-decodes a token payload and performs no cryptographic operation. A scanner
matching on "jwt" or "decode" would have reported a false positive here.

Whether *consuming* JWTs without verifying them belongs in a CBOM is a genuine open
question, noted in §14.

---

## 13. Extending

A new rule is a function on the relevant analyzer that yields `Finding` objects. It must:

1. match an AST node — a call expression or import, never an identifier or bare string;
2. carry a stable `rule_id`;
3. leave undeterminable fields `None`;
4. set `confidence` from detection certainty alone;
5. assert **no** classification, risk or recommendation.

New composite token forms go in `composite.py` as an explicit production, positioned by
specificity. Adding one to the longest-match fallback instead reintroduces the Stage 1
defect class.

---

## 14. Known limitations

1. **Dataflow is local.** The Java `getInstance`/`initialize` link is scoped to one
   method. A key size set in a different method, passed as a parameter, or read from
   configuration is correctly reported as `unknown` rather than tracked.
2. **No cross-file analysis.** A wrapper module that centralises crypto calls is
   detected at the wrapper, not at each caller. Call-graph analysis is out of Phase 1
   scope.
3. **PQC library calls are not detected.** The knowledge base classifies ML-KEM, ML-DSA
   and SLH-DSA, and composite tokens naming them resolve — but no Python/Java/JS *rule*
   targets a specific PQC library API, because no dominant binding exists yet. PQC usage
   surfaces today through composite tokens and dependency manifests (Stage 3).
4. **The composite parser is grammar-based, not exhaustive.** It covers JCA, OpenSSL,
   OID and JOSE conventions. A vendor-specific string outside those conventions reports
   as `unparsed`, which yields `requires_review` — the safe outcome, but a gap.
5. **Two spellings for one algorithm can coexist.** `des-ede3-cbc` yields `DESede` while
   `CryptoJS.TripleDES` yields `3DES`. Both are the observed token (invariant 3) and both
   resolve to the same knowledge base entry, so the distinction does not reach the
   assessment — but raw evidence tables will show both.
6. **Decode-only JWT libraries produce no finding.** `jwt-decode` performs no
   cryptography, so reporting it would overstate. Whether JWT *consumption* belongs in a
   CBOM is unresolved.
7. **Confidence values are reasoned judgement**, not calibrated against measured
   detection error rates.
8. **`SHA1PRNG` and similar RNG algorithm names** are emitted as raw tokens the knowledge
   base does not resolve, producing `UNKNOWN` + `requires_review`. Honest, but it means
   `SecureRandom` findings currently need human review.
9. **The composite parser now has 18 productions and their order is load-bearing.**
   Four separate defects came from a production matching before a more specific one.
   The 88 composite tests are the guard; any reordering must be run against them.
10. **`SHA-512/256` and `Poly1305` are emitted as raw tokens the knowledge base does
   not yet resolve**, so they become `UNKNOWN` + `requires_review`. The parsing is now
   correct; the knowledge base entries are a Stage 3 dataset addition.
11. **Part of the adversarial review is unverified.** Two verify agents hit a session
   limit, so a portion of the false-positive and robustness dimensions was never
   refuted or confirmed. Worth re-running.
