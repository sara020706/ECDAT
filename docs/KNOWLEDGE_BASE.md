# ECDAT — Knowledge Base

**Knowledge base version 1.0.0** · schema version 1.0
Location: `knowledge/` · Last updated: 2026-08-25 (Stage 1)

---

## 1. Purpose

The knowledge base is the **single source of truth for cryptographic intelligence**.
It answers "what does this evidence mean?" while scanners answer only "what did I
find?".

Nothing in `backend/app/` decides that RSA is quantum-vulnerable or that AES-128
should become AES-256. Those statements live here, as versioned data with citations.

**Consequence:** updating the knowledge base re-interprets *existing* evidence. No
rescan is required, because classification is not baked into the evidence.

---

## 2. Contents (version 1.0.0)

| Dataset | Entries | Files |
|---|---:|---|
| Algorithms | 23 | `algorithms/{classical,symmetric,hash,pqc}.json` |
| Protocols | 3 | `protocols/{tls,ssh,jwt}.json` |
| Libraries | 14 | `libraries/{python,java,javascript}.json` |
| Hardware | 5 | `hardware/{tpm,secure_elements,hsm}.json` |
| Migration mappings | 17 | `migration/pqc_mappings.json` |
| Risk factors | 7 | `risk/risk_rules.json` |

`manifest.json` is the root: it declares the version, schema version and the dataset
files to load.

### 2.1 Algorithms covered

**Asymmetric:** RSA, ECDSA, ECDH, DH, DSA, Ed25519, X25519
**Symmetric:** AES, 3DES, DES, ChaCha20, RC4, HMAC
**Hash / KDF:** MD5, SHA-1, SHA-256, SHA-384, SHA-512, SHA-3, PBKDF2
**Post-quantum:** ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205)

---

## 3. The no-unsourced-claims rule

Every entry asserting a quantum classification other than `UNKNOWN` **must** carry:

- `quantum_rationale` — the attack *mechanism*, in prose
- `references` — at least one citation

This is enforced by `AlgorithmEntry._require_sources_for_claims` in
`backend/app/knowledge/schema.py`. A dataset violating it **fails to load**; the
service then reports `degraded` and returns 503 on knowledge endpoints rather than
answering from an unvalidated knowledge base.

A contributor therefore cannot add an unsourced security claim to ECDAT. The
constraint is structural, not a review convention.

### 3.1 No timeline claims

Rationales state mechanisms — "Shor's algorithm solves the elliptic curve discrete
logarithm problem in polynomial time on a sufficiently large fault-tolerant quantum
computer" — and cite standards documents. They do **not** state when such a computer
might exist, because that is not established fact. A test
(`test_no_quantum_timeline_predictions_in_datasets`) greps the datasets for timeline
phrasing.

### 3.2 `null` is a real value

`pqc_support: null` on a library means **ECDAT has not established this**, which is
deliberately distinct from `false` (established as unsupported). The same applies to
`pqc_capable` on hardware and `firmware_updatable`. Collapsing "unknown" into "no"
would be a fabricated claim.

---

## 4. Schema

### 4.1 Algorithm entry

```json
{
  "id": "rsa",
  "display_name": "RSA",
  "names": ["RSA", "rsaEncryption", "RSA-PSS", "RS256", "..."],
  "family": "asymmetric",
  "roles": ["signature", "key_establishment", "encryption"],
  "quantum_classification": "QUANTUM_VULNERABLE",
  "quantum_rationale": "RSA security rests on the hardness of integer factorisation. Shor's algorithm factors integers in polynomial time on a fault-tolerant quantum computer of sufficient scale…",
  "key_size_bands": [
    { "min": 2048, "max_exclusive": 3072,
      "classical_strength": "acceptable_legacy",
      "note": "2048-bit RSA provides approximately 112 bits of classical security strength per NIST SP 800-57." }
  ],
  "curves": [],
  "deprecated": false,
  "standard_status": "Specified in RFC 8017 (PKCS #1 v2.2); approved for classical use in NIST SP 800-56B and FIPS 186-5 (signatures).",
  "references": [
    { "label": "NIST SP 800-57 Part 1 Rev. 5", "url": "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final" }
  ]
}
```

All datasets are validated with `extra="forbid"`: an unrecognised key is an error, not
a silently ignored field. A typo such as `quantum_classifcation` must fail loudly
rather than leave an entry quietly unclassified.

### 4.2 Migration mapping

Keyed on `(from_algorithm, applicable_roles)` — **not** on algorithm alone:

```json
{
  "mapping_id": "rsa-signature-to-mldsa",
  "from_algorithm": "rsa",
  "applicable_roles": ["signature", "certificate"],
  "strategy": "replace",
  "priority": "near_term",
  "target_algorithms": ["ml-dsa", "slh-dsa"],
  "hybrid_possible": true,
  "rationale": "…",
  "compatibility_notes": "ML-DSA public keys and signatures are substantially larger than RSA-2048 equivalents…",
  "confidence": 0.95,
  "references": [{ "label": "NIST FIPS 204", "url": "…" }]
}
```

RSA-for-signing maps to ML-DSA/SLH-DSA; RSA-for-key-transport maps to ML-KEM. One
mapping per algorithm would force a category error — recommending a KEM to replace a
signature scheme.

---

## 5. Name resolution

Evidence stores the **raw observed token** (`"SHA256withRSA"`), never a normalised
class. Resolution happens here, so improving the alias list re-interprets existing
evidence without a rescan.

Resolution proceeds in order:

1. **Exact alias match** after normalisation (case, spaces, hyphens and underscores
   stripped): `ML-KEM`, `ml_kem` and `MLKEM` all resolve.
2. **Keyed-construction prefix**: `HmacSHA1` → `hmac`, `PBKDF2WithHmacSHA256` →
   `pbkdf2`. The *construction* determines the security properties, not the inner
   hash — HMAC-SHA1 is not broken by the SHA-1 collision attacks, because HMAC does
   not rely on collision resistance alone. For nested constructions the outer one
   wins, since "this is PBKDF2" is the more informative answer.
3. **`<hash>with<signer>` split**: `SHA256withRSA` → `rsa`. The **signing** algorithm
   determines quantum exposure.
4. **Longest declared alias contained in the token**: `AES/GCM/NoPadding` → `aes`.
5. **Unresolvable → `None`**, which the risk engine turns into `UNKNOWN` +
   `requires_review`. Never a guess.

### 5.1 Two defects this logic exists to prevent

Both were found during Stage 1 and are now regression-tested:

- **Ambiguous aliases.** `SHA1withRSA` had been declared an alias of *both* `rsa` and
  `sha1`. The loader rejects duplicate aliases outright, because resolution would
  otherwise depend on file load order and be non-deterministic. Fixed by removing
  composite tokens from all alias lists.
- **Wrong half of a composite.** With a naive longest-substring match,
  `SHA256withRSA` resolved to `sha256` — hash aliases are longer than `rsa`. An RSA
  signature would have been classified `QUANTUM_IMPACT` instead of
  `QUANTUM_VULNERABLE`, silently under-reporting the exact finding ECDAT exists to
  surface. Fixed by parsing the form structurally.

---

## 6. Referential integrity

Checked at load time, so a broken cross-reference can never reach a user:

- every migration `from_algorithm` and `target_algorithms` entry resolves to a known
  algorithm id;
- every protocol `implied_algorithms` entry resolves;
- every library `provides_algorithms` entry resolves;
- every hardware `supported_algorithms` entry resolves.

Without this, a recommendation could name an algorithm ECDAT knows nothing about.

---

## 7. Protocols declare no implied algorithms

`tls.json`, `ssh.json` and `jwt.json` all ship with `implied_algorithms: []`. This is
deliberate. A TLS call site does not reveal which cipher suite will be negotiated;
inferring "TLS therefore ECDHE + AES-256-GCM" from an `SSLContext()` call would be
fabricated evidence. Protocol entries carry version deprecation facts and citations
instead, and the actual cryptography is reported only where a scanner observes it —
for example a JWT `alg` value of `RS256`.

---

## 8. Versioning and updating

```json
{ "knowledge_base_name": "…", "version": "1.0.0",
  "updated_at": "2026-08-25", "schema_version": "1.0" }
```

To publish a new version:

1. Edit the dataset files.
2. Bump `version` in `manifest.json` (semantic versioning).
3. Restart the backend, or clear the cache via `reset_knowledge_cache()`.
4. `POST /api/v1/cbom/re-evaluate` (Stage 4) to re-assess stored evidence.

Multiple versions can be held in memory simultaneously, which is what makes a
before/after comparison possible. The knowledge base is mounted **read-only** into the
backend container (`./knowledge:/knowledge:ro`): it is reference data the service must
never modify, and mounting rather than baking it into the image means an operator can
publish a new version and re-evaluate without rebuilding.

`knowledge_versions` in the database records each version ECDAT has loaded, with a
content digest so an edited-but-not-renamed version is detectable.

---

## 9. API access

Read-only. Phase 1 provides no web editor — datasets change on disk under version
control, which keeps cryptographic intelligence reviewable rather than mutable at
runtime.

```http
GET /api/v1/knowledge/version
GET /api/v1/knowledge/algorithms?family=&quantum_classification=
GET /api/v1/knowledge/algorithms/{id}
GET /api/v1/knowledge/pqc-mappings?from_algorithm=&role=
GET /api/v1/knowledge/risk-model
GET /api/v1/knowledge/protocols
GET /api/v1/knowledge/libraries?ecosystem=
GET /api/v1/knowledge/hardware
```

---

## 10. Known limitations

1. **23 algorithms** is deliberate Phase 1 coverage of the primitives named in the
   brief, not an exhaustive cryptographic catalogue.
2. **Library PQC support is largely `null`.** Support varies by version and backend,
   and ECDAT does not assert what it has not established.
3. **Hardware entries are class-level**, not per-part. A specific TPM or HSM model may
   differ from its class entry; device-specific claims require vendor verification.
4. **The composite-token resolver is heuristic.** It handles the JCA convention and
   simple composites, not arbitrary vendor algorithm strings. Unresolvable tokens
   correctly yield `requires_review`.
5. **No CVE or vulnerability feed integration.** `known_vulnerability` exists as a
   dependency field but is not populated from any feed in Phase 1.
