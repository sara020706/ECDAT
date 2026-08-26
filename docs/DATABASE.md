# ECDAT — Database

PostgreSQL 16 · SQLAlchemy 2.x · Alembic
Baseline migration: `fb2d24fd1f23` · Last updated: 2026-08-25 (Stage 1)

---

## 1. The load-bearing decision

```text
evidence  1 ──────< N  crypto_assessments
   │                          │
   │ immutable                │ one row per (kb_version, risk_model_version)
   │ append-only              │ prior rows retained
   └── what was observed      └── what ECDAT currently says about it
```

**Evidence and assessment are separate tables.** This single decision is what makes
dynamic re-evaluation possible: the knowledge base can change, assessments can be
recomputed, and the original observation is never touched or lost.

A merged `findings` table would be simpler and would make the product's central
feature impossible.

---

## 2. Tables

| Table | Purpose |
|---|---|
| `scans` | A discovery run: target, status, per-scanner outcomes, versions in force |
| `evidence` | Observed cryptographic facts. Append-only |
| `crypto_assessments` | Versioned interpretations of evidence |
| `dependencies` | Declared dependencies with separate status/relevance fields |
| `devices` | Hardware devices. Phase 1: mock only |
| `network_links` | Topology links. Phase 1: simulated only |
| `knowledge_versions` | Registry of knowledge base versions loaded, with content digest |
| `risk_model_versions` | Registry of risk models, snapshotting weights and thresholds |

---

## 3. Invariants enforced by the schema

These are not conventions. The database rejects violations.

### 3.1 Evidence carries no interpretation (invariant 7)

`evidence` has **no** `risk_score`, `risk_level`, `quantum_classification`,
`severity`, `recommendation` or `resolved_algorithm` column. Interpretation has
nowhere to leak to.

```sql
SELECT count(*) FROM information_schema.columns
WHERE table_name = 'evidence'
  AND column_name IN ('risk_score','risk_level','quantum_classification',
                      'severity','recommendation');
-- 0
```

### 3.2 Evidence is not updatable (invariant 1)

There is deliberately no `updated_at` column on `evidence`. A row that could be
updated in place would destroy the audit trail that re-evaluation depends on.
Corrections are new rows.

### 3.3 Every assessment records its versions (invariant 8)

```sql
knowledge_base_version  VARCHAR(32) NOT NULL
risk_model_version      VARCHAR(32) NOT NULL
```

It is impossible to persist an assessment without recording what produced it.

### 3.4 No unsourced UNKNOWN (invariant 9)

```sql
CONSTRAINT ck_assessment_unknown_requires_review
  CHECK (quantum_classification <> 'UNKNOWN' OR requires_review = true)
```

Verified against a live database: inserting `UNKNOWN` with `requires_review = false`
is rejected by PostgreSQL, so even a direct SQL write cannot bypass the rule.

### 3.5 Re-evaluation is idempotent

```sql
CONSTRAINT uq_assessment_evidence_versions
  UNIQUE (evidence_id, knowledge_base_version, risk_model_version)
```

Running re-evaluation twice under the same versions cannot duplicate rows; a version
change produces a genuinely new row that can be diffed against its predecessor.

### 3.6 Value bounds

```sql
CHECK (risk_score >= 0 AND risk_score <= 100)   -- crypto_assessments
CHECK (confidence >= 0.0 AND confidence <= 1.0) -- evidence
CHECK (key_size IS NULL OR key_size > 0)        -- evidence
```

`key_size IS NULL` is explicitly permitted: an undetermined key size is a legitimate
stored value, never a defaulted one.

---

## 4. Selected columns

### `evidence`

Provenance (`source_type`, `locator`, `file_path`, `line`, `language`, `component`),
observation (`algorithm`, `variant`, `key_size`, `curve`, `mode`, `hash_algorithm`,
`protocol`, `library`, `library_version`, `usage`, `is_hardcoded`), and detection
metadata (`detection_method`, `raw_evidence`, `confidence`, `rule_id`).

`algorithm` stores the **raw observed token** (`"SHA256withRSA"`), not a normalised
class. Normalisation happens in the knowledge layer, so a knowledge base update can
re-normalise old evidence.

`observation_key` is a denormalised dedup key so CBOM normalisation does not recompute
it per row.

`confidence` is *detection certainty only* — never severity.

### `crypto_assessments`

`risk_factors` (JSONB) stores the full factor breakdown. Without it a stored score
would become unexplainable after the fact, breaking the explainability contract.

`is_current` marks the assessment presently shown for an evidence row. Re-evaluation
clears it on the superseded row rather than deleting it; `superseded_by` links forward.

### `dependencies`

Four independent columns by design: `dependency_status`, `crypto_relevance`,
`known_vulnerability`, `quantum_relevance`. Collapsing them would imply that an
outdated package is a cryptographic vulnerability, which is not a supportable
inference.

### `devices` / `network_links`

`is_simulated` defaults to **`true`**. Phase 1 performs no real device I/O and no
network discovery, so the safe default is the honest one.

---

## 5. Portability

`GUID` (`app/database/models.py`) is a `TypeDecorator`: native `UUID` on PostgreSQL,
`CHAR(36)` elsewhere. `JSONType` is `JSONB` on PostgreSQL, `JSON` elsewhere.

This lets the schema test suite run on in-memory SQLite with no live database while
production keeps JSONB indexing. A bare `with_variant` is insufficient — it changes
the declared column type without teaching SQLAlchemy to bind a `UUID` object, which
was a real failure encountered in Stage 1.

---

## 6. Indexes

Single-column: `status`, `source_type`, `language`, `algorithm`, `rule_id`,
`observation_key`, `resolved_algorithm`, `quantum_classification`, `risk_score`,
`risk_level`, `requires_review`, `is_current`, `knowledge_base_version`,
`risk_model_version`, `crypto_relevance`.

Composite: `ix_evidence_scan_source (scan_id, source_type)`,
`ix_assessment_current (evidence_id, is_current)`.

Chosen for the CBOM Explorer's filter set (brief §24) and for the re-evaluation query,
which selects all evidence for a scan and its current assessments.

---

## 7. Migrations

```bash
alembic revision --autogenerate -m "description"
alembic upgrade head
alembic downgrade -1
```

`migrations/env.py` reads the URL from application settings rather than `alembic.ini`,
so migrations and the running service can never disagree about the target database.

The migration template imports `app.database.models`, because autogenerated
migrations reference `app.database.models.GUID()` by its fully-qualified name. Without
that import the generated migration raises `NameError` at runtime — a real failure
encountered and fixed in Stage 1.

In Docker Compose, `alembic upgrade head` runs before uvicorn starts, so a fresh
volume yields a working stack in one command.

---

## 8. Verified state

Against a live PostgreSQL 16 container (Stage 1 exit criteria):

- 8 ECDAT tables + `alembic_version` created; head = `fb2d24fd1f23`
- version columns confirmed `NOT NULL`
- zero interpretation columns on `evidence`
- `ck_assessment_unknown_requires_review` rejects a bad insert
- 22 schema tests pass, covering all of the above plus cascade deletes and JSON
  round-tripping

---

## 9. Phase 1 limitations

1. **No partitioning or retention policy.** Evidence is append-only, so a repeatedly
   scanned large repository will grow the table indefinitely.
2. **No row-level security or multi-tenancy.** Out of Phase 1 scope.
3. **`known_vulnerability` is not populated** — no CVE feed integration.
4. **No full-text search index.** CBOM Explorer search will use `ILIKE` in Stage 4;
   a GIN trigram index is a later optimisation.
