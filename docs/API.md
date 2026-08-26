# ECDAT — API

Prefix: `/api/v1` · OpenAPI: `/docs` · `/openapi.json`
Last updated: 2026-08-25 (Stage 1)

Endpoints marked **Stage N** are not yet implemented. Rather than 404ing silently,
`GET /api/v1/capabilities` reports exactly what this build can do — a client never has
to infer capability from endpoint behaviour.

---

## 1. System

### `GET /api/v1/health`

```json
{
  "status": "healthy",
  "environment": "development",
  "knowledge_base_version": "1.0.0",
  "risk_model_version": "1.0.0",
  "knowledge_base_contents": {"algorithms": 23, "protocols": 3, "libraries": 14,
                              "hardware": 5, "migrations": 17, "risk_factors": 7}
}
```

Reports `degraded` (with an `error` field, and `knowledge_base_version: null`) when the
knowledge base is unusable. ECDAT cannot produce assessments in that state, so
reporting `healthy` would be misleading.

### `GET /api/v1/capabilities`

```json
{
  "phase": 1,
  "implemented": { "knowledge_base": true, "risk_model": true, "…": "…",
                   "source_code_scanner": false, "cbom_re_evaluation": false },
  "simulated_in_phase_1": {
    "firmware": "Simulated Firmware Cryptographic Evidence Analysis — Phase 1",
    "network": "SIMULATED NETWORK — DEMONSTRATION DATA",
    "hardware": "MOCK DEVICE — no physical hardware connected"
  },
  "not_implemented": ["real binary reverse engineering",
                      "real MQTT or network discovery",
                      "physical ESP32/STM32/TPM/HSM communication",
                      "distributed scanning"],
  "stage": "Stage 1 (foundation) complete…"
}
```

Simulated capabilities are named as simulated at the source, so the UI cannot present
them as real by omission.

---

## 2. Knowledge base (read-only, implemented)

Phase 1 provides no write path. Datasets change on disk under version control, which
keeps cryptographic intelligence reviewable rather than mutable at runtime.

| Endpoint | Purpose |
|---|---|
| `GET /knowledge/version` | Version, schema version, risk model version, content counts |
| `GET /knowledge/algorithms` | Algorithm dataset. Filters: `family`, `quantum_classification` |
| `GET /knowledge/algorithms/{id}` | One entry in full. **404** for an unknown id — never a guess |
| `GET /knowledge/pqc-mappings` | Migration mappings. Filters: `from_algorithm`, `role` |
| `GET /knowledge/risk-model` | Factors, weights, thresholds, gate, assumptions, limitations |
| `GET /knowledge/protocols` | Protocol dataset |
| `GET /knowledge/libraries` | Library dataset. Filter: `ecosystem` |
| `GET /knowledge/hardware` | Hardware dataset, with simulation notice |

Every algorithm response carries `quantum_rationale` and `references`. A
classification without its basis would not be explainable.

### Role filtering is load-bearing

```bash
GET /knowledge/pqc-mappings?from_algorithm=rsa&role=signature
# → targets: ["ml-dsa", "slh-dsa"]

GET /knowledge/pqc-mappings?from_algorithm=rsa&role=key_establishment
# → targets: ["ml-kem"]
```

The same algorithm has different migration targets depending on its cryptographic
role. Presenting one mapping per algorithm would invite a category error — telling a
signature to adopt a KEM.

`GET /knowledge/risk-model` returns the model *in full*, including its `limitations`
array. A score that cannot be traced to published weights is not explainable, and the
limitations are part of the honest answer.

Returns **503** when the knowledge base failed to load, rather than answering from an
unvalidated dataset.

---

## 3. Scans — **Stage 2**

```http
POST /api/v1/scans
{
  "repository_url": "https://github.com/example/app",
  "local_path": null,
  "scan_type": "source_code",
  "languages": ["python", "java", "javascript", "typescript"],
  "asset_context": { "data_lifetime": "long",
                     "business_criticality": "critical",
                     "exposure": "public" },
  "component": "auth-service"
}
→ 202 { "scan_id": "…", "status": "queued" }
```

An unsupported language is **rejected**, not silently skipped — a silent skip would
read as "clean". `asset_context` is optional; omitting it means documented conservative
defaults, recorded as defaulted in every resulting assessment.

`repository_url` is validated against a scheme allowlist (`https` only) before any
network access.

```http
GET /api/v1/scans/{scan_id}     # status, per-scanner runs, skip counts, versions
GET /api/v1/scans               # list
```

A scan with any failed scanner reports `partial`, never `completed`, so partial
coverage is never mistaken for a clean result. Skipped files are reported with reasons
and counts.

---

## 4. CBOM — **Stage 4**

```http
GET  /api/v1/cbom?scan_id=&risk_level=&algorithm=&source_type=&language=
                 &quantum_classification=&requires_review=&limit=&offset=
GET  /api/v1/cbom/{entry_id}
GET  /api/v1/cbom/export?format=ecdat|cyclonedx
POST /api/v1/cbom/re-evaluate
```

`POST /cbom/re-evaluate` accepts only `scan_id` and `reason` — no repository, path or
credential. Re-evaluation reads stored evidence only, so the endpoint cannot trigger a
rescan even by accident. See [CBOM.md](CBOM.md) §5.

---

## 5. Analysis views — **Stages 4–5**

```http
GET /api/v1/crypto-inventory     # algorithm/usage/location rollup with filters
GET /api/v1/quantum-risk         # PQC readiness, distribution, migration priority
GET /api/v1/network-topology     # simulated topology; response carries the notice
```

---

## 6. Conventions

**Errors** use FastAPI's shape, with actionable detail:

```json
{ "detail": "Knowledge base could not be loaded: malformed knowledge dataset 'algorithms/classical.json': … ECDAT will not serve assessments without a valid knowledge base." }
```

| Code | Meaning |
|---|---|
| 200 | Success |
| 202 | Scan accepted and queued |
| 404 | Resource not in the knowledge base or database |
| 422 | Request failed validation (e.g. unsupported language) |
| 503 | Knowledge base unavailable — ECDAT is refusing to answer, not failing |

**Explainability.** Every assessment-bearing response answers all eight questions from
brief §32: what, where, how detected, why classified so, quantum impact, what replaces
it, which knowledge version, which risk model. `risk_score` is never returned without
`risk_factors`.

**Versions.** Every assessment carries `knowledge_base_version` and
`risk_model_version`. A score without them cannot be interpreted, since both are
revisable.

**Unknowns.** `key_size: null` means undetermined, never a default.
`quantum_classification: "UNKNOWN"` always arrives with `requires_review: true` and at
least one `review_reasons` entry.

**CORS** is configured from `CORS_ORIGINS`; methods are limited to GET and POST. In
Compose, nginx proxies `/api/` so the browser sees a single origin and CORS is not
exercised at all.

**No authentication** in Phase 1. ECDAT is a single-machine local deployment bound to
loopback; multi-tenancy and auth are out of scope.
