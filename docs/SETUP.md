# ECDAT — Setup

Verified on Windows 11 with Docker 29.1.3, Python 3.12.9, Node 25.2.1, npm 11.6.2.
Last updated: 2026-08-25 (Stage 1)

---

## 1. Docker Compose (recommended)

```bash
cp .env.example .env      # then edit POSTGRES_PASSWORD
docker compose up -d --build
```

| Service | URL | Notes |
|---|---|---|
| Frontend | http://localhost:8080 | nginx, also proxies `/api/` to the backend |
| Backend | http://localhost:8000/api/v1 | FastAPI |
| API docs | http://localhost:8000/docs | OpenAPI / Swagger UI |
| Database | localhost:5432 | bound to loopback only |

Check it came up:

```bash
curl -s http://localhost:8000/api/v1/health
```

```json
{
  "status": "healthy",
  "knowledge_base_version": "1.0.0",
  "risk_model_version": "1.0.0",
  "knowledge_base_contents": {"algorithms": 23, "protocols": 3, "libraries": 14,
                              "hardware": 5, "migrations": 17, "risk_factors": 7}
}
```

`"status": "degraded"` means the knowledge base failed to load — ECDAT starts anyway,
so you can reach the API to diagnose it, but knowledge endpoints return **503** rather
than answering from an unvalidated knowledge base. The `error` field names the file.

Migrations run automatically before uvicorn starts, so a fresh volume yields a working
stack in one command.

```bash
docker compose down          # stop
docker compose down -v       # stop and delete the database volume
docker compose logs -f backend
```

---

## 2. Local development

### Backend

```bash
cd backend
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt   # Windows
# source .venv/bin/activate && pip install -r requirements.txt  # macOS/Linux

# A database is only needed for persistence; the knowledge base, risk engine and
# knowledge API all work without one.
export DATABASE_URL="postgresql+psycopg://ecdat:ecdat@localhost:5432/ecdat"
export ECDAT_KNOWLEDGE_PATH="../knowledge"

alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

Just the database, for local backend work:

```bash
docker compose up -d db
```

### Frontend

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173, proxies /api to localhost:8000
```

The Vite dev proxy and the nginx production proxy both put the API on the same origin
as the app, so CORS behaviour cannot diverge between development and deployment.

---

## 3. Verification

```bash
cd backend
.venv/Scripts/python.exe -m pytest                              # 206 tests
.venv/Scripts/python.exe -m pytest --cov=app --cov-report=term-missing
.venv/Scripts/python.exe -m ruff check app tests
.venv/Scripts/python.exe -m mypy app

cd ../frontend
npm run lint       # tsc --noEmit
npm run build
```

Expected at Stage 1: 206 passed, ruff clean, mypy clean, frontend build succeeds.

The test suite validates the **shipped** knowledge base, not a fixture stub. A
malformed dataset or an unsourced classification in `knowledge/` fails the suite.

---

## 4. Configuration

Full template in `.env.example`. Notable settings:

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `postgresql+psycopg://…` | SQLAlchemy URL |
| `ECDAT_KNOWLEDGE_PATH` | `/knowledge` (container) | Directory containing `manifest.json` |
| `ECDAT_MAX_FILE_BYTES` | 2000000 | Larger files are skipped and **counted** |
| `ECDAT_MAX_FILES_PER_SCAN` | 20000 | Scan-wide file cap |
| `ECDAT_MAX_REPO_BYTES` | 524288000 | Repository size cap |
| `ECDAT_ALLOWED_CLONE_SCHEMES` | `https` | URL scheme allowlist |
| `CORS_ORIGINS` | localhost dev ports | Comma-separated |

Scanner limits are deployment policy, so they live in configuration rather than in
scanner code. Skipped files are counted with reasons and surfaced on the scan record —
a silent skip would read as "clean".

---

## 5. Security notes

Repository content is treated as **untrusted input**:

- **Nothing is executed.** No scanned code, no dependency install scripts, no build
  tooling, no firmware. Analysis is parsing only.
- **Safe parsers**: `defusedxml` for `pom.xml`, `tomllib` for TOML, tree-sitter over
  bytes.
- **URL allowlist**: `https` only. `file://` (local file disclosure) and `git://`
  (unauthenticated, unencrypted) are excluded.
- **Non-root container**: the backend runs as uid 10001.
- **Read-only mounts**: `knowledge/` and `examples/` are mounted `:ro`.
- **Loopback binding**: no service is published to `0.0.0.0` in the default compose
  file.
- **Secrets are never logged.** A hardcoded-secret finding records *that one exists*
  and where, never its value.
- **Path traversal guards** on knowledge dataset paths and (Stage 3) archive
  extraction.

Change `POSTGRES_PASSWORD` before any non-local use. The default is explicitly named
`ecdat_dev_only`.

---

## 6. Troubleshooting

**`status: degraded`** — the knowledge base did not load. Check
`docker compose logs backend`; the error names the offending file. Common causes: a
JSON syntax error, an unrecognised key (datasets are `extra="forbid"`), or a
classification missing its `quantum_rationale`/`references`.

**`ManifestNotFoundError`** — `ECDAT_KNOWLEDGE_PATH` is not pointing at the directory
containing `manifest.json`. Locally that is `../knowledge` from `backend/`.

**Frontend shows "connecting…"** — the backend is not reachable. Verify
`curl localhost:8000/api/v1/health`; in Compose the frontend proxies via the
`backend` service name.

**Docker not running (Windows)** — start Docker Desktop and wait for the engine, or
use the local development path in §2 with `docker compose up -d db`.

**Port already in use** — change the host side of the mapping in
`docker-compose.yml`, e.g. `"127.0.0.1:8001:8000"`.

---

## 7. Updating the knowledge base

The knowledge base is mounted read-only from the host, so a new version needs no image
rebuild:

1. Edit files under `knowledge/`.
2. Bump `version` in `knowledge/manifest.json`.
3. `docker compose restart backend`.
4. Confirm the new version: `curl -s localhost:8000/api/v1/knowledge/version`.
5. From Stage 4: `POST /api/v1/cbom/re-evaluate` to re-assess stored evidence — no
   rescan of any repository required.
