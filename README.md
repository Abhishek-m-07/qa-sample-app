# Mini Gauntlet — QA Automation Suite

Automated QA for the Mini Gauntlet sample app (`rc-2.4.0`): scanner unit tests, black-box API + SQL tests, Playwright E2E with axe accessibility, CI, and written QA deliverables. `backend/`, `frontend/` and `data/` are **unmodified**. The original SUT README follows below the line.

## Deliverables
| File | Content |
|---|---|
| `tests/scanner/` | pytest + moto + jsonschema unit tests of checks, scoring, collector |
| `tests/api/` | pytest + requests black-box API tests, incl. read-only SQLite checks (`test_database.py`) |
| `tests/e2e/` | Playwright (TypeScript), Page Objects, fixtures, axe accessibility |
| `TEST_PLAN.md` | Strategy, scope, risks, results |
| `BUG_REPORTS.md` | 20 defects BUG-001 … BUG-020 with repro and regression tests |
| `RELEASE_RECOMMENDATION.md` | Go/No-Go (No-Go) |
| `.github/workflows/ci.yml`, `docker-compose.ci.yml` | CI pipeline |

## Setup
Prerequisites: Docker Compose, Python 3.12+, Node 22+.
```bash
docker compose up -d --build --wait           # start the SUT (ports 3000/8000)
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-qa.txt -r backend/requirements.txt
cp qa.env.example qa.env                      # gitignored; only public staging credentials
cd tests/e2e && npm ci && npx playwright install chromium && cd ../..
```
### Environment variables (in `qa.env` or the shell; the shell wins)
| Variable | Meaning |
|---|---|
| `API_BASE_URL`, `WEB_BASE_URL` | SUT URLs (default `http://127.0.0.1:8000` / `:3000`; use `127.0.0.1`, `localhost` can add ~2 s per call on Windows) |
| `DB_PATH` | Path to the SUT's SQLite file readable by the tests; DB tests skip when unset. With plain Docker the DB is in a named volume — use `docker-compose.ci.yml` (bind mount) |
| `MG_SECRET_KEY` | Optional; only to forge an expired upload URL (that test skips when unset) |
| `*_KEY`, `*_EMAIL`, `*_PASSWORD`, `*_TOTP_SECRET` | Per-user credentials (Acme/Globex × admin/viewer) |

## Commands
```bash
ruff check .                                   # lint Python tests
pytest tests/scanner                           # scanner (no SUT needed)
pytest tests/api                               # API + DB (SUT running)
cd tests/e2e
npx playwright test --project=e2e              # UI journeys
npx playwright test --project=a11y             # axe + keyboard
RUNXFAIL=1 npx playwright test                 # run known-bug tests as real failures
npx eslint . && npx tsc --noEmit               # lint + types
npx playwright show-report                     # HTML report
```
Optional local stack with DB access: `CI_UID_GID=$(id -u):$(id -g) docker compose -f docker-compose.yml -f docker-compose.ci.yml up -d --build --wait` (create `.ci-data/` first, set `DB_PATH=$PWD/.ci-data/scans.db`).

## Results (local runs, real numbers)
Scanner 259 passed / 23 xfailed; API 320 passed / 53 xfailed; Playwright 117 passed (of which 12 are `test.fail` known-bug tests). 0 unexpected failures; API and E2E stable over two runs. "xfailed" = confirmed defect, strict (see `BUG_REPORTS.md`).

## Assumptions
- Spec is the oracle: expected scanner results were derived by hand (`tests/expectations.py`), not copied from SUT output.
- Where the spec is ambiguous (Azure `ports` list form, non-boolean `disabled` on GCP rules) tests do not assert; BUG-004 is a judgement call and is labelled so.
- API/UI tests never import backend code; only the scanner tests do.
- Local runs used uvicorn + Vite dev server (Docker was unavailable on the author's machine); the CI run above is the one that exercised the Docker images.

## Time spent (approximate)
## Time spent (approximate)

| Activity | Time |
|---|---|
| Repository analysis and test planning | 30 min |
| Environment setup and application exploration | 35 min |
| Scanner tests and inventory validation | 55 min |
| API, authentication, security and SQL tests | 1 hr 30 min |
| Playwright E2E and accessibility tests | 1 hr 45 min |
| Bug investigation and reporting | 25 min |
| CI/CD configuration and debugging | 30 min |
| Test plan, release recommendation and README | 30 min |
| **Total** | **6 hr 40 min** |

## AI usage
Claude (Claude Code) was used as a pairing assistant for planning, writing and debugging the tests and documents. All tests were executed against the running app, every bug was reproduced by a test before being reported, and the author reviews and is able to explain each file. No results, bugs or CI runs were invented.

## CI
Workflow: `.github/workflows/ci.yml`. Green run (commit `105ab57`, branch `qa-suite`, both jobs passed in 5m 5s on the Docker Compose stack): https://github.com/Abhishek-m-07/qa-sample-app/actions/runs/48110004363

---

# Mini Gauntlet — Staging Sample Application (`rc-2.4.0`)

This is the local System Under Test (SUT) for the QA Engineer Selection Assignment. It runs a Python FastAPI service with SQLite persistence and a React + TypeScript dashboard.

## Quick start (Docker)

Requirements: Docker Engine / Docker Desktop with Compose and free ports `3000` and `8000`.

```bash
docker compose up -d --build --wait
```

- Dashboard: `http://localhost:3000`
- REST API & OpenAPI Docs: `http://localhost:8000` (`http://localhost:8000/docs`)
- Stop: `docker compose down`
- Reset database and uploads: `docker compose down -v && docker compose up -d --build --wait`

If ports `3000` or `8000` are busy on your machine, override them:

```bash
MG_WEB_PORT=3001 MG_API_PORT=8001 docker compose up -d --build --wait
```

## Running locally without Docker

Backend:

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
MG_DATA_DIR=../data MG_DB_PATH=/tmp/mg_scans.db MG_UPLOAD_DIR=/tmp/mg_uploads uvicorn app.main:app --port 8000
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

## Staging Organisations & Test Credentials

All accounts, keys, and TOTP secrets below are local staging test values only.

| Organisation | Role | API Key (`X-API-Key`) | Email & Password | TOTP Secret (Base32) | Snapshot File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Org Acme (`org_acme`) | `admin` | `acme-admin-key-01` | `alice@acme.example` / `AcmeAdmin!2026` | `JBSWY3DPEHPK3PXP` | `data/acme_inventory.json` |
| Org Acme (`org_acme`) | `viewer` | `acme-viewer-key-01` | `bob@acme.example` / `AcmeViewer!2026` | `JBSWY3DPEHPK3PXQ` | `data/acme_inventory.json` |
| Org Globex (`org_globex`) | `admin` | `globex-admin-key-01` | `carol@globex.example` / `GlobexAdmin!2026` | `JBSWY3DPEHPK3PXR` | `data/globex_inventory.json` |
| Org Globex (`org_globex`) | `viewer` | `globex-viewer-key-01` | `dan@globex.example` / `GlobexViewer!2026` | `JBSWY3DPEHPK3PXS` | `data/globex_inventory.json` |

## Snapshot & Collector Notes

- `data/acme_inventory.json` and `data/globex_inventory.json` are mounted read-only into the API container (`/app/data`). Do not modify the shipped snapshots when evaluating expected results.
- `backend/app/aws_collector.py` provides `collect_aws_account(...)`, an adapter that translates `boto3` S3, EC2, and IAM responses into the Mini Gauntlet snapshot schema so you can run mocked AWS tests with `moto`.
