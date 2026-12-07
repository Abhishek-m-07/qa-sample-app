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
