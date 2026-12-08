# Test Plan — Mini Gauntlet (`rc-2.4.0`)

## 1. Scope
**In scope:** the cloud-posture scanner (checks for AWS S3/EC2/IAM, Azure NSG, GCP GCS/VPC; scoring; collector), the REST API (auth, MFA, RBAC, tenancy, uploads, scans, findings, CSV), the SQLite persistence, and the React dashboard (sign-in, scans list, scan details, dialogs), including accessibility.
**Out of scope:** real cloud accounts (moto only), performance/load, security penetration testing beyond functional authz checks, browsers other than Chromium, the nginx/Docker image internals, visual regression.

## 2. Approach (test pyramid)
| Layer | Tool | Boundary | What it proves |
|---|---|---|---|
| Scanner / collector | pytest, moto, jsonschema | Imports `app.checks` / `app.aws_collector` (the **only** tests allowed to) | Every check's PASS/FAIL/CANNOT_SCAN rules and boundaries, scoring maths, resilience, schema of collected inventory, hand-derived oracle for the Acme/Globex snapshots |
| API | pytest, requests | Black-box over HTTP; SQLite opened **read-only** via `DB_PATH` | Contracts, status codes, authn/authz, tenant isolation, MFA rules, upload limits, pagination/filter semantics, DB side-effects |
| E2E | Playwright (TS), Page Objects, fixtures | Browser only (no frontend changes, no added selectors) | Real user journeys, error/empty/loading states, deterministic polling via `page.clock`, API mocking only for states hard to reach |
| Accessibility | axe-core via Playwright | Browser | WCAG 2.0/2.1 A+AA on every route and dialog, accessible names, keyboard operation |

Design rules: expected values come from the spec and a hand-derived oracle (`tests/expectations.py`), never from the SUT's own output; no fixed sleeps (`waitForTimeout` is lint-banned); tests create their own data and clean it up; no hard-coded secrets (env vars, `qa.env.example` holds only the public staging credentials).

## 3. Risk-based priorities
1. **Tenant isolation and RBAC** (data disclosure/destruction) — highest impact.
2. **Authentication / MFA** (replay, lockout, malformed input).
3. **Scanner correctness** (a wrong PASS hides a real exposure; a lost record hides findings).
4. **Data integrity** (delete cascade, uploads validation).
5. **UI correctness and a11y** (destructive-action safety, XSS, cached data).
6. Lower: filter edge cases, cosmetic input handling.

## 4. Test data and environment
- SUT: `docker compose up -d --build --wait` (ports 3000/8000), seeded orgs Acme/Globex with admin+viewer users and TOTP secrets from the README.
- Oracle for Acme: 26 findings (14 PASS, 10 FAIL, 2 CANNOT_SCAN), score 58.3; Globex score 50.0.
- TOTP: RFC 6238 generator that never reuses a code; the reserved lockout user (`dan`) is only used for lockout tests; budget of failures kept under 5 per 60 s per user.
- Env vars: `API_BASE_URL`, `WEB_BASE_URL`, `DB_PATH`, `MG_SECRET_KEY` (optional), plus credentials (see `qa.env.example`).

## 5. Known-defect policy
Confirmed defects are never hidden by weakening assertions. The test asserts the **correct** behaviour and is marked `xfail(strict=True, reason="BUG-XX: …")` (pytest) or `test.fail` (Playwright, `RUNXFAIL=1` runs them as real failures). When a bug is fixed the test XPASSes and CI goes red until the marker is removed. 20 defects are documented in `BUG_REPORTS.md`.

## 6. Entry / exit criteria
- **Entry:** stack healthy (`/api/health` 200), seed data present, env configured.
- **Exit for release:** 0 unexpected failures; 0 open Critical/High; all Medium triaged with an owner; axe has no critical violations; CI green on two consecutive runs.

## 7. Results so far (local, real numbers)
| Suite | Passed | Expected-fail (known bugs) | Unexpected failures |
|---|---|---|---|
| Scanner | 259 | 23 | 0 |
| API | 320 | 53 | 0 (stable on 2 runs) |
| E2E + a11y | 117 (105 normal + 12 `test.fail` known bugs) | — | 0 (stable on 2 runs) |

CI (GitHub Actions) run #1 on the Docker Compose stack passed (lint job and tests job both green): https://github.com/Abhishek-m-07/qa-sample-app/actions/runs/48110004363

## 8. Risks, assumptions and limitations
- Local runs used a dev server (Vite, StrictMode) rather than the nginx image, so tests avoid absolute request counts; CI exercises the Docker build.
- Spec ambiguities (Azure `ports` list form, non-boolean `disabled` on GCP rules) are not asserted either way.
- E2E logins share TOTP windows with API tests; they run sequentially to avoid code collisions (matters once BUG-007 is fixed).
- Chromium only; no mobile or cross-browser coverage.
- Coverage is measured by requirement/risk, not by code-coverage percentage.
