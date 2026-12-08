# Bug Reports

All defects below were **reproduced against the running system** by the automated suite (nothing here is inferred from reading code alone; where the source line is cited it is only a root-cause hypothesis). Each one is pinned by a strict-xfail test (`@pytest.mark.xfail(strict=True)` / Playwright `test.fail`), so the suite goes red (XPASS) the day the bug is fixed and the marker must then be removed. Run every E2E known-bug test as a real failure with `RUNXFAIL=1`.

**Environment (all bugs):** SUT from this repo, uvicorn `127.0.0.1:8000` + Vite dev `127.0.0.1:3000`, local SQLite; Chromium via Playwright 1.65; seed accounts from `qa.env.example`.
**Severity** = impact on users/data. **Priority** = fix order.

## Summary

| ID | Title | Severity | Priority | Component | Regression test |
|---|---|---|---|---|---|
| BUG-005 | `findings.csv` serves another tenant's scan | Critical | P0 | API / tenancy | `tests/api/test_tenant_isolation.py` |
| BUG-006 | Viewer can delete scans | High | P1 | API / RBAC | `tests/api/test_rbac.py`, `tests/e2e/tests/auth/tenant-and-roles.spec.ts` |
| BUG-007 | TOTP code replay accepted | High | P1 | API / MFA | `tests/api/test_mfa.py` |
| BUG-013 | Findings `total` ignores filters | High | P1 | API (+UI pagination) | `tests/api/test_findings.py`, `tests/e2e/tests/scans/scan-details.spec.ts` |
| BUG-015 | Delete scan leaves orphan findings | High | P1 | DB | `tests/api/test_database.py` |
| BUG-018 | Stored XSS in finding details | High | P1 | UI | `tests/e2e/tests/scans/scan-details.spec.ts` |
| BUG-019 | Sign-out leaves previous tenant's scans cached | High | P1 | UI / tenancy | `tests/e2e/tests/auth/tenant-and-roles.spec.ts` |
| BUG-017 | Delete dialog "Cancel" deletes the scan | High | P1 | UI | `tests/e2e/tests/scans/scans-page.spec.ts` |
| BUG-001 | AWS-EC2-01 ignores IPv6 `::/0` | High | P1 | Scanner | `tests/scanner/test_aws_ec2.py` |
| BUG-003 | One malformed record aborts the whole collection | High | P2 | Scanner | `tests/scanner/test_scoring_resilience.py` |
| BUG-002 | AWS-IAM-01 flags a key at exactly 90 days | Medium | P2 | Scanner | `tests/scanner/test_aws_iam.py` |
| BUG-010 | No 413 for uploads over the size limit | Medium | P2 | API / uploads | `tests/api/test_uploads.py` |
| BUG-011 | Any JSON accepted as a snapshot | Medium | P2 | API / uploads | `tests/api/test_uploads.py` |
| BUG-012 | No 409 when account already has a RUNNING scan | Medium | P2 | API / scans | `tests/api/test_scans.py` |
| BUG-014 | Severity filter is case-sensitive | Medium | P3 | API | `tests/api/test_findings.py` |
| BUG-020 | Filter `<select>`s have no accessible name | Medium (axe: critical) | P2 | UI / a11y | `tests/e2e/tests/a11y/axe.spec.ts` |
| BUG-008 | Presign accepts traversal/separator filenames | Medium (mitigated) | P3 | API / uploads | `tests/api/test_uploads.py` |
| BUG-009 | Filename not URL-encoded in `upload_url` | Low | P3 | API / uploads | `tests/api/test_uploads.py` |
| BUG-016 | Non-ASCII-digit MFA code returns 500 | Low | P3 | API / MFA | `tests/api/test_mfa.py` |
| BUG-004 | Collector stores `ClientError`, not `AccessDenied` | Low (judgement call) | P4 | Scanner / collector | `tests/scanner/test_aws_collector.py` |

---

## BUG-005 — `findings.csv` serves another tenant's scan
- **Severity / Priority:** Critical / P0. **Component:** `GET /api/scans/{id}/findings.csv`.
- **Preconditions:** a completed scan owned by tenant Acme; a signed-in user of tenant Globex.
- **Steps:** 1) Acme admin creates a scan, note `scan_id`. 2) As Globex user call `GET /api/scans/{scan_id}/findings.csv`.
- **Expected:** 404 (same as `/findings` and `/scans/{id}` for a foreign scan).
- **Actual:** 200 with the full CSV of Acme's findings.
- **Evidence:** the JSON endpoints return 404 for the same id; only the CSV route leaks. Cross-tenant data disclosure.
- **Root-cause hypothesis:** the CSV handler (main.py ~L271) skips the tenant-scoped scan lookup the other routes use.
- **Regression:** `test_tenant_isolation.py` (two tests marked `BUG_005`).

## BUG-006 — Viewer can delete scans
- **Severity / Priority:** High / P1. **Component:** `DELETE /api/scans/{id}`, scan list UI.
- **Preconditions:** viewer-role user in the same tenant as an existing scan.
- **Steps:** as viewer, `DELETE /api/scans/{id}` (or click Delete in the UI).
- **Expected:** 403; the UI should not offer Delete to viewers.
- **Actual:** 204, scan deleted; the UI shows the Delete button to viewers.
- **Root cause (hypothesis):** missing role check on the delete route.
- **Regression:** `test_rbac.py`; E2E `tenant-and-roles.spec.ts` (`knownBug('BUG-006')`).

## BUG-007 — TOTP code replay accepted
- **Severity / Priority:** High / P1. **Component:** `POST /api/auth/login` + `/api/auth/mfa`.
- **Preconditions:** MFA user; a valid code that was already used successfully.
- **Steps:** 1) Login + MFA with code C (200). 2) Login again and submit the same C inside its validity window.
- **Expected:** 401 — a TOTP code is single-use (RFC 6238 §5.2).
- **Actual:** 200, a second token is issued.
- **Impact:** an observed/phished code can be replayed within ~90 s (±1 step window).
- **Root cause (hypothesis):** no "last used step" is stored per user.
- **Regression:** `test_mfa.py` (`BUG_007`). The suite uses a never-reuse code generator so other tests are unaffected.

## BUG-013 — Findings `total` ignores filters
- **Severity / Priority:** High / P1. **Component:** `GET /api/scans/{id}/findings`, scan-details pagination.
- **Steps:** on the Acme scan (26 findings, 10 FAIL) call `/findings?status=FAIL`.
- **Expected:** `total == 10`.
- **Actual:** `items` has 10 rows but `total == 26`. In the UI the range reads "of 26" and **Next** stays enabled on a single filtered page, leading to empty pages.
- **Root cause (hypothesis):** `total` computed from the unfiltered count query.
- **Regression:** `test_findings.py` (3 tests); E2E `scan-details.spec.ts` (2 tests).

## BUG-015 — Deleting a scan leaves orphan findings
- **Severity / Priority:** High / P1. **Component:** SQLite schema / delete.
- **Steps:** create a scan (26 findings), delete it, then query `findings` directly in the DB (read-only, via `DB_PATH`).
- **Expected:** 0 rows for that `scan_id`.
- **Actual:** 26 orphan rows remain; data grows forever and deleted-tenant data is retained.
- **Root cause (hypothesis):** `ON DELETE CASCADE` declared but `PRAGMA foreign_keys=ON` is never set per connection (SQLite default is OFF).
- **Regression:** `test_database.py` (`BUG_015`, 2 tests).

## BUG-018 — Stored XSS in finding details
- **Severity / Priority:** High / P1. **Component:** `FindingDetailsDialog.tsx` (L41).
- **Preconditions:** a finding whose `resource_description` contains HTML (e.g. `<img src=x onerror=...>`), reachable through a user-supplied snapshot.
- **Steps:** open that finding's details dialog.
- **Expected:** text is shown literally.
- **Actual:** the markup is injected and its handler executes (the test proves it with a harmless in-page flag, no network call).
- **Root cause:** `dangerouslySetInnerHTML={{ __html: finding.resource_description }}`.
- **Regression:** `scan-details.spec.ts` (`knownBug('BUG-018')`).

## BUG-019 — Sign-out leaves the previous tenant's scans cached
- **Severity / Priority:** High / P1. **Component:** frontend data cache / auth.
- **Steps:** sign in as Acme (scans list loaded), sign out, sign in as Globex.
- **Expected:** Globex only ever sees Globex scans.
- **Actual:** Acme's cached scans are rendered first, then replaced after the refetch (cross-tenant disclosure on a shared device).
- **Root cause (hypothesis):** the in-memory query cache is not cleared on sign-out.
- **Regression:** `tenant-and-roles.spec.ts` (`knownBug('BUG-019')`).

## BUG-017 — Delete dialog "Cancel" deletes the scan
- **Severity / Priority:** High / P1 (irreversible data loss). **Component:** `DeleteConfirmationDialog`.
- **Steps:** Scans page → Delete on a scan → click **Cancel**.
- **Expected:** dialog closes, scan remains.
- **Actual:** the scan is deleted.
- **Root cause (hypothesis):** Cancel is wired to the confirm handler.
- **Regression:** `scans-page.spec.ts` (`knownBug('BUG-017')`).

## BUG-001 — AWS-EC2-01 ignores IPv6 `::/0`
- **Severity / Priority:** High / P1. **Component:** `app/checks.py` (`INTERNET_CIDRS`, L11).
- **Steps:** evaluate a security group with an ingress rule for 22 (or 3389, or all protocols) from `::/0`.
- **Expected:** FAIL (world-open). **Actual:** PASS. The seeded Acme group `sg-acme-ssh-v6` is therefore wrongly passed, and the Acme score is overstated.
- **Root cause:** `INTERNET_CIDRS = ("0.0.0.0/0",)` while the GCP list correctly has both (`GCP_INTERNET_CIDRS`).
- **Regression:** `test_aws_ec2.py` (3 cases), `test_acme_inventory.py`, `test_aws_collector.py` (moto), `test_scans.py` (end-to-end through the API).

## BUG-003 — One malformed record aborts the whole collection
- **Severity / Priority:** High / P2. **Component:** `run_collection` (`try` around the loop, ~L335).
- **Steps:** run a collection with one resource missing a required key between two valid ones.
- **Expected:** the bad record becomes CANNOT_SCAN; the others are still evaluated.
- **Actual:** the rest of the collection after the bad record is lost, so a single bad record hides real FAIL findings.
- **Regression:** `test_scoring_resilience.py` (3 tests marked `BUG_003`).

## BUG-002 — AWS-IAM-01 flags a key at exactly 90 days
- **Severity / Priority:** Medium / P2. **Component:** `app/checks.py`, IAM key age.
- **Steps:** access key created exactly 90 days before `snapshot_taken_at`.
- **Expected:** PASS (policy: older than 90 days fails). **Actual:** FAIL (`>=` instead of `>`). Seeded key `deploy-bot` is affected.
- **Regression:** `test_aws_iam.py`, `test_acme_inventory.py`, `test_scoring_resilience.py`, `test_aws_collector.py`, `test_scans.py`.

## BUG-010 — No 413 for oversized uploads
- **Severity / Priority:** Medium / P2. **Component:** `PUT` upload content.
- **Steps:** presign, then PUT a body larger than the advertised `max_bytes` (5 MiB).
- **Expected:** 413. **Actual:** 200, body stored. Disk-exhaustion vector.
- **Regression:** `test_uploads.py` (`BUG_010`).

## BUG-011 — Any JSON accepted as a snapshot
- **Severity / Priority:** Medium / P2. **Component:** `PUT` upload content.
- **Steps:** PUT `{"hello": "world"}` (or `[]`).
- **Expected:** 400/422 (not a snapshot). **Actual:** 200; the failure only surfaces later when a scan on it is created.
- **Regression:** `test_uploads.py` (2 tests).

## BUG-012 — No 409 when the account already has a RUNNING scan
- **Severity / Priority:** Medium / P2. **Component:** `POST /api/scans`.
- **Steps:** start a scan, immediately start a second one for the same account.
- **Expected:** 409. **Actual:** 202; duplicate concurrent scans.
- **Regression:** `test_scans.py` (3 tests marked `BUG_012`).

## BUG-014 — Severity filter is case-sensitive
- **Severity / Priority:** Medium / P3. **Component:** `/findings?severity=`.
- **Steps:** `severity=HIGH` vs `severity=high`.
- **Expected:** same result (or a documented 422). **Actual:** the lower-case value silently returns zero rows.
- **Regression:** `test_findings.py` (`BUG_014`).

## BUG-020 — Filter `<select>`s have no accessible name
- **Severity / Priority:** Medium (axe impact: critical, rule `select-name`) / P2. **Component:** scan-details filters, WCAG 4.1.2 / 1.3.1.
- **Steps:** open a scan's details page and run axe, or look up the selects by accessible name.
- **Expected:** each select has a programmatic label. **Actual:** the label is a bare `<span>`; screen readers announce an unlabeled combobox.
- **Regression:** `axe.spec.ts` (2 axe tests + 4 accessible-name tests). Only this rule fails; all other audited routes/dialogs are clean at WCAG 2.0/2.1 A and AA.

## BUG-008 — Presign accepts traversal / separator filenames
- **Severity / Priority:** Medium (mitigated) / P3. **Component:** `POST /api/uploads/presign`.
- **Steps:** presign with `filename = "../../etc/x.json"` or `a/b.json`.
- **Expected:** 422. **Actual:** 201.
- **Honest impact:** the server stores the content under a generated `upl_<hex>.json` name, so no path traversal on disk was observed (`test_database.py` proves this). It is an input-validation gap and a defence-in-depth issue, not an exploitable file write today. That is why it is Medium and not High.
- **Regression:** `test_uploads.py` (`BUG_008`).

## BUG-009 — Filename not URL-encoded in `upload_url`
- **Severity / Priority:** Low / P3. **Component:** presign response.
- **Steps:** presign with filename `x.json&evil=1`.
- **Expected:** encoded in `upload_url`. **Actual:** inserted raw, so extra query parameters can be injected into the returned URL.
- **Regression:** `test_uploads.py` (`BUG_009`).

## BUG-016 — Non-ASCII-digit MFA code returns 500
- **Severity / Priority:** Low / P3. **Component:** `POST /api/auth/mfa`.
- **Steps:** submit a code made of e.g. Arabic-Indic digits (`"١٢٣٤٥٦"`).
- **Expected:** 401 (or 422). **Actual:** 500 unhandled error. No auth bypass, but an unauthenticated crash path and noisy logs.
- **Regression:** `test_mfa.py` (`BUG_016`).

## BUG-004 — Collector stores `ClientError`, not `AccessDenied`
- **Severity / Priority:** Low / P4. **Component:** `app/aws_collector.py`.
- **Steps:** with moto, make a collection call return AccessDenied.
- **Expected (my reading):** the recorded error reason carries the AWS code `AccessDenied`. **Actual:** it records the exception class name `ClientError`.
- **Caveat:** this is a **judgement call**. The spec does not state exactly what the field must hold, so it may be intended. Reported because the class name loses the one fact a user needs (permission vs. throttling). Easy to downgrade to "question for the dev" if the spec confirms the current behaviour.
- **Regression:** `test_aws_collector.py` (inline strict xfail).

---

## Observations (not filed as bugs — unverified impact or spec-ambiguous)
- CORS is `*`.
- No rate limit on password login (only the MFA step locks out after 5 failures/60 s).
- The SUT ships a hardcoded default signing secret (`MG_SECRET_KEY`); acceptable for staging, must not reach production.
- Azure NSG `ports` given as a list and a non-boolean `disabled` on GCP firewall rules are ambiguous in the spec; tests avoid asserting either way.
