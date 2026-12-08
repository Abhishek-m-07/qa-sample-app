# Release Recommendation — `rc-2.4.0`

## Decision: **NO-GO**

The release candidate should not ship in its current state. Two defects let one customer read or destroy another's data or work, and several more affect the correctness of the security findings the product exists to produce.

## Blocking defects (must fix before release)
| ID | Impact |
|---|---|
| **BUG-005** (Critical) | Any signed-in user can download another tenant's findings CSV (cross-tenant disclosure). |
| BUG-006 | A *viewer* can delete scans (authorisation bypass). |
| BUG-017 | "Cancel" in the delete dialog deletes the scan (irreversible data loss). |
| BUG-019 | After sign-out, the next user briefly sees the previous tenant's scans. |
| BUG-018 | Stored XSS in the finding details dialog. |
| BUG-007 | MFA codes can be replayed. |
| BUG-001, BUG-003 | Scanner reports world-open IPv6 security groups as PASS and can drop findings after one bad record, so scores are overstated. |
| BUG-013, BUG-015 | Wrong filtered totals / broken pagination; deleted scans leave orphan data behind. |

## Acceptable to ship with a documented waiver (fix next)
BUG-002, 010, 011, 012, 014, 020 (Medium); BUG-008 (mitigated: uploads are stored under generated names), BUG-009, BUG-016 (Low); BUG-004 (judgement call, needs spec confirmation).

## Evidence
- 772 automated tests ran locally with **0 unexpected failures**: 684 passed normally and 88 are expected failures for confirmed defects (scanner 259 / 23, API 320 / 53, UI 105 / 12). Every "expected-fail" is a confirmed defect (strict xfail), so the numbers are not hiding unknown failures.
- Every defect above was reproduced against the running system and has a regression test.
- CI run #1 on the Docker Compose stack was green: https://github.com/Abhishek-m-07/qa-sample-app/actions/runs/48110004363. **Not verified:** stability over repeated CI runs (only one run so far); no performance, load, cross-browser or penetration testing was done.

## Conditions to move to GO
1. Fix all blocking defects; their tests will XPASS, then remove the markers.
2. Re-run all suites and CI green on two consecutive runs.
3. Owner sign-off on the waived Medium/Low items.
4. Pre-production: replace the default signing secret and restrict CORS (observations in `BUG_REPORTS.md`).
