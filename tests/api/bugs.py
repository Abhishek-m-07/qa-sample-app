"""Strict-xfail markers for defects confirmed by running the suite against the SUT (see BUG_REPORTS.md).

strict=True: when a bug is fixed the test XPASSes -> CI goes red until the marker is removed, so the
suite can never silently drift away from reality.
"""

import pytest


def bug(bug_id: str, text: str):
    return pytest.mark.xfail(strict=True, reason=f"{bug_id}: {text}")


BUG_005 = bug("BUG-005", "GET /findings.csv serves another tenant's scan (200 instead of 404)")
BUG_006 = bug("BUG-006", "viewer can DELETE /api/scans/{id} (204 instead of 403)")
BUG_007 = bug("BUG-007", "a TOTP code is accepted again on a new challenge (replay not rejected)")
BUG_008 = bug("BUG-008", "presign accepts path-traversal / separator filenames (201 instead of 422)")
BUG_009 = bug("BUG-009", "presign embeds the filename unencoded in upload_url (query-parameter injection)")
BUG_010 = bug("BUG-010", "PUT content > max_bytes is accepted (200 instead of 413)")
BUG_011 = bug("BUG-011", "PUT content accepts any JSON, not only a valid snapshot (200 instead of 400/422)")
BUG_012 = bug(
    "BUG-012", "second scan on an account that already has a RUNNING scan is accepted (202 instead of 409)"
)
BUG_013 = bug("BUG-013", "findings `total` ignores filters (counts the whole scan)")
BUG_014 = bug("BUG-014", "findings `severity` filter is case-sensitive")
BUG_015 = bug(
    "BUG-015", "DELETE scan leaves its findings behind in SQLite (foreign-key cascade not enforced)"
)
BUG_016 = bug("BUG-016", "MFA code made of non-ASCII digits crashes the server (500 instead of 401)")
# scanner bugs surface through the API as well
BUG_001 = bug("BUG-001", "AWS-EC2-01 ignores IPv6 ::/0")
BUG_002 = bug("BUG-002", "AWS-IAM-01 fails a key aged exactly 90 days")
