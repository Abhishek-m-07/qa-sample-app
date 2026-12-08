"""Verifies the shipped Acme / Globex inventories against hand-derived expectations (tests/expectations.py).

Each resource is its own test case so that one defect only turns its own row red.
"""

import pytest
from _helpers import BUG_001, BUG_002, load_inventory
from app.checks import scan_snapshot
from expectations import ACME_EXPECTED, GLOBEX_EXPECTED, account_scores, score, tally

KNOWN_BUGS = {
    ("AWS-EC2-01", "445566778899", "sg-acme-ssh-v6"): BUG_001,
    ("AWS-IAM-01", "445566778899", "deploy-bot"): BUG_002,
}


@pytest.fixture(scope="module")
def acme_findings():
    snap = load_inventory("acme")
    return scan_snapshot(snap, [a["account_id"] for a in snap["accounts"]], workers=4)


@pytest.fixture(scope="module")
def globex_findings():
    snap = load_inventory("globex")
    return scan_snapshot(snap, [a["account_id"] for a in snap["accounts"]], workers=4)


def as_map(findings):
    return {(f.check_id, f.account_id, f.resource_id): f for f in findings}


@pytest.mark.scanner
@pytest.mark.parametrize(
    ("key", "expected"),
    [
        pytest.param(k, v, marks=KNOWN_BUGS.get(k, ()), id="|".join(str(p) for p in k))
        for k, v in ACME_EXPECTED.items()
    ],
)
def test_acme_finding_status(acme_findings, key, expected):
    actual = as_map(acme_findings).get(key)
    assert actual is not None, f"no finding emitted for {key}"
    assert actual.status == expected, actual.details


@pytest.mark.scanner
def test_acme_emits_exactly_the_expected_findings(acme_findings):
    """No extra, no missing findings (26 = 14 PASS + 10 FAIL + 2 CANNOT_SCAN)."""
    assert set(as_map(acme_findings)) == set(ACME_EXPECTED)
    assert len(acme_findings) == len(ACME_EXPECTED) == 26


@pytest.mark.scanner
def test_acme_status_totals(acme_findings):
    counts, _ = tally(ACME_EXPECTED)
    assert counts == {"PASS": 14, "FAIL": 10, "CANNOT_SCAN": 2}  # sanity-check the oracle itself
    actual = {s: sum(1 for f in acme_findings if f.status == s) for s in counts}
    assert actual == counts


@BUG_001
@BUG_002
@pytest.mark.scanner
def test_acme_fail_by_severity(acme_findings):
    _, expected = tally(ACME_EXPECTED)
    assert expected == {"CRITICAL": 5, "HIGH": 3, "MEDIUM": 1, "LOW": 1}
    actual = dict.fromkeys(expected, 0)
    for f in acme_findings:
        if f.status == "FAIL":
            actual[f.severity] += 1
    assert actual == expected


@pytest.mark.scanner
def test_acme_overall_and_account_scores(acme_findings):
    counts, _ = tally(ACME_EXPECTED)
    assert score(counts["PASS"], counts["FAIL"]) == 58.3
    expected = account_scores(ACME_EXPECTED)
    assert expected == {
        "445566778899": 50.0,
        "998877665544": 100.0,  # only PASS findings; CANNOT_SCAN excluded
        "3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21": 66.7,
        "acme-gcp-platform": 62.5,
    }
    for acct, exp in expected.items():
        p = sum(1 for f in acme_findings if f.account_id == acct and f.status == "PASS")
        f_ = sum(1 for f in acme_findings if f.account_id == acct and f.status == "FAIL")
        assert score(p, f_) == exp, acct


@pytest.mark.scanner
def test_acme_sandbox_iam_error_becomes_account_level_cannot_scan(acme_findings):
    f = as_map(acme_findings)[("AWS-IAM-01", "998877665544", None)]
    assert f.status == "CANNOT_SCAN"
    assert "AccessDenied" in f.details


@pytest.mark.scanner
def test_acme_xss_probe_description_is_carried_verbatim(acme_findings):
    """The engine must store the untrusted string untouched; escaping is the renderer's job (see E2E)."""
    f = as_map(acme_findings)[("GCP-VPC-01", "acme-gcp-platform", "fw-vendor-rdp")]
    assert f.resource_description == "<img src=x onerror=alert('xss-probe')> vendor temp rule"


@pytest.mark.scanner
@pytest.mark.parametrize(
    ("key", "expected"),
    [pytest.param(k, v, id="|".join(str(p) for p in k)) for k, v in GLOBEX_EXPECTED.items()],
)
def test_globex_finding_status(globex_findings, key, expected):
    assert as_map(globex_findings)[key].status == expected


@pytest.mark.scanner
def test_globex_score_is_50(globex_findings):
    assert len(globex_findings) == 2
    assert account_scores(GLOBEX_EXPECTED) == {"102030405060": 50.0}
