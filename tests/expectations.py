"""Expected scan results for the shipped inventories, derived BY HAND from the specification and the
data files (never from the SUT's output), so they can act as an oracle for scanner AND API tests.

Pure data: no imports from the application.  Snapshot time for both files: 2026-11-01T00:00:00Z.
Key: (check_id, account_id, resource_id)  ->  status.   resource_id None == account-level CANNOT_SCAN.
"""

ACME_PROD = "445566778899"
ACME_SBX = "998877665544"
ACME_AZ = "3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21"
ACME_GCP = "acme-gcp-platform"
GLOBEX_PROD = "102030405060"

ACME_EXPECTED: dict[tuple[str, str, str | None], str] = {
    # AWS-S3-01 (HIGH)
    ("AWS-S3-01", ACME_PROD, "acme-prod-assets"): "PASS",
    ("AWS-S3-01", ACME_PROD, "acme-public-exports"): "FAIL",  # two flags false
    ("AWS-S3-01", ACME_PROD, "acme-audit-logs"): "FAIL",  # public_access_block null
    ("AWS-S3-01", ACME_SBX, "acme-sandbox-artifacts"): "PASS",
    # AWS-EC2-01 (CRITICAL)
    ("AWS-EC2-01", ACME_PROD, "sg-acme-web-01"): "PASS",  # 443 only
    ("AWS-EC2-01", ACME_PROD, "sg-acme-ssh-v6"): "FAIL",  # 22 from ::/0
    ("AWS-EC2-01", ACME_PROD, "sg-acme-range-rdp"): "FAIL",  # 3380-3400 contains 3389
    ("AWS-EC2-01", ACME_PROD, "sg-acme-corp-ssh"): "PASS",  # 22 from 198.51.100.0/24
    ("AWS-EC2-01", ACME_PROD, "sg-acme-udp-dns"): "PASS",  # udp
    ("AWS-EC2-01", ACME_PROD, "sg-acme-all-open"): "FAIL",  # protocol -1 from 0.0.0.0/0
    ("AWS-EC2-01", ACME_SBX, "sg-sbx-bad-port"): "CANNOT_SCAN",  # from_port "ssh"
    # AWS-IAM-01 (MEDIUM): snapshot 2026-11-01T00:00:00Z
    ("AWS-IAM-01", ACME_PROD, "deploy-bot"): "PASS",  # created 2026-08-03T00:00:00Z => exactly 90d
    ("AWS-IAM-01", ACME_PROD, "legacy-sync"): "FAIL",  # 2026-08-02T23:59:59Z => 90d + 1s
    ("AWS-IAM-01", ACME_PROD, "ex-vendor"): "PASS",  # Inactive key
    ("AWS-IAM-01", ACME_SBX, None): "CANNOT_SCAN",  # errors.iam_users = AccessDenied
    # AZ-NSG-01 (CRITICAL)
    ("AZ-NSG-01", ACME_AZ, "nsg-app-tier"): "PASS",
    ("AZ-NSG-01", ACME_AZ, "nsg-bastion-open"): "FAIL",
    ("AZ-NSG-01", ACME_AZ, "nsg-egress-deny"): "PASS",  # Deny inbound + Outbound allow
    # GCP-GCS-01 (HIGH)
    ("GCP-GCS-01", ACME_GCP, "acme-gcp-media"): "FAIL",  # allUsers
    ("GCP-GCS-01", ACME_GCP, "acme-gcp-warehouse"): "PASS",
    # GCP-GCS-02 (LOW)
    ("GCP-GCS-02", ACME_GCP, "acme-gcp-media"): "PASS",
    ("GCP-GCS-02", ACME_GCP, "acme-gcp-warehouse"): "FAIL",
    # GCP-VPC-01 (CRITICAL)
    ("GCP-VPC-01", ACME_GCP, "fw-iap-ssh"): "PASS",  # source is IAP range
    ("GCP-VPC-01", ACME_GCP, "fw-vendor-rdp"): "FAIL",
    ("GCP-VPC-01", ACME_GCP, "fw-legacy-disabled"): "PASS",  # disabled
    ("GCP-VPC-01", ACME_GCP, "fw-outbound-ssh"): "PASS",  # EGRESS
}

GLOBEX_EXPECTED: dict[tuple[str, str, str | None], str] = {
    ("AWS-S3-01", GLOBEX_PROD, "globex-backups-private"): "PASS",
    ("AWS-EC2-01", GLOBEX_PROD, "sg-globex-ssh-open"): "FAIL",
}

SEVERITY = {
    "AWS-S3-01": "HIGH",
    "AWS-EC2-01": "CRITICAL",
    "AWS-IAM-01": "MEDIUM",
    "AZ-NSG-01": "CRITICAL",
    "GCP-GCS-01": "HIGH",
    "GCP-GCS-02": "LOW",
    "GCP-VPC-01": "CRITICAL",
}


def tally(expected):
    counts = {"PASS": 0, "FAIL": 0, "CANNOT_SCAN": 0}
    fail_by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for (check_id, _acct, _res), status in expected.items():
        counts[status] += 1
        if status == "FAIL":
            fail_by_sev[SEVERITY[check_id]] += 1
    return counts, fail_by_sev


def score(passed, failed):
    """round-half-up to 1 decimal, None when nothing scorable."""
    total = passed + failed
    if total == 0:
        return None
    from decimal import ROUND_HALF_UP, Decimal

    return float((Decimal(100 * passed) / Decimal(total)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def account_scores(expected):
    out: dict[str, float | None] = {}
    for acct in {a for (_c, a, _r) in expected}:
        p = sum(1 for (_c, a, _r), s in expected.items() if a == acct and s == "PASS")
        f = sum(1 for (_c, a, _r), s in expected.items() if a == acct and s == "FAIL")
        out[acct] = score(p, f)
    return out
