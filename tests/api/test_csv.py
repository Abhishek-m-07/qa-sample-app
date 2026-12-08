"""GET /api/scans/{id}/findings.csv: full filtered export (not the current page) and formula-injection escaping.

Spec: cells starting with =, +, -, @, TAB or CR are prefixed with ' so spreadsheets never evaluate them.
"""

import csv
import io

import pytest
from support import FINDING_FIELDS, aws_account, bucket, make_upload, snapshot, wait_terminal

pytestmark = pytest.mark.api
TAB, CR = chr(9), chr(13)
DANGEROUS = ["=", "+", "-", "@", TAB, CR]


def parse(response) -> list[dict]:
    assert response.status_code == 200, response.text
    return list(csv.DictReader(io.StringIO(response.text, newline="")))


def csv_url(scan):
    return f"/api/scans/{scan['id']}/findings.csv"


# ----------------------------------------------------------------------- format & scope
def test_csv_headers_and_download_metadata(acme_admin, acme_scan):
    r = acme_admin.get(csv_url(acme_scan))
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert (
        "attachment" in r.headers["content-disposition"]
        and acme_scan["id"] in r.headers["content-disposition"]
    )
    assert next(csv.reader(io.StringIO(r.text))) == FINDING_FIELDS


def test_csv_contains_every_finding_not_just_one_page(acme_admin, acme_scan):
    rows = parse(acme_admin.get(csv_url(acme_scan), params={"page": 2, "page_size": 5}))
    assert len(rows) == 26, "export must ignore page / page_size"


@pytest.mark.parametrize(
    ("params", "expected_rows"),
    [({"status": "FAIL"}, 10), ({"status": "pass"}, 14), ({"status": "CANNOT_SCAN"}, 2), ({"provider": "gcp"}, 8),
     ({"account_id": "acme-gcp-platform", "status": "FAIL"}, 3), ({"check_id": "aws-s3-01"}, 4), ({"status": "NOPE"}, 0)],
)  # fmt: skip
def test_csv_applies_the_same_filters_as_the_findings_endpoint(acme_admin, acme_scan, params, expected_rows):
    rows = parse(acme_admin.get(csv_url(acme_scan), params=params))
    assert len(rows) == expected_rows
    api_total = len(
        acme_admin.get(f"/api/scans/{acme_scan['id']}/findings", params={**params, "page_size": 100}).json()[
            "items"
        ]
    )
    assert api_total == expected_rows


def test_csv_rows_match_api_items_and_keep_sort_order(acme_admin, acme_scan):
    api_items = acme_admin.get(f"/api/scans/{acme_scan['id']}/findings", params={"page_size": 100}).json()[
        "items"
    ]
    rows = parse(acme_admin.get(csv_url(acme_scan)))
    assert [r["id"] for r in rows] == [str(i["id"]) for i in api_items]
    assert [(r["check_id"], r["status"]) for r in rows] == [(i["check_id"], i["status"]) for i in api_items]


def test_csv_null_values_are_empty_cells(acme_admin, acme_scan):
    rows = parse(
        acme_admin.get(csv_url(acme_scan), params={"check_id": "AWS-IAM-01", "status": "CANNOT_SCAN"})
    )
    assert rows[0]["resource_id"] == "" and rows[0]["region"] == ""


def test_csv_requires_authentication(anon, acme_scan):
    assert anon.get(csv_url(acme_scan)).status_code == 401


# ----------------------------------------------------------------------- injection
@pytest.fixture(scope="module")
def hostile_scan(acme_admin):
    """A scan over an uploaded snapshot whose resource names / regions / descriptions start with every
    dangerous prefix, plus an Azure rule whose NAME leaks into `details` (which starts with the rule name)."""
    from support import ScanFactory

    names = {p: p + "SUM(1+1)" for p in DANGEROUS}
    buckets = [
        bucket(f"{names[p]}", good=False, description=f"{names[p]} desc", region=f"{names[p]}-region")
        for p in DANGEROUS
    ]
    aws = aws_account("hostile-aws", {"s3_buckets": buckets})
    azure = {
        "provider": "azure",
        "account_id": "hostile-az",
        "name": "hostile-az",
        "errors": {},
        "resources": {
            "network_security_groups": [
                {
                    "name": "nsg-1",
                    "rules": [
                        {
                            "name": '=HYPERLINK("http://evil")',
                            "direction": "Inbound",
                            "access": "Allow",
                            "protocol": "Tcp",
                            "source": "*",
                            "destination_ports": "22",
                        }  # fmt: skip
                    ],
                }
            ]
        },
    }
    snap = snapshot(aws, azure)
    factory = ScanFactory()
    upload_id = make_upload(acme_admin, snap)
    r = factory.start(acme_admin, {"upload_id": upload_id})
    assert r.status_code == 202
    scan = wait_terminal(acme_admin, r.json()["id"])
    yield scan, names
    factory.cleanup()


@pytest.mark.parametrize("prefix", DANGEROUS, ids=["equals", "plus", "minus", "at", "tab", "carriage-return"])
@pytest.mark.parametrize("column", ["resource_id", "region", "resource_description"])
def test_formula_prefixes_are_escaped_with_a_quote(acme_admin, hostile_scan, prefix, column):
    scan, names = hostile_scan
    rows = parse(acme_admin.get(csv_url(scan), params={"account_id": "hostile-aws"}))
    original = {
        "resource_id": names[prefix],
        "region": names[prefix] + "-region",
        "resource_description": names[prefix] + " desc",
    }[column]
    cells = [r[column] for r in rows]
    assert "'" + original in cells, f"{column}: expected escaped cell, got {cells!r}"
    assert original not in cells, f"{column}: raw dangerous cell leaked"


def test_no_cell_in_the_whole_export_starts_with_a_formula_character(acme_admin, hostile_scan):
    scan, _ = hostile_scan
    rows = parse(acme_admin.get(csv_url(scan)))
    assert len(rows) >= 7
    for row in rows:
        for column, value in row.items():
            assert not value.startswith(tuple(DANGEROUS)), f"{column}={value!r}"


def test_formula_in_details_derived_from_rule_name_is_escaped(acme_admin, hostile_scan):
    """details = '<rule name> allows inbound ...': attacker-controlled text lands at the START of the cell."""
    scan, _ = hostile_scan
    rows = parse(acme_admin.get(csv_url(scan), params={"account_id": "hostile-az"}))
    assert rows[0]["status"] == "FAIL"
    assert rows[0]["details"].startswith("'=HYPERLINK")


def test_escaping_does_not_touch_harmless_cells(acme_admin, acme_scan):
    rows = parse(acme_admin.get(csv_url(acme_scan)))
    assert all(not r["check_id"].startswith("'") and not r["status"].startswith("'") for r in rows)
    assert any(r["resource_id"] == "acme-prod-assets" for r in rows)


def test_commas_quotes_and_newlines_survive_a_csv_round_trip(acme_admin, scan_factory):
    nasty = 'a,"b"\nc;d'
    upload_id = make_upload(
        acme_admin,
        snapshot(aws_account("roundtrip", {"s3_buckets": [bucket("rt", good=False, description=nasty)]})),
    )
    r = scan_factory.start(acme_admin, {"upload_id": upload_id})
    scan = wait_terminal(acme_admin, r.json()["id"])
    rows = parse(acme_admin.get(csv_url(scan)))
    assert rows[0]["resource_description"] == nasty


def test_xss_probe_is_exported_as_plain_text_with_download_headers(acme_admin, acme_scan):
    """The <img onerror> payload is data: it must travel as text/csv attachment, never as renderable HTML."""
    r = acme_admin.get(csv_url(acme_scan), params={"check_id": "GCP-VPC-01"})
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    assert "<img src=x onerror=alert('xss-probe')> vendor temp rule" in r.text
