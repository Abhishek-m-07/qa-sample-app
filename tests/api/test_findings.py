"""GET /api/scans/{id}/findings: filters (case-insensitive), `total`, sorting, pagination, response schema.

Filter tests compare the server's answer with a client-side filter of the server's own *unfiltered* list, so a
scanner defect (BUG-001/002) can never make a filter test fail for the wrong reason.
"""

import pytest
from bugs import BUG_013, BUG_014
from jsonschema import Draft202012Validator
from support import FINDING_FIELDS, all_findings, sort_key

pytestmark = pytest.mark.api

FINDING_SCHEMA = Draft202012Validator(
    {
        "type": "object",
        "required": FINDING_FIELDS,
        "additionalProperties": False,
        "properties": {
            "id": {"type": "integer"},
            "scan_id": {"type": "string"},
            "check_id": {"type": "string"},
            "title": {"type": "string"},
            "provider": {"enum": ["aws", "azure", "gcp"]},
            "account_id": {"type": "string"},
            "region": {"type": ["string", "null"]},
            "resource_id": {"type": ["string", "null"]},
            "status": {"enum": ["PASS", "FAIL", "CANNOT_SCAN"]},
            "severity": {"enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
            "details": {"type": "string"},
            "resource_description": {"type": ["string", "null"]},
        },
    }
)
PAGE_SCHEMA = Draft202012Validator(
    {
        "type": "object",
        "required": ["items", "total", "page", "page_size"],
        "properties": {
            "items": {"type": "array"},
            "total": {"type": "integer", "minimum": 0},
            "page": {"type": "integer", "minimum": 1},
            "page_size": {"type": "integer", "minimum": 1, "maximum": 100},
        },
    }
)


def url(scan):
    return f"/api/scans/{scan['id']}/findings"


@pytest.fixture(scope="module")
def everything(acme_admin, acme_scan):
    return all_findings(acme_admin, acme_scan["id"])


# ----------------------------------------------------------------------- shape
def test_response_and_items_match_schema(acme_admin, acme_scan):
    body = acme_admin.get(url(acme_scan)).json()
    PAGE_SCHEMA.validate(body)
    for item in body["items"]:
        FINDING_SCHEMA.validate(item)
        assert item["scan_id"] == acme_scan["id"]


def test_unfiltered_total_equals_number_of_findings(acme_admin, acme_scan, everything):
    assert acme_admin.get(url(acme_scan)).json()["total"] == len(everything) == 26


def test_untrusted_inventory_text_is_returned_verbatim_as_json(acme_admin, acme_scan, everything):
    """The API must neither strip nor HTML-escape stored text (escaping belongs to the renderer) and must be
    served as JSON, not HTML."""
    r = acme_admin.get(
        url(acme_scan), params={"check_id": "GCP-VPC-01", "account_id": "acme-gcp-platform", "page_size": 100}
    )
    assert r.headers["content-type"].startswith("application/json")
    probe = next(f for f in r.json()["items"] if f["resource_id"] == "fw-vendor-rdp")
    assert probe["resource_description"] == "<img src=x onerror=alert('xss-probe')> vendor temp rule"


# ----------------------------------------------------------------------- filters
FILTERS = [
    ("status", "FAIL"),
    ("status", "PASS"),
    ("status", "CANNOT_SCAN"),
    ("severity", "CRITICAL"),
    ("severity", "HIGH"),
    ("severity", "MEDIUM"),
    ("severity", "LOW"),
    ("provider", "aws"),
    ("provider", "azure"),
    ("provider", "gcp"),
    ("account_id", "acme-gcp-platform"),
    ("account_id", "445566778899"),
    ("check_id", "AWS-S3-01"),
    ("check_id", "GCP-VPC-01"),
]


def expected_subset(everything, **filters):
    def match(f):
        return all(str(f[k]).lower() == v.lower() for k, v in filters.items())

    return sorted((f for f in everything if match(f)), key=sort_key)


@pytest.mark.parametrize(("field", "value"), FILTERS, ids=[f"{f}={v}" for f, v in FILTERS])
def test_single_filter_returns_exactly_the_matching_items(acme_admin, acme_scan, everything, field, value):
    got = all_findings(acme_admin, acme_scan["id"], **{field: value})
    assert got, "filter value should match something"
    assert [f["id"] for f in got] == [f["id"] for f in expected_subset(everything, **{field: value})]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("status", "fail"),
        ("status", "Fail"),
        ("provider", "AWS"),
        ("provider", "Gcp"),
        ("account_id", "ACME-GCP-PLATFORM"),
        ("check_id", "aws-s3-01"),
        ("check_id", "Gcp-Vpc-01"),
    ],
)
def test_filters_are_case_insensitive(acme_admin, acme_scan, everything, field, value):
    got = all_findings(acme_admin, acme_scan["id"], **{field: value})
    assert [f["id"] for f in got] == [f["id"] for f in expected_subset(everything, **{field: value})]
    assert got


@BUG_014
@pytest.mark.parametrize("value", ["critical", "High", "mEdIuM", "low"])
def test_severity_filter_is_case_insensitive(acme_admin, acme_scan, everything, value):
    got = all_findings(acme_admin, acme_scan["id"], severity=value)
    assert [f["id"] for f in got] == [f["id"] for f in expected_subset(everything, severity=value)]
    assert got


def test_combined_filters_are_anded(acme_admin, acme_scan, everything):
    got = all_findings(acme_admin, acme_scan["id"], status="FAIL", provider="aws", severity="CRITICAL")
    want = expected_subset(everything, status="FAIL", provider="aws", severity="CRITICAL")
    assert [f["id"] for f in got] == [f["id"] for f in want]
    assert 0 < len(got) < len(all_findings(acme_admin, acme_scan["id"], status="FAIL"))


@pytest.mark.parametrize(
    "params",
    [{"status": "NOPE"}, {"severity": "EXTREME"}, {"provider": "oracle"}, {"account_id": "nobody"}, {"check_id": "X-1"},
     {"status": "PASS", "severity": "LOW", "provider": "aws"}],
    ids=["status", "severity", "provider", "account", "check", "contradictory-combo"],
)  # fmt: skip
def test_filters_with_no_match_return_empty_page(acme_admin, acme_scan, params):
    body = acme_admin.get(url(acme_scan), params=params).json()
    assert body["items"] == []


def test_blank_filter_values_are_ignored(acme_admin, acme_scan, everything):
    got = all_findings(acme_admin, acme_scan["id"], status="", severity="")
    assert len(got) == len(everything)


@pytest.mark.parametrize("payload", ["' OR '1'='1", "FAIL' --", "%", "FAIL; DROP TABLE findings;--", "\\"])
def test_filter_values_are_not_interpreted_as_sql(acme_admin, acme_scan, everything, payload):
    r = acme_admin.get(url(acme_scan), params={"status": payload})
    assert r.status_code == 200
    assert r.json()["items"] == []
    assert len(all_findings(acme_admin, acme_scan["id"])) == len(everything)  # table intact


# ----------------------------------------------------------------------- total == matching count
@BUG_013
@pytest.mark.parametrize(
    ("field", "value"),
    [("status", "FAIL"), ("status", "PASS"), ("status", "CANNOT_SCAN"), ("severity", "CRITICAL"), ("provider", "gcp"),
     ("account_id", "acme-gcp-platform"), ("check_id", "AWS-S3-01")],
)  # fmt: skip
def test_total_equals_number_of_matching_findings(acme_admin, acme_scan, everything, field, value):
    body = acme_admin.get(url(acme_scan), params={field: value, "page_size": 5}).json()
    assert body["total"] == len(expected_subset(everything, **{field: value}))


@BUG_013
def test_total_with_combined_filters(acme_admin, acme_scan, everything):
    body = acme_admin.get(url(acme_scan), params={"status": "FAIL", "provider": "aws", "page_size": 2}).json()
    assert body["total"] == len(expected_subset(everything, status="FAIL", provider="aws"))


@BUG_013
def test_total_is_zero_when_nothing_matches(acme_admin, acme_scan):
    assert acme_admin.get(url(acme_scan), params={"status": "NOPE"}).json()["total"] == 0


# ----------------------------------------------------------------------- sorting
def test_default_sort_is_status_then_severity_then_check_then_resource(everything):
    assert everything == sorted(everything, key=sort_key)


def test_status_groups_appear_fail_then_cannot_scan_then_pass(everything):
    order = [f["status"] for f in everything]
    collapsed = [s for i, s in enumerate(order) if i == 0 or s != order[i - 1]]
    assert collapsed == ["FAIL", "CANNOT_SCAN", "PASS"]


def test_sort_holds_inside_filtered_results_too(acme_admin, acme_scan):
    got = all_findings(acme_admin, acme_scan["id"], provider="aws")
    assert got == sorted(got, key=sort_key)


def test_sort_is_stable_across_pages(acme_admin, acme_scan, everything):
    paged = []
    for page in range(1, 6):
        paged += acme_admin.get(url(acme_scan), params={"page": page, "page_size": 6}).json()["items"]
    assert [f["id"] for f in paged] == [f["id"] for f in everything]


# ----------------------------------------------------------------------- pagination
def test_pages_are_disjoint_and_cover_everything(acme_admin, acme_scan, everything):
    seen, page = [], 1
    while True:
        body = acme_admin.get(url(acme_scan), params={"page": page, "page_size": 10}).json()
        assert body["page"] == page and body["page_size"] == 10
        seen += [f["id"] for f in body["items"]]
        if len(body["items"]) < 10:
            break
        page += 1
    assert len(seen) == len(set(seen)) == len(everything)


def test_page_size_limits_item_count(acme_admin, acme_scan):
    assert len(acme_admin.get(url(acme_scan), params={"page_size": 3}).json()["items"]) == 3
    assert len(acme_admin.get(url(acme_scan), params={"page_size": 1}).json()["items"]) == 1


def test_default_page_size_is_25(acme_admin, acme_scan):
    body = acme_admin.get(url(acme_scan)).json()
    assert body["page_size"] == 25 and len(body["items"]) == 25 and body["total"] == 26


def test_last_page_holds_the_remainder_and_beyond_is_empty(acme_admin, acme_scan):
    assert len(acme_admin.get(url(acme_scan), params={"page": 2, "page_size": 25}).json()["items"]) == 1
    assert acme_admin.get(url(acme_scan), params={"page": 3, "page_size": 25}).json()["items"] == []


@pytest.mark.parametrize(
    "params",
    [{"page": 0}, {"page": -1}, {"page_size": 0}, {"page_size": 101}, {"page": "a"}, {"page_size": 1.5}],
)
def test_invalid_paging_is_422(acme_admin, acme_scan, params):
    assert acme_admin.get(url(acme_scan), params=params).status_code == 422


def test_filtered_results_paginate_correctly(acme_admin, acme_scan, everything):
    want = [f["id"] for f in expected_subset(everything, status="FAIL")]
    got = []
    for page in (1, 2, 3, 4):
        got += [
            f["id"]
            for f in acme_admin.get(
                url(acme_scan), params={"status": "FAIL", "page": page, "page_size": 4}
            ).json()["items"]
        ]
    assert got == want
