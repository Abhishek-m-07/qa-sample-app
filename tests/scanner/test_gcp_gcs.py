"""GCP-GCS-01 (public IAM bindings, HIGH) and GCP-GCS-02 (uniform bucket-level access, LOW)."""

import pytest
from _helpers import CHECKS, evaluate

GCS01, GCS02 = "GCP-GCS-01", "GCP-GCS-02"


def binding(*members, role="roles/storage.objectViewer"):
    return {"role": role, "members": list(members)}


def bucket(bindings=(), uniform=True):
    return {
        "name": "bkt",
        "region": "asia-south1",
        "uniform_bucket_level_access": uniform,
        "iam_bindings": list(bindings),
    }


GCS01_CASES = [
    pytest.param(bucket([binding("allUsers")]), "FAIL", id="allUsers"),
    pytest.param(bucket([binding("allAuthenticatedUsers")]), "FAIL", id="allAuthenticatedUsers"),
    pytest.param(
        bucket([binding("group:a@x.example", "allUsers")]), "FAIL", id="public-among-private-members"
    ),
    pytest.param(
        bucket([binding("user:a@x.example"), binding("allAuthenticatedUsers", role="roles/storage.admin")]),
        "FAIL",
        id="second-binding-public",
    ),
    pytest.param(bucket([]), "PASS", id="no-bindings"),
    pytest.param(bucket([binding("group:sec@x.example")]), "PASS", id="group-only"),
    pytest.param(
        bucket([binding("user:a@x.example", "serviceAccount:s@p.iam.gserviceaccount.com")]),
        "PASS",
        id="users-and-sa",
    ),
    pytest.param(bucket([binding()]), "PASS", id="binding-with-no-members"),
    pytest.param(bucket([binding("domain:x.example")]), "PASS", id="domain-member-is-not-public"),
    pytest.param(
        {"name": "b", "uniform_bucket_level_access": True}, "CANNOT_SCAN", id="iam_bindings-missing"
    ),
    pytest.param({"name": "b", "iam_bindings": "allUsers"}, "CANNOT_SCAN", id="iam_bindings-not-list"),
    pytest.param({"name": "b", "iam_bindings": ["allUsers"]}, "CANNOT_SCAN", id="binding-not-object"),
    pytest.param({"name": "b", "iam_bindings": [{"role": "r"}]}, "CANNOT_SCAN", id="members-missing"),
    pytest.param(
        {"name": "b", "iam_bindings": [{"role": "r", "members": "allUsers"}]},
        "CANNOT_SCAN",
        id="members-not-list",
    ),
]

GCS02_CASES = [
    pytest.param({"name": "b", "uniform_bucket_level_access": True}, "PASS", id="true"),
    pytest.param({"name": "b", "uniform_bucket_level_access": False}, "FAIL", id="false"),
    pytest.param({"name": "b"}, "CANNOT_SCAN", id="missing"),
    pytest.param({"name": "b", "uniform_bucket_level_access": None}, "CANNOT_SCAN", id="null"),
    pytest.param({"name": "b", "uniform_bucket_level_access": "true"}, "CANNOT_SCAN", id="string-true"),
    pytest.param({"name": "b", "uniform_bucket_level_access": 1}, "CANNOT_SCAN", id="int-1"),
    pytest.param({"name": "b", "uniform_bucket_level_access": 0}, "CANNOT_SCAN", id="int-0"),
]


@pytest.mark.scanner
@pytest.mark.parametrize(("resource", "expected"), GCS01_CASES)
def test_gcs01_public_iam_binding(resource, expected):
    status, details = evaluate(GCS01, resource)
    assert status == expected, details


@pytest.mark.scanner
@pytest.mark.parametrize(("resource", "expected"), GCS02_CASES)
def test_gcs02_uniform_bucket_level_access(resource, expected):
    status, details = evaluate(GCS02, resource)
    assert status == expected, details


@pytest.mark.scanner
def test_gcs_checks_are_independent_on_same_bucket():
    """The two checks share a collection but must not influence each other."""
    public_but_uniform = bucket([binding("allUsers")], uniform=True)
    private_but_not_uniform = bucket([binding("group:a@x.example")], uniform=False)
    assert evaluate(GCS01, public_but_uniform)[0] == "FAIL"
    assert evaluate(GCS02, public_but_uniform)[0] == "PASS"
    assert evaluate(GCS01, private_but_not_uniform)[0] == "PASS"
    assert evaluate(GCS02, private_but_not_uniform)[0] == "FAIL"


@pytest.mark.scanner
def test_gcs_severities_match_spec():
    assert CHECKS[GCS01].severity == "HIGH"
    assert CHECKS[GCS02].severity == "LOW"
