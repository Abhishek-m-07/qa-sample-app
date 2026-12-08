"""AWS-S3-01: PASS iff all 4 public_access_block booleans are true.

null block or any false/missing flag -> FAIL; missing field / non-bool -> CANNOT_SCAN.
"""

import pytest
from _helpers import evaluate

CHECK = "AWS-S3-01"
FLAGS = ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")
ALL_TRUE = dict.fromkeys(FLAGS, True)


def bucket(pab="__absent__"):
    b = {"name": "b1", "region": "us-east-1"}
    if pab != "__absent__":
        b["public_access_block"] = pab
    return b


def one_flag(flag, value):
    return {**ALL_TRUE, flag: value}


def without(flag):
    return {k: v for k, v in ALL_TRUE.items() if k != flag}


CASES = [
    pytest.param(bucket(ALL_TRUE), "PASS", id="all-four-true"),
    pytest.param(bucket(None), "FAIL", id="block-null"),
    pytest.param(bucket({}), "FAIL", id="block-empty-all-flags-missing"),
    pytest.param(bucket(dict.fromkeys(FLAGS, False)), "FAIL", id="all-four-false"),
    *[pytest.param(bucket(one_flag(f, False)), "FAIL", id=f"only-{f}-false") for f in FLAGS],
    *[pytest.param(bucket(without(f)), "FAIL", id=f"flag-{f}-missing") for f in FLAGS],
    pytest.param(bucket(), "CANNOT_SCAN", id="public_access_block-field-missing"),
    *[pytest.param(bucket(one_flag(f, "true")), "CANNOT_SCAN", id=f"{f}-string-not-bool") for f in FLAGS[:2]],
    pytest.param(bucket(one_flag("block_public_acls", 1)), "CANNOT_SCAN", id="flag-int-not-bool"),
    pytest.param(bucket("enabled"), "CANNOT_SCAN", id="block-is-string"),
    pytest.param(bucket([True] * 4), "CANNOT_SCAN", id="block-is-list"),
]


@pytest.mark.scanner
@pytest.mark.parametrize(("resource", "expected"), CASES)
def test_s3_public_access_block(resource, expected):
    status, details = evaluate(CHECK, resource)
    assert status == expected, details


@pytest.mark.scanner
def test_s3_fail_details_name_the_disabled_flag():
    status, details = evaluate(CHECK, bucket(one_flag("ignore_public_acls", False)))
    assert status == "FAIL"
    assert "ignore_public_acls" in details


@pytest.mark.scanner
def test_s3_missing_name_is_cannot_scan():
    status, _ = evaluate(CHECK, {"region": "us-east-1", "public_access_block": ALL_TRUE})
    assert status == "CANNOT_SCAN"
