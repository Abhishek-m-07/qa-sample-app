"""backend/app/aws_collector.py driven by moto (@mock_aws) - no real cloud account or credentials involved.

Flow under test:  mocked AWS -> collect_aws_account() -> snapshot -> jsonschema -> scan engine -> findings.
"""

import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from _helpers import BUG_001, SCHEMA_DIR
from app.aws_collector import collect_aws_account
from app.checks import scan_snapshot
from botocore.exceptions import ClientError
from jsonschema import Draft202012Validator
from moto import mock_aws

REGION = "us-east-1"
SCHEMA = Draft202012Validator(json.loads((SCHEMA_DIR / "inventory.schema.json").read_text(encoding="utf-8")))
ACCOUNT = "445566778899"


@pytest.fixture(autouse=True)
def _fake_aws_env(monkeypatch):
    """Dummy values only; moto never talks to AWS. Guards against a dev's real profile being picked up."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@pytest.fixture
def aws():
    with mock_aws():
        yield {
            "s3": boto3.client("s3", region_name=REGION),
            "ec2": boto3.client("ec2", region_name=REGION),
            "iam": boto3.client("iam", region_name=REGION),
        }


def collect(aws, **kw):
    return collect_aws_account(
        s3_client=aws["s3"], ec2_client=aws["ec2"], iam_client=aws["iam"], account_id=ACCOUNT, **kw
    )


def findings_for(snapshot, taken_at=None):
    if taken_at:
        snapshot = {**snapshot, "snapshot_taken_at": taken_at}
    return {(f.check_id, f.resource_id): f for f in scan_snapshot(snapshot, [ACCOUNT])}


def make_sg(ec2, name, permissions):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    gid = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=permissions)
    return gid


def tcp(port, *, v4=None, v6=None, to=None, proto="tcp"):
    perm = {"IpProtocol": proto, "FromPort": port, "ToPort": to or port}
    if v4:
        perm["IpRanges"] = [{"CidrIp": c} for c in v4]
    if v6:
        perm["Ipv6Ranges"] = [{"CidrIpv6": c} for c in v6]
    return perm


# ------------------------------------------------------------------- snapshot shape
@mock_aws
def test_empty_account_snapshot_is_schema_valid_and_has_taken_at_utc():
    s3 = boto3.client("s3", region_name=REGION)
    ec2 = boto3.client("ec2", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    snap = collect_aws_account(s3_client=s3, ec2_client=ec2, iam_client=iam, account_id=ACCOUNT)
    SCHEMA.validate(snap)
    taken = datetime.fromisoformat(snap["snapshot_taken_at"].replace("Z", "+00:00"))
    assert abs(datetime.now(UTC) - taken) < timedelta(minutes=1)
    acct = snap["accounts"][0]
    assert acct["provider"] == "aws" and acct["account_id"] == ACCOUNT and acct["errors"] == {}
    assert acct["resources"]["s3_buckets"] == []
    assert acct["resources"]["iam_users"] == []


def test_populated_snapshot_validates_against_schema(aws):
    aws["s3"].create_bucket(Bucket="qa-bucket-a")
    make_sg(aws["ec2"], "web", [tcp(443, v4=["0.0.0.0/0"])])
    aws["iam"].create_user(UserName="alice")
    aws["iam"].create_access_key(UserName="alice")
    SCHEMA.validate(collect(aws))


# --------------------------------------------------------------------------- S3
def test_s3_bucket_without_public_access_block_is_collected_as_null_and_fails(aws):
    aws["s3"].create_bucket(Bucket="qa-no-pab")
    snap = collect(aws)
    bucket = snap["accounts"][0]["resources"]["s3_buckets"][0]
    assert bucket["name"] == "qa-no-pab" and bucket["public_access_block"] is None
    assert findings_for(snap)[("AWS-S3-01", "qa-no-pab")].status == "FAIL"


def test_s3_full_public_access_block_passes(aws):
    aws["s3"].create_bucket(Bucket="qa-locked")
    aws["s3"].put_public_access_block(
        Bucket="qa-locked",
        PublicAccessBlockConfiguration=dict(
            BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True
        ),
    )
    snap = collect(aws)
    assert snap["accounts"][0]["resources"]["s3_buckets"][0]["public_access_block"] == {
        "block_public_acls": True,
        "ignore_public_acls": True,
        "block_public_policy": True,
        "restrict_public_buckets": True,
    }
    assert findings_for(snap)[("AWS-S3-01", "qa-locked")].status == "PASS"


@pytest.mark.parametrize(
    "flag", ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
)
def test_s3_single_disabled_flag_fails(aws, flag):
    cfg = dict(
        BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True
    )
    cfg[flag] = False
    aws["s3"].create_bucket(Bucket="qa-partial")
    aws["s3"].put_public_access_block(Bucket="qa-partial", PublicAccessBlockConfiguration=cfg)
    f = findings_for(collect(aws))[("AWS-S3-01", "qa-partial")]
    assert f.status == "FAIL"


def test_s3_multiple_buckets_each_get_their_own_finding(aws):
    for n in ("qa-one", "qa-two", "qa-three"):
        aws["s3"].create_bucket(Bucket=n)
    found = findings_for(collect(aws))
    assert {r for (c, r) in found if c == "AWS-S3-01"} == {"qa-one", "qa-two", "qa-three"}


# --------------------------------------------------------------------------- EC2
def test_ec2_ssh_open_to_ipv4_internet_fails(aws):
    gid = make_sg(aws["ec2"], "ssh-open", [tcp(22, v4=["0.0.0.0/0"])])
    assert findings_for(collect(aws))[("AWS-EC2-01", gid)].status == "FAIL"


def test_ec2_rdp_range_open_to_internet_fails(aws):
    gid = make_sg(aws["ec2"], "rdp-range", [tcp(3380, v4=["0.0.0.0/0"], to=3400)])
    assert findings_for(collect(aws))[("AWS-EC2-01", gid)].status == "FAIL"


@BUG_001
def test_ec2_ssh_open_to_ipv6_internet_fails(aws):
    """Collector correctly emits ::/0 in cidrs; the engine must flag it (spec: 0.0.0.0/0 or ::/0)."""
    gid = make_sg(aws["ec2"], "ssh-v6", [tcp(22, v6=["::/0"])])
    snap = collect(aws)
    cidrs = [
        r
        for g in snap["accounts"][0]["resources"]["security_groups"]
        if g["group_id"] == gid
        for r in g["ingress"]
    ]
    assert cidrs[0]["cidrs"] == ["::/0"]  # collector side is fine
    assert findings_for(snap)[("AWS-EC2-01", gid)].status == "FAIL"


def test_ec2_udp_and_private_cidr_pass(aws):
    udp = make_sg(aws["ec2"], "udp", [tcp(22, v4=["0.0.0.0/0"], proto="udp")])
    corp = make_sg(aws["ec2"], "corp", [tcp(22, v4=["198.51.100.0/24"])])
    found = findings_for(collect(aws))
    assert found[("AWS-EC2-01", udp)].status == "PASS"
    assert found[("AWS-EC2-01", corp)].status == "PASS"


def test_ec2_all_traffic_rule_fails_and_maps_protocol_minus_one(aws):
    gid = make_sg(aws["ec2"], "allow-all", [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    snap = collect(aws)
    rule = next(g for g in snap["accounts"][0]["resources"]["security_groups"] if g["group_id"] == gid)[
        "ingress"
    ][0]
    assert rule["protocol"] == "-1" and rule["from_port"] is None
    assert findings_for(snap)[("AWS-EC2-01", gid)].status == "FAIL"


def test_ec2_default_security_group_is_collected_and_passes(aws):
    """Every moto VPC has a default SG whose only ingress is from itself (no CIDR)."""
    found = findings_for(collect(aws))
    default = [f for (c, r), f in found.items() if c == "AWS-EC2-01"]
    assert default and all(f.status == "PASS" for f in default)


# --------------------------------------------------------------------------- IAM
def test_iam_fresh_key_passes_at_collection_time(aws):
    aws["iam"].create_user(UserName="fresh")
    key = aws["iam"].create_access_key(UserName="fresh")["AccessKey"]["AccessKeyId"]
    snap = collect(aws)
    user = snap["accounts"][0]["resources"]["iam_users"][0]
    assert user["user_name"] == "fresh"
    assert user["access_keys"][0]["key_id"] == key and user["access_keys"][0]["status"] == "Active"
    assert findings_for(snap)[("AWS-IAM-01", "fresh")].status == "PASS"


def test_iam_key_older_than_90_days_fails_relative_to_snapshot_time(aws):
    aws["iam"].create_user(UserName="aging")
    aws["iam"].create_access_key(UserName="aging")
    snap = collect(aws)
    created = datetime.fromisoformat(
        snap["accounts"][0]["resources"]["iam_users"][0]["access_keys"][0]["created_at"].replace(
            "Z", "+00:00"
        )
    )
    over = (created + timedelta(days=90, seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    older = (created + timedelta(days=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert findings_for(snap, taken_at=older)[("AWS-IAM-01", "aging")].status == "FAIL"
    assert findings_for(snap, taken_at=over)[("AWS-IAM-01", "aging")].status == "FAIL"


@pytest.mark.xfail(
    strict=True, reason="BUG-002: AWS-IAM-01 fails a key aged exactly 90 days (uses >= instead of >)"
)
def test_iam_exact_90_days_from_collector(aws):
    aws["iam"].create_user(UserName="edge")
    aws["iam"].create_access_key(UserName="edge")
    snap = collect(aws)
    created = datetime.fromisoformat(
        snap["accounts"][0]["resources"]["iam_users"][0]["access_keys"][0]["created_at"].replace(
            "Z", "+00:00"
        )
    )
    exact = (created + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert findings_for(snap, taken_at=exact)[("AWS-IAM-01", "edge")].status == "PASS"


def test_iam_inactive_old_key_passes(aws):
    aws["iam"].create_user(UserName="retired")
    key = aws["iam"].create_access_key(UserName="retired")["AccessKey"]["AccessKeyId"]
    aws["iam"].update_access_key(UserName="retired", AccessKeyId=key, Status="Inactive")
    snap = collect(aws)
    assert snap["accounts"][0]["resources"]["iam_users"][0]["access_keys"][0]["status"] == "Inactive"
    far_future = (datetime.now(UTC) + timedelta(days=500)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert findings_for(snap, taken_at=far_future)[("AWS-IAM-01", "retired")].status == "PASS"


def test_iam_client_omitted_skips_iam_collection_entirely(aws):
    snap = collect_aws_account(
        s3_client=aws["s3"], ec2_client=aws["ec2"], iam_client=None, account_id=ACCOUNT
    )
    assert "iam_users" not in snap["accounts"][0]["resources"]
    assert "iam_users" not in snap["accounts"][0]["errors"]
    assert not [k for k in findings_for(snap) if k[0] == "AWS-IAM-01"]  # missing collection -> zero findings


# ----------------------------------------------------------- permission errors (untrusted AWS)
class DenyingClient:
    """Stand-in client whose every call raises the AccessDenied a restricted IAM role would produce."""

    def __getattr__(self, name):
        def _deny(*_a, **_k):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "nope"}}, name)

        return _deny


def test_iam_permission_error_is_recorded_not_raised_and_yields_cannot_scan(aws):
    aws["s3"].create_bucket(Bucket="qa-still-scanned")
    snap = collect_aws_account(
        s3_client=aws["s3"], ec2_client=aws["ec2"], iam_client=DenyingClient(), account_id=ACCOUNT
    )
    acct = snap["accounts"][0]
    assert "iam_users" in acct["errors"]
    assert "iam_users" not in acct["resources"]
    SCHEMA.validate(snap)
    found = findings_for(snap)
    iam = [f for (c, _), f in found.items() if c == "AWS-IAM-01"]
    assert len(iam) == 1 and iam[0].status == "CANNOT_SCAN" and iam[0].resource_id is None
    assert found[("AWS-S3-01", "qa-still-scanned")].status == "FAIL"  # other collections unaffected


@pytest.mark.xfail(
    strict=True,
    reason="BUG-004: collector stores exception class 'ClientError', not the AWS error code 'AccessDenied'",
)
def test_permission_error_code_is_the_aws_error_code(aws):
    snap = collect_aws_account(
        s3_client=aws["s3"], ec2_client=aws["ec2"], iam_client=DenyingClient(), account_id=ACCOUNT
    )
    assert snap["accounts"][0]["errors"]["iam_users"] == "AccessDenied"


def test_s3_and_ec2_permission_errors_are_isolated_per_collection(aws):
    snap = collect_aws_account(
        s3_client=DenyingClient(), ec2_client=DenyingClient(), iam_client=aws["iam"], account_id=ACCOUNT
    )
    acct = snap["accounts"][0]
    assert set(acct["errors"]) == {"s3_buckets", "security_groups"}
    assert set(acct["resources"]) == {"iam_users"}
    findings = scan_snapshot(snap, [ACCOUNT])
    cannot = {f.check_id for f in findings if f.status == "CANNOT_SCAN" and f.resource_id is None}
    assert cannot == {"AWS-S3-01", "AWS-EC2-01"}
