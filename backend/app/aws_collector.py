"""Adapter that turns live or moto-mocked boto3 AWS resources into a Mini Gauntlet snapshot."""

from datetime import datetime, timezone
from typing import Any


def collect_aws_account(
    *,
    s3_client: Any,
    ec2_client: Any,
    iam_client: Any | None = None,
    account_id: str = "445566778899",
    name: str = "aws-collected",
    region: str = "us-east-1",
) -> dict[str, Any]:
    """Collect S3 buckets, EC2 security groups, and IAM users into snapshot format."""
    errors: dict[str, str] = {}
    s3_buckets: list[dict[str, Any]] = []
    security_groups: list[dict[str, Any]] = []
    iam_users: list[dict[str, Any]] = []

    try:
        buckets = s3_client.list_buckets().get("Buckets", [])
        for bucket in buckets:
            bname = bucket["Name"]
            pab_cfg = None
            try:
                resp = s3_client.get_public_access_block(Bucket=bname)
                raw = resp.get("PublicAccessBlockConfiguration", {})
                pab_cfg = {
                    "block_public_acls": raw.get("BlockPublicAcls", False),
                    "ignore_public_acls": raw.get("IgnorePublicAcls", False),
                    "block_public_policy": raw.get("BlockPublicPolicy", False),
                    "restrict_public_buckets": raw.get("RestrictPublicBuckets", False),
                }
            except Exception as exc:
                if "NoSuchPublicAccessBlockConfiguration" not in str(exc):
                    raise
            s3_buckets.append({"name": bname, "region": region, "public_access_block": pab_cfg})
    except Exception as exc:
        errors["s3_buckets"] = type(exc).__name__

    try:
        groups = ec2_client.describe_security_groups().get("SecurityGroups", [])
        for group in groups:
            ingress = []
            for perm in group.get("IpPermissions", []):
                cidrs = [r["CidrIp"] for r in perm.get("IpRanges", []) if "CidrIp" in r]
                cidrs.extend(r["CidrIpv6"] for r in perm.get("Ipv6Ranges", []) if "CidrIpv6" in r)
                ingress.append(
                    {
                        "protocol": perm.get("IpProtocol", "-1"),
                        "from_port": perm.get("FromPort"),
                        "to_port": perm.get("ToPort"),
                        "cidrs": cidrs,
                    }
                )
            security_groups.append(
                {
                    "group_id": group["GroupId"],
                    "name": group.get("GroupName", group["GroupId"]),
                    "region": region,
                    "ingress": ingress,
                }
            )
    except Exception as exc:
        errors["security_groups"] = type(exc).__name__

    if iam_client is not None:
        try:
            users = iam_client.list_users().get("Users", [])
            for user in users:
                uname = user["UserName"]
                keys = iam_client.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
                iam_users.append(
                    {
                        "user_name": uname,
                        "access_keys": [
                            {
                                "key_id": k["AccessKeyId"],
                                "status": k["Status"],
                                "created_at": k["CreateDate"]
                                .astimezone(timezone.utc)
                                .strftime("%Y-%m-%dT%H:%M:%SZ"),
                            }
                            for k in keys
                        ],
                    }
                )
        except Exception as exc:
            errors["iam_users"] = type(exc).__name__

    resources: dict[str, Any] = {}
    if "s3_buckets" not in errors:
        resources["s3_buckets"] = s3_buckets
    if "security_groups" not in errors:
        resources["security_groups"] = security_groups
    if iam_client is not None and "iam_users" not in errors:
        resources["iam_users"] = iam_users

    return {
        "snapshot_taken_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "accounts": [
            {
                "provider": "aws",
                "account_id": account_id,
                "name": name,
                "simulated_latency_ms": 0,
                "errors": errors,
                "resources": resources,
            }
        ],
    }
