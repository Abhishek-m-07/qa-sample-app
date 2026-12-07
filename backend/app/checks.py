"""Cloud security check catalog, scanner engine, and posture scoring."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
import time
from typing import Any

INTERNET_CIDRS = ("0.0.0.0/0",)
GCP_INTERNET_CIDRS = ("0.0.0.0/0", "::/0")
AZURE_INTERNET_SOURCES = ("*", "internet", "any", "0.0.0.0/0")
PUBLIC_ACCESS_FLAGS = (
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
)
MAX_KEY_AGE = timedelta(days=90)
STATUS_ORDER = ("FAIL", "CANNOT_SCAN", "PASS")
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


@dataclass(frozen=True)
class CheckSpec:
    id: str
    title: str
    provider: str
    severity: str
    collection: str
    id_field: str
    evaluate: Callable[[dict[str, Any], datetime], tuple[str, str]]


@dataclass(frozen=True)
class FindingRecord:
    check_id: str
    title: str
    provider: str
    account_id: str
    region: str | None
    resource_id: str | None
    status: str
    severity: str
    details: str
    resource_description: str | None


def parse_utc(value: object) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Missing ISO timestamp")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include UTC offset")
    return parsed


def _parse_port(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Invalid port: {value!r}")
    port = int(value)
    if port < 0 or port > 65535:
        raise ValueError(f"Port out of range: {port}")
    return port


def _port_text_exposes_sensitive(text: object) -> bool:
    if isinstance(text, int) and not isinstance(text, bool):
        return text in (22, 3389)
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"Invalid destination_ports: {text!r}")
    for part in text.split(","):
        token = part.strip()
        if token == "*":
            return True
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start, end = int(start_s.strip()), int(end_s.strip())
            if start > end or start < 0 or end > 65535:
                raise ValueError(f"Invalid port range: {token}")
            if start <= 22 <= end or start <= 3389 <= end:
                return True
        else:
            port = int(token)
            if port < 0 or port > 65535:
                raise ValueError(f"Port out of range: {port}")
            if port in (22, 3389):
                return True
    return False


def check_aws_s3_01(bucket: dict[str, Any], _taken_at: datetime) -> tuple[str, str]:
    if "public_access_block" not in bucket:
        raise ValueError("public_access_block is missing")
    block = bucket["public_access_block"]
    if block is None:
        return "FAIL", "No public access block configured"
    if not isinstance(block, dict):
        raise ValueError("public_access_block must be an object")

    disabled = []
    for flag in PUBLIC_ACCESS_FLAGS:
        val = block.get(flag)
        if val is not None and not isinstance(val, bool):
            raise ValueError(f"{flag} must be a boolean")
        if val is not True:
            disabled.append(flag)
    if disabled:
        return "FAIL", "Public access block disabled for: " + ", ".join(disabled)
    return "PASS", "All four public access block flags are enabled"


def check_aws_ec2_01(sg: dict[str, Any], _taken_at: datetime) -> tuple[str, str]:
    ingress = sg.get("ingress")
    if not isinstance(ingress, list):
        raise ValueError("ingress must be a list")

    for idx, rule in enumerate(ingress, start=1):
        if not isinstance(rule, dict):
            raise ValueError(f"Ingress rule {idx} is not an object")
        proto = str(rule.get("protocol", "")).strip().lower()
        cidrs = rule.get("cidrs")
        if not isinstance(cidrs, list):
            raise ValueError(f"Ingress rule {idx} cidrs must be a list")
        sources = [c for c in cidrs if c in INTERNET_CIDRS]
        if not sources or proto not in ("tcp", "-1"):
            continue
        if proto == "-1":
            return "FAIL", f"Ingress rule {idx} allows all protocols (-1) from {', '.join(sources)}"
        from_port = _parse_port(rule.get("from_port"))
        to_port = _parse_port(rule.get("to_port"))
        if from_port > to_port:
            raise ValueError(f"Ingress rule {idx} invalid range {from_port}-{to_port}")
        if from_port <= 22 <= to_port or from_port <= 3389 <= to_port:
            return (
                "FAIL",
                f"Ingress rule {idx} allows tcp ports {from_port}-{to_port} from {', '.join(sources)}",
            )
    return "PASS", "No ingress rule exposes SSH or RDP to the internet"


def check_aws_iam_01(user: dict[str, Any], taken_at: datetime) -> tuple[str, str]:
    keys = user.get("access_keys")
    if not isinstance(keys, list):
        raise ValueError("access_keys must be a list")
    for idx, key in enumerate(keys, start=1):
        if not isinstance(key, dict):
            raise ValueError(f"Access key {idx} must be an object")
        status = str(key.get("status", "")).strip().lower()
        if status == "inactive":
            continue
        if status != "active":
            raise ValueError(f"Unknown key status: {key.get('status')!r}")
        created_at = parse_utc(key.get("created_at"))
        age = taken_at - created_at
        if age >= MAX_KEY_AGE:
            key_id = key.get("key_id") or str(idx)
            return "FAIL", f"Active access key {key_id} is {age.days} days old"
    return "PASS", "No active access key is older than 90 days"


def check_az_nsg_01(nsg: dict[str, Any], _taken_at: datetime) -> tuple[str, str]:
    rules = nsg.get("rules")
    if not isinstance(rules, list):
        raise ValueError("rules must be a list")
    for idx, rule in enumerate(rules, start=1):
        if not isinstance(rule, dict):
            raise ValueError(f"Rule {idx} must be an object")
        direction = str(rule.get("direction", "")).strip().lower()
        access = str(rule.get("access", "")).strip().lower()
        protocol = str(rule.get("protocol", "")).strip().lower()
        source = str(rule.get("source", "")).strip().lower()
        if direction != "inbound" or access != "allow":
            continue
        if protocol not in ("tcp", "*") or source not in AZURE_INTERNET_SOURCES:
            continue
        if _port_text_exposes_sensitive(rule.get("destination_ports")):
            rule_name = rule.get("name") or f"Rule {idx}"
            return (
                "FAIL",
                f"{rule_name} allows inbound {protocol} ports {rule.get('destination_ports')} from {rule.get('source')}",
            )
    return "PASS", "No inbound NSG rule exposes SSH or RDP to the internet"


def check_gcp_gcs_01(bucket: dict[str, Any], _taken_at: datetime) -> tuple[str, str]:
    bindings = bucket.get("iam_bindings")
    if not isinstance(bindings, list):
        raise ValueError("iam_bindings must be a list")
    for idx, binding in enumerate(bindings, start=1):
        if not isinstance(binding, dict):
            raise ValueError(f"IAM binding {idx} must be an object")
        members = binding.get("members")
        if not isinstance(members, list):
            raise ValueError(f"IAM binding {idx} members must be a list")
        public = [m for m in members if m in ("allUsers", "allAuthenticatedUsers")]
        if public:
            role = binding.get("role") or "unknown role"
            return "FAIL", f"Role {role} is granted to {', '.join(public)}"
    return "PASS", "No IAM binding grants public bucket access"


def check_gcp_gcs_02(bucket: dict[str, Any], _taken_at: datetime) -> tuple[str, str]:
    if "uniform_bucket_level_access" not in bucket:
        raise ValueError("uniform_bucket_level_access is missing")
    val = bucket["uniform_bucket_level_access"]
    if not isinstance(val, bool):
        raise ValueError("uniform_bucket_level_access must be a boolean")
    if not val:
        return "FAIL", "Uniform bucket-level access is disabled"
    return "PASS", "Uniform bucket-level access is enabled"


def check_gcp_vpc_01(rule: dict[str, Any], _taken_at: datetime) -> tuple[str, str]:
    disabled = rule.get("disabled", False)
    if not isinstance(disabled, bool):
        raise ValueError("disabled must be a boolean")
    if disabled:
        return "PASS", "Firewall rule is disabled"
    direction = str(rule.get("direction", "INGRESS")).strip().upper()
    if direction != "INGRESS":
        return "PASS", "Firewall rule does not apply to ingress traffic"
    ranges = rule.get("source_ranges", [])
    if not isinstance(ranges, list):
        raise ValueError("source_ranges must be a list")
    sources = [r for r in ranges if r in GCP_INTERNET_CIDRS]
    if not sources:
        return "PASS", "Firewall rule does not allow traffic from internet ranges"
    allowed = rule.get("allowed", [])
    if not isinstance(allowed, list):
        raise ValueError("allowed must be a list")
    for entry in allowed:
        if not isinstance(entry, dict):
            raise ValueError("allowed entry must be an object")
        proto = str(entry.get("IPProtocol", "")).strip().lower()
        if proto not in ("tcp", "all"):
            continue
        if proto == "all" or "ports" not in entry:
            return "FAIL", f"Rule allows {proto} ports from {', '.join(sources)}"
        ports = entry["ports"]
        if not isinstance(ports, list):
            raise ValueError("ports must be a list")
        for p in ports:
            if _port_text_exposes_sensitive(p):
                return "FAIL", f"Rule allows {proto} port {p} from {', '.join(sources)}"
    return "PASS", "Firewall rule does not expose SSH or RDP to the internet"


CHECK_CATALOG: tuple[CheckSpec, ...] = (
    CheckSpec(
        "AWS-S3-01",
        "S3 bucket blocks public access",
        "aws",
        "HIGH",
        "s3_buckets",
        "name",
        check_aws_s3_01,
    ),
    CheckSpec(
        "AWS-EC2-01",
        "Security group doesn't expose SSH or RDP to the internet",
        "aws",
        "CRITICAL",
        "security_groups",
        "group_id",
        check_aws_ec2_01,
    ),
    CheckSpec(
        "AWS-IAM-01",
        "No active access key is older than 90 days",
        "aws",
        "MEDIUM",
        "iam_users",
        "user_name",
        check_aws_iam_01,
    ),
    CheckSpec(
        "AZ-NSG-01",
        "NSG doesn't expose SSH or RDP to the internet",
        "azure",
        "CRITICAL",
        "network_security_groups",
        "name",
        check_az_nsg_01,
    ),
    CheckSpec(
        "GCP-GCS-01",
        "Bucket isn't public",
        "gcp",
        "HIGH",
        "gcs_buckets",
        "name",
        check_gcp_gcs_01,
    ),
    CheckSpec(
        "GCP-GCS-02",
        "Bucket uses uniform bucket-level access",
        "gcp",
        "LOW",
        "gcs_buckets",
        "name",
        check_gcp_gcs_02,
    ),
    CheckSpec(
        "GCP-VPC-01",
        "Firewall rule doesn't expose SSH or RDP to the internet",
        "gcp",
        "CRITICAL",
        "firewall_rules",
        "name",
        check_gcp_vpc_01,
    ),
)


def compute_score(passed: int, failed: int) -> float | None:
    total = passed + failed
    if total == 0:
        return None
    raw = Decimal(100 * passed) / Decimal(total)
    return float(raw.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def run_collection(
    check: CheckSpec,
    account_id: str,
    resources: list[dict[str, Any]],
    taken_at: datetime,
) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    try:
        for res in resources:
            resource_id = res.get(check.id_field)
            if not isinstance(resource_id, str) or not resource_id.strip():
                raise ValueError(f"Resource missing {check.id_field}")
            status, details = check.evaluate(res, taken_at)
            findings.append(
                FindingRecord(
                    check_id=check.id,
                    title=check.title,
                    provider=check.provider,
                    account_id=account_id,
                    region=res.get("region") if isinstance(res.get("region"), str) else None,
                    resource_id=resource_id,
                    status=status,
                    severity=check.severity,
                    details=details,
                    resource_description=(
                        res.get("description") if isinstance(res.get("description"), str) else None
                    ),
                )
            )
    except (TypeError, ValueError, KeyError) as exc:
        findings.append(
            FindingRecord(
                check_id=check.id,
                title=check.title,
                provider=check.provider,
                account_id=account_id,
                region=None,
                resource_id=resource_id if "resource_id" in locals() and isinstance(resource_id, str) else None,
                status="CANNOT_SCAN",
                severity=check.severity,
                details=str(exc),
                resource_description=None,
            )
        )
    return findings


def scan_account(account: dict[str, Any], taken_at: datetime) -> list[FindingRecord]:
    latency_ms = int(account.get("simulated_latency_ms", 0))
    if latency_ms > 0:
        time.sleep(latency_ms / 1000.0)

    provider = account["provider"]
    account_id = account["account_id"]
    errors = account.get("errors") or {}
    resources_map = account.get("resources") or {}
    findings: list[FindingRecord] = []

    for check in CHECK_CATALOG:
        if check.provider != provider:
            continue
        if check.collection in errors:
            code = errors[check.collection]
            findings.append(
                FindingRecord(
                    check_id=check.id,
                    title=check.title,
                    provider=check.provider,
                    account_id=account_id,
                    region=None,
                    resource_id=None,
                    status="CANNOT_SCAN",
                    severity=check.severity,
                    details=f"{code}: unable to read {check.collection}",
                    resource_description=None,
                )
            )
            continue
        if check.collection not in resources_map:
            continue
        items = resources_map[check.collection]
        if not isinstance(items, list):
            findings.append(
                FindingRecord(
                    check_id=check.id,
                    title=check.title,
                    provider=check.provider,
                    account_id=account_id,
                    region=None,
                    resource_id=None,
                    status="CANNOT_SCAN",
                    severity=check.severity,
                    details=f"{check.collection} is not a list",
                    resource_description=None,
                )
            )
            continue
        findings.extend(run_collection(check, account_id, items, taken_at))

    return findings


def scan_snapshot(
    snapshot: dict[str, Any], account_ids: list[str], workers: int = 4
) -> list[FindingRecord]:
    taken_at = parse_utc(snapshot["snapshot_taken_at"])
    by_id = {acc["account_id"]: acc for acc in snapshot["accounts"]}
    selected = [by_id[aid] for aid in account_ids]
    if not selected:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(selected)))) as pool:
        results = pool.map(lambda acc: scan_account(acc, taken_at), selected)
        return [item for sublist in results for item in sublist]
