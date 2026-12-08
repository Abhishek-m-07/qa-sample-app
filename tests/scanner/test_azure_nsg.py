"""AZ-NSG-01: FAIL if an Inbound Allow rule (case-insensitive) opens 22 or 3389 (single, list, range, *)
over Tcp/* from *, Internet, Any, 0.0.0.0/0. Deny and Outbound rules PASS.
"""

import pytest
from _helpers import evaluate

CHECK = "AZ-NSG-01"


def nsg(*rules):
    return {"name": "nsg-1", "region": "centralindia", "rules": list(rules)}


def rule(ports="22", direction="Inbound", access="Allow", protocol="Tcp", source="Internet", name="r1"):
    return {
        "name": name,
        "direction": direction,
        "access": access,
        "protocol": protocol,
        "source": source,
        "destination_ports": ports,
    }


CASES = [
    # ---- FAIL: each internet source spelling
    *[
        pytest.param(nsg(rule(source=s)), "FAIL", id=f"ssh-from-{s}")
        for s in ("*", "Internet", "Any", "0.0.0.0/0")
    ],
    # ---- FAIL: port expressions
    pytest.param(nsg(rule(ports="3389")), "FAIL", id="rdp-single"),
    pytest.param(nsg(rule(ports="80,22")), "FAIL", id="list-contains-22"),
    pytest.param(nsg(rule(ports="443, 3389")), "FAIL", id="list-with-space-contains-3389"),
    pytest.param(nsg(rule(ports="20-30")), "FAIL", id="range-contains-22"),
    pytest.param(nsg(rule(ports="3000-4000")), "FAIL", id="range-contains-3389"),
    pytest.param(nsg(rule(ports="22-22")), "FAIL", id="degenerate-range-22"),
    pytest.param(nsg(rule(ports="*")), "FAIL", id="wildcard-ports"),
    pytest.param(nsg(rule(ports="1-65535")), "FAIL", id="full-range"),
    # ---- FAIL: case-insensitivity and protocol wildcard
    pytest.param(
        nsg(rule(direction="inbound", access="allow", protocol="tcp", source="internet")),
        "FAIL",
        id="lowercase-everything",
    ),
    pytest.param(
        nsg(rule(direction="INBOUND", access="ALLOW", protocol="TCP", source="INTERNET")),
        "FAIL",
        id="uppercase-everything",
    ),
    pytest.param(nsg(rule(protocol="*")), "FAIL", id="any-protocol"),
    pytest.param(nsg(rule(ports="443"), rule(ports="22", name="r2")), "FAIL", id="second-rule-offends"),
    # ---- PASS
    pytest.param(nsg(), "PASS", id="no-rules"),
    pytest.param(nsg(rule(ports="443")), "PASS", id="https"),
    pytest.param(nsg(rule(ports="1000-2000")), "PASS", id="range-without-sensitive-ports"),
    pytest.param(nsg(rule(ports="23-3388")), "PASS", id="range-between-22-and-3389"),
    pytest.param(nsg(rule(access="Deny")), "PASS", id="deny-ssh"),
    pytest.param(nsg(rule(access="deny", ports="*")), "PASS", id="deny-all-lowercase"),
    pytest.param(nsg(rule(direction="Outbound")), "PASS", id="outbound-allow-ssh"),
    pytest.param(nsg(rule(direction="outbound", ports="*")), "PASS", id="outbound-allow-all"),
    pytest.param(nsg(rule(protocol="Udp")), "PASS", id="udp-ssh"),
    pytest.param(nsg(rule(protocol="Udp", ports="*")), "PASS", id="udp-all-ports"),
    pytest.param(nsg(rule(source="10.0.0.0/8")), "PASS", id="ssh-from-private-cidr"),
    pytest.param(nsg(rule(source="198.51.100.0/24")), "PASS", id="ssh-from-corp-cidr"),
    pytest.param(
        nsg(rule(access="Deny"), rule(direction="Outbound", name="r2")), "PASS", id="deny-plus-outbound"
    ),
    # ---- CANNOT_SCAN
    pytest.param({"name": "nsg-1"}, "CANNOT_SCAN", id="rules-missing"),
    pytest.param({"name": "nsg-1", "rules": "allow"}, "CANNOT_SCAN", id="rules-not-list"),
    pytest.param(nsg("rule"), "CANNOT_SCAN", id="rule-not-object"),
    pytest.param(nsg(rule(ports="abc")), "CANNOT_SCAN", id="ports-not-numeric"),
    pytest.param(nsg(rule(ports="")), "CANNOT_SCAN", id="ports-empty"),
    pytest.param(nsg(rule(ports=None)), "CANNOT_SCAN", id="ports-null"),
    pytest.param(nsg(rule(ports="30-20")), "CANNOT_SCAN", id="ports-inverted-range"),
    pytest.param(nsg(rule(ports="99999")), "CANNOT_SCAN", id="port-out-of-range"),
]


@pytest.mark.scanner
@pytest.mark.parametrize(("resource", "expected"), CASES)
def test_nsg_ssh_rdp_exposure(resource, expected):
    status, details = evaluate(CHECK, resource)
    assert status == expected, details


@pytest.mark.scanner
def test_nsg_missing_name_is_cannot_scan():
    status, _ = evaluate(CHECK, {"rules": []})
    assert status == "CANNOT_SCAN"
