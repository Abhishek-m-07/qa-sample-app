"""GCP-VPC-01: FAIL if enabled (disabled != true), INGRESS, tcp/all on 22 or 3389 (or omitted ports)
from 0.0.0.0/0 or ::/0. Disabled / EGRESS rules PASS.
"""

import pytest
from _helpers import evaluate

CHECK = "GCP-VPC-01"
V4, V6 = "0.0.0.0/0", "::/0"


def fw(allowed, sources=(V4,), direction="INGRESS", disabled=False, **extra):
    r = {
        "name": "fw-1",
        "region": "global",
        "direction": direction,
        "source_ranges": sources if isinstance(sources, str) else list(sources),
        "allowed": allowed,
        **extra,
    }
    if disabled is not None:
        r["disabled"] = disabled
    return r


def tcp(*ports):
    return {"IPProtocol": "tcp", "ports": list(ports)}


CASES = [
    # ---- FAIL
    pytest.param(fw([tcp("22")]), "FAIL", id="ssh-v4"),
    pytest.param(fw([tcp("22")], sources=[V6]), "FAIL", id="ssh-v6"),
    pytest.param(fw([tcp("3389")]), "FAIL", id="rdp-v4"),
    pytest.param(fw([tcp("3389")], sources=[V6]), "FAIL", id="rdp-v6"),
    pytest.param(fw([tcp("80", "22")]), "FAIL", id="22-among-ports"),
    pytest.param(fw([tcp("20-30")]), "FAIL", id="range-contains-22"),
    pytest.param(fw([tcp("3000-4000")]), "FAIL", id="range-contains-3389"),
    pytest.param(fw([{"IPProtocol": "tcp"}]), "FAIL", id="tcp-ports-omitted"),
    pytest.param(fw([{"IPProtocol": "all"}]), "FAIL", id="protocol-all"),
    pytest.param(fw([{"IPProtocol": "ALL"}]), "FAIL", id="protocol-ALL-uppercase"),
    pytest.param(fw([tcp("22")], sources=["10.0.0.0/8", V4]), "FAIL", id="internet-among-private-sources"),
    pytest.param(fw([{"IPProtocol": "icmp"}, tcp("22")]), "FAIL", id="second-allowed-entry-offends"),
    pytest.param(fw([tcp("22")], disabled=None), "FAIL", id="disabled-omitted-means-enabled"),
    pytest.param(fw([tcp("22")], direction="ingress"), "FAIL", id="direction-lowercase"),
    # ---- PASS
    pytest.param(fw([tcp("22")], disabled=True), "PASS", id="disabled-ssh"),
    pytest.param(fw([{"IPProtocol": "all"}], disabled=True), "PASS", id="disabled-all"),
    pytest.param(fw([tcp("22")], direction="EGRESS"), "PASS", id="egress-ssh"),
    pytest.param(fw([{"IPProtocol": "all"}], direction="EGRESS", sources=[]), "PASS", id="egress-all"),
    pytest.param(fw([tcp("22")], sources=["35.235.240.0/20"]), "PASS", id="ssh-from-iap-range"),
    pytest.param(fw([tcp("22")], sources=[]), "PASS", id="no-source-ranges"),
    pytest.param(fw([tcp("443")]), "PASS", id="https"),
    pytest.param(fw([tcp("1000-2000")]), "PASS", id="range-without-sensitive-ports"),
    pytest.param(fw([{"IPProtocol": "udp", "ports": ["22"]}]), "PASS", id="udp-22"),
    pytest.param(fw([{"IPProtocol": "icmp"}]), "PASS", id="icmp"),
    pytest.param(fw([]), "PASS", id="empty-allowed"),
    # ---- CANNOT_SCAN
    pytest.param(fw([tcp("22")], disabled="yes"), "CANNOT_SCAN", id="disabled-not-bool"),
    pytest.param(fw("tcp:22"), "CANNOT_SCAN", id="allowed-not-list"),
    pytest.param(fw(["tcp"]), "CANNOT_SCAN", id="allowed-entry-not-object"),
    pytest.param(fw([{"IPProtocol": "tcp", "ports": "22"}]), "CANNOT_SCAN", id="ports-not-list"),
    pytest.param(fw([tcp("ssh")]), "CANNOT_SCAN", id="port-not-numeric"),
    pytest.param(fw([tcp("70000")]), "CANNOT_SCAN", id="port-out-of-range"),
    pytest.param(fw([tcp("22")], sources="0.0.0.0/0"), "CANNOT_SCAN", id="source_ranges-not-list"),
]


@pytest.mark.scanner
@pytest.mark.parametrize(("resource", "expected"), CASES)
def test_vpc_ssh_rdp_exposure(resource, expected):
    status, details = evaluate(CHECK, resource)
    assert status == expected, details


@pytest.mark.scanner
def test_vpc_missing_name_is_cannot_scan():
    status, _ = evaluate(CHECK, {"direction": "INGRESS", "source_ranges": [V4], "allowed": [tcp("22")]})
    assert status == "CANNOT_SCAN"
