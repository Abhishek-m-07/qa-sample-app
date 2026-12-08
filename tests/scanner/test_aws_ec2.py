"""AWS-EC2-01: FAIL if ingress allows port 22 or 3389 (ranges included) over tcp/-1 from 0.0.0.0/0 or ::/0.

UDP-only or non-internet CIDRs PASS.
"""

import pytest
from _helpers import BUG_001, evaluate

CHECK = "AWS-EC2-01"
V4, V6 = "0.0.0.0/0", "::/0"


def sg(*ingress):
    return {"group_id": "sg-1", "name": "t", "region": "us-east-1", "ingress": list(ingress)}


def rule(protocol="tcp", frm=22, to=22, cidrs=(V4,)):
    return {"protocol": protocol, "from_port": frm, "to_port": to, "cidrs": list(cidrs)}


CASES = [
    # ---- FAIL: sensitive ports from the internet
    pytest.param(sg(rule(frm=22, to=22)), "FAIL", id="ssh-v4"),
    pytest.param(sg(rule(frm=3389, to=3389)), "FAIL", id="rdp-v4"),
    pytest.param(sg(rule(frm=22, to=22, cidrs=[V6])), "FAIL", marks=BUG_001, id="ssh-v6"),
    pytest.param(sg(rule(frm=3389, to=3389, cidrs=[V6])), "FAIL", marks=BUG_001, id="rdp-v6"),
    pytest.param(sg(rule(cidrs=["10.0.0.0/8", V4])), "FAIL", id="internet-among-private-cidrs"),
    pytest.param(sg(rule(frm=0, to=65535)), "FAIL", id="range-all-ports"),
    pytest.param(sg(rule(frm=20, to=25)), "FAIL", id="range-containing-22"),
    pytest.param(sg(rule(frm=22, to=100)), "FAIL", id="range-starting-at-22"),
    pytest.param(sg(rule(frm=3380, to=3400)), "FAIL", id="range-containing-3389"),
    pytest.param(sg(rule(frm=3389, to=4000)), "FAIL", id="range-starting-at-3389"),
    pytest.param(sg(rule(frm=1, to=22)), "FAIL", id="range-ending-at-22"),
    pytest.param(sg(rule(protocol="-1", frm=None, to=None)), "FAIL", id="all-protocols-v4"),
    pytest.param(
        sg(rule(protocol="-1", frm=None, to=None, cidrs=[V6])), "FAIL", marks=BUG_001, id="all-protocols-v6"
    ),
    pytest.param(sg(rule(protocol="TCP", frm=22, to=22)), "FAIL", id="protocol-case-insensitive"),
    pytest.param(sg(rule(frm=443, to=443), rule(frm=22, to=22)), "FAIL", id="second-rule-offends"),
    # ---- PASS
    pytest.param(sg(), "PASS", id="no-ingress-rules"),
    pytest.param(sg(rule(frm=443, to=443)), "PASS", id="https-only"),
    pytest.param(sg(rule(frm=443, to=443, cidrs=[V4, V6])), "PASS", id="https-v4-and-v6"),
    pytest.param(sg(rule(frm=22, to=22, cidrs=["198.51.100.0/24"])), "PASS", id="ssh-from-corp-cidr"),
    pytest.param(sg(rule(frm=22, to=22, cidrs=["10.0.0.0/8", "fd00::/8"])), "PASS", id="ssh-private-v4-v6"),
    pytest.param(sg(rule(protocol="udp", frm=22, to=22)), "PASS", id="udp-22"),
    pytest.param(sg(rule(protocol="udp", frm=0, to=65535)), "PASS", id="udp-all-ports"),
    pytest.param(sg(rule(protocol="icmp", frm=-1, to=-1)), "PASS", id="icmp"),
    pytest.param(sg(rule(frm=23, to=3388)), "PASS", id="range-between-22-and-3389"),
    pytest.param(sg(rule(frm=1, to=21)), "PASS", id="range-just-below-22"),
    pytest.param(sg(rule(frm=3390, to=65535)), "PASS", id="range-just-above-3389"),
    pytest.param(sg(rule(frm=22, to=22, cidrs=[])), "PASS", id="empty-cidr-list"),
    # ---- CANNOT_SCAN: malformed
    pytest.param({"group_id": "sg-1"}, "CANNOT_SCAN", id="ingress-missing"),
    pytest.param({"group_id": "sg-1", "ingress": "all"}, "CANNOT_SCAN", id="ingress-not-list"),
    pytest.param({"group_id": "sg-1", "ingress": ["x"]}, "CANNOT_SCAN", id="rule-not-object"),
    pytest.param(sg({"protocol": "tcp", "from_port": 22, "to_port": 22}), "CANNOT_SCAN", id="cidrs-missing"),
    pytest.param(sg(rule(frm="ssh", to=22)), "CANNOT_SCAN", id="from-port-non-numeric"),
    pytest.param(sg(rule(frm=22, to=None)), "CANNOT_SCAN", id="to-port-null"),
    pytest.param(sg(rule(frm=100, to=22)), "CANNOT_SCAN", id="inverted-range"),
    pytest.param(sg(rule(frm=22, to=70000)), "CANNOT_SCAN", id="port-out-of-range"),
    pytest.param(sg(rule(frm=True, to=True)), "CANNOT_SCAN", id="port-is-bool"),
]


@pytest.mark.scanner
@pytest.mark.parametrize(("resource", "expected"), CASES)
def test_ec2_ssh_rdp_exposure(resource, expected):
    status, details = evaluate(CHECK, resource)
    assert status == expected, details


@pytest.mark.scanner
def test_ec2_missing_group_id_is_cannot_scan():
    status, _ = evaluate(CHECK, {"ingress": []})
    assert status == "CANNOT_SCAN"
