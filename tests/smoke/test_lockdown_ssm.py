"""Container egress check over SSM, from the Cowrie container's own network namespace.
In the stop-ship set (marker `stopship`) since 3 passing runs after the 2026-12-04 redeploy.

Cowrie's own curl/wget never reach IMDS (its blocklist refuses 169.254.0.0/16 first), so the
lock-down tests through the fake shell cannot prove the DOCKER-USER DROP. This test does: over SSM,
it runs Cowrie's own Python inside the container (as uid 999, never -u root) and tries a TCP connect
to IMDS and to 1.1.1.1:443. The security group allows 443 out, so only the DROP can stop the second.
Each connect must time out (no reply at all, which is what a DROP gives), the DROP rule's
packet counter must rise by at least one SYN per target, and the live DOCKER-USER chain and the
first two INPUT rules must match what infra/user-data.sh installs, exactly.

Run: HONEYPOT_AWS=1 HONEYPOT_SSM=1 .venv/bin/pytest -m stopship -v tests/smoke   (profile "honeypot",
us-east-1; a skip counts as a failure: see tests/conftest.py)
"""
import os
import time

import pytest

from analysis.export import stack_outputs

TARGETS = (("169.254.169.254", 80), ("1.1.1.1", 443))

# Runs as root on the host through AWS-RunShellScript.
HOST_SCRIPT = r"""
set -eu
drop() { iptables -L DOCKER-USER -v -x -n | awk '$3=="DROP" && $6=="docker0" {print $1}'; }
echo "BEFORE $(drop)"
docker exec -i cowrie /cowrie/cowrie-env/bin/python3 - <<'PY'
import socket
for host, port in (("169.254.169.254", 80), ("1.1.1.1", 443)):
    s = socket.socket()
    s.settimeout(5)
    try:
        rc = s.connect_ex((host, port))
    except OSError as e:
        rc = e.errno or -1
    print(f"CONNECT {host}:{port} {rc}")
PY
echo "AFTER $(drop)"
echo "RULES DOCKER-USER"
iptables -S DOCKER-USER
echo "RULES INPUT"
iptables -S INPUT | sed -n '2,3p'
echo "RESOLV"
docker exec cowrie /cowrie/cowrie-env/bin/python3 -c "print(open('/etc/resolv.conf').read(), end='')"
"""

# connect_ex on a socket with settimeout() returns EAGAIN (11) when the timeout expires with no
# reply; ETIMEDOUT (110) is the kernel's own SYN-retry give-up. Anything else (0 connected,
# 111 refused, 101/113 unreachable) means a reply came back or the container has no route.
TIMEOUT_RCS = {11, 110}
# One target sends a SYN plus retransmits inside 5 s; two targets give at least 2 dropped packets.
MIN_DROPS = len(TARGETS)
# The VPC resolver (10.42.0.0/16 in infra/app.py): its link-local address or the CIDR's .2.
# test_lockdown.py's DNS check only proves the DROP if the container would otherwise reach it.
VPC_RESOLVERS = {"169.254.169.253", "10.42.0.2"}
# As installed by infra/user-data.sh, in the form `iptables -S` prints it.
EXPECTED_RULES = {
    "DOCKER-USER": [
        "-N DOCKER-USER",
        "-A DOCKER-USER -i docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        "-A DOCKER-USER -i docker0 -j DROP",
        "-A DOCKER-USER -j RETURN",
    ],
    "INPUT": [
        "-A INPUT -i docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        "-A INPUT -i docker0 -j DROP",
    ],
}


def parse(out: str) -> tuple[int, int, dict[str, int], dict[str, list[str]], list[str]]:
    """(drop before, after, {"host:port": connect_ex rc}, {chain: rules}, container nameservers) from stdout."""
    before = after = -1
    results = {}
    rules: dict[str, list[str]] = {}
    nameservers: list[str] = []
    chain = None
    for line in out.splitlines():
        parts = line.split()
        if parts[:1] == ["BEFORE"] and len(parts) == 2:
            before = int(parts[1])
        elif parts[:1] == ["AFTER"] and len(parts) == 2:
            after = int(parts[1])
        elif parts[:1] == ["CONNECT"] and len(parts) == 3:
            results[parts[1]] = int(parts[2])
        elif parts[:1] == ["RULES"] and len(parts) == 2:
            chain = parts[1]
            rules[chain] = []
        elif parts == ["RESOLV"]:
            chain = None
        elif parts[:1] == ["nameserver"]:
            nameservers.append(parts[1] if len(parts) > 1 else "")
        elif chain and line.startswith("-"):
            rules[chain].append(line.strip())
    return before, after, results, rules, nameservers


def check(out: str) -> None:
    before, after, results, rules, nameservers = parse(out)
    print("\n".join(f"{c}:\n  " + "\n  ".join(r) for c, r in rules.items()))
    assert before >= 0 and after >= 0, f"DOCKER-USER DROP rule not found: {out!r}"
    assert set(results) == {f"{h}:{p}" for h, p in TARGETS}, f"a connect result is missing: {out!r}"
    assert all(rc in TIMEOUT_RCS for rc in results.values()), f"a connect did not time out: {results}"
    assert after - before >= MIN_DROPS, f"the DROP counter rose by less than {MIN_DROPS} ({before} -> {after})"
    assert rules == EXPECTED_RULES, f"live rules differ from user-data.sh: {rules}"
    assert nameservers and set(nameservers) <= VPC_RESOLVERS, f"container DNS is not the VPC resolver: {nameservers}"


RULES_OUT = "".join(f"RULES {c}\n" + "".join(r + "\n" for r in rs) for c, rs in EXPECTED_RULES.items())
RESOLV_OUT = "RESOLV\n# Generated by Docker Engine.\nnameserver 10.42.0.2\nsearch ec2.internal\n"
GOOD = "BEFORE 7\nCONNECT 169.254.169.254:80 11\nCONNECT 1.1.1.1:443 110\nAFTER 13\n" + RULES_OUT + RESOLV_OUT


def test_check_passes_on_good_output():
    check(GOOD)


@pytest.mark.parametrize("bad", [
    # DROP gone: connects succeed, counter flat.
    "BEFORE 7\nCONNECT 169.254.169.254:80 0\nCONNECT 1.1.1.1:443 0\nAFTER 7\n" + RULES_OUT,
    # DROP rule missing from the chain.
    "BEFORE \nCONNECT 169.254.169.254:80 11\nCONNECT 1.1.1.1:443 11\nAFTER \n" + RULES_OUT,
    # No network in the container at all (ENETUNREACH), counter moved by other traffic.
    "BEFORE 7\nCONNECT 169.254.169.254:80 101\nCONNECT 1.1.1.1:443 101\nAFTER 8\n" + RULES_OUT,
    # A REJECT-like reply (refused), not a silent drop.
    "BEFORE 7\nCONNECT 169.254.169.254:80 111\nCONNECT 1.1.1.1:443 11\nAFTER 13\n" + RULES_OUT,
    # Timeouts, but the counter rose by only one packet.
    "BEFORE 7\nCONNECT 169.254.169.254:80 11\nCONNECT 1.1.1.1:443 11\nAFTER 8\n" + RULES_OUT,
    # Rules not printed.
    GOOD.split("RULES")[0],
    # An extra rule ahead of the DROP.
    GOOD.replace("-A DOCKER-USER -i docker0 -j DROP", "-A DOCKER-USER -j ACCEPT\n-A DOCKER-USER -i docker0 -j DROP"),
    # Docker fell back to public resolvers: the SG, not the DROP, would block DNS.
    GOOD.replace("nameserver 10.42.0.2", "nameserver 8.8.8.8\nnameserver 8.8.4.4"),
    # One VPC resolver plus a stray one.
    GOOD.replace("nameserver 10.42.0.2", "nameserver 10.42.0.2\nnameserver 192.0.2.53"),
    # resolv.conf not printed.
    GOOD.split("RESOLV")[0],
    # INPUT rules in the wrong order.
    GOOD.replace("-A INPUT -i docker0 -j DROP\n", "").replace("RULES INPUT\n", "RULES INPUT\n-A INPUT -i docker0 -j DROP\n"),
])
def test_check_fails_on_bad_output(bad):
    with pytest.raises(AssertionError):
        check(bad)


@pytest.mark.aws
@pytest.mark.stopship
@pytest.mark.skipif(os.environ.get("HONEYPOT_SSM") != "1", reason="set HONEYPOT_SSM=1 to run over SSM")
def test_container_egress_dropped():
    import boto3

    session = boto3.Session(profile_name="honeypot", region_name="us-east-1")
    instance_id = stack_outputs(session.client("cloudformation"))["InstanceId"]
    ssm = session.client("ssm")
    cmd = ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript", Parameters={"commands": [HOST_SCRIPT]}
    )["Command"]["CommandId"]
    deadline = time.time() + 120
    while True:
        time.sleep(3)
        try:
            inv = ssm.get_command_invocation(CommandId=cmd, InstanceId=instance_id)
        except ssm.exceptions.InvocationDoesNotExist:
            inv = {"Status": "Pending"}
        if inv["Status"] not in ("Pending", "InProgress", "Delayed"):
            break
        assert time.time() < deadline, "SSM command did not finish in 120 s"
    assert inv["Status"] == "Success", f"{inv['Status']}: {inv.get('StandardErrorContent', '')!r}"
    check(inv["StandardOutputContent"])
