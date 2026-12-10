"""Lock-down tests against the deployed honeypot. Stop-ship: fix the cause, never relax a test.

The target is the stack's PublicIp output, read fresh on each run (profile "honeypot", us-east-1):
a redeploy moves the IP, and a stale one would send logins and probes to someone else's host.

Run: HONEYPOT_AWS=1 pytest tests/smoke/test_lockdown.py -v   (the full stop-ship set: see tests/conftest.py)
"""
import ipaddress
import os
import socket

import pytest

from tests.smoke import session
from tests.smoke.session import run_session

LIVE = pytest.mark.skipif(os.environ.get("HONEYPOT_AWS") != "1", reason="set HONEYPOT_AWS=1 to test the deployed stack")


def global_ipv4(value: str) -> str:
    """Return `value` if it is a global IPv4 address, else raise ValueError."""
    ip = ipaddress.ip_address(value)  # raises ValueError on junk
    if ip.version != 4 or not ip.is_global:
        raise ValueError(f"not a global IPv4 address: {value!r}")
    return str(ip)


@pytest.fixture(scope="module")
def host() -> str:
    """The deployed PublicIp. boto3 is only touched here, so an offline run never reaches AWS."""
    if os.environ.get("HONEYPOT_AWS") != "1":
        pytest.skip("set HONEYPOT_AWS=1 to test the deployed stack")
    import boto3

    from analysis.export import stack_outputs

    cfn = boto3.Session(profile_name="honeypot", region_name="us-east-1").client("cloudformation")
    value = stack_outputs(cfn).get("PublicIp", "")
    try:
        return global_ipv4(value)
    except ValueError as e:
        pytest.fail(f"stack output PublicIp is unusable: {e}")


def probe(host: str, port: int, timeout: float = 3.0) -> str:
    """"open", "timeout" (no reply: what the security group gives) or "refused" (something answered)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "open"
    except TimeoutError:
        return "timeout"
    except ConnectionRefusedError:
        return "refused"


@pytest.mark.aws
@pytest.mark.stopship
@LIVE
def test_external_download_blocked(host):
    """The DOCKER-USER DROP stops the container's DNS, so Cowrie's wget fails at name resolution.

    Cowrie resolves the host before it connects and prints "unable to resolve host address" when
    the lookup fails. With the DROP missing, DNS to the VPC resolver works, the port-80 connect
    times out at the security group instead, and wget prints "Operation timed out": the first
    assert below then fails. Nothing leaves AWS in either case.

    This assumes the container uses the VPC resolver. With a public resolver the security group
    would block DNS too and this test would pass with the DROP missing; test_lockdown_ssm.py
    checks the container's resolv.conf for exactly that.
    """
    out = run_session(host, 22, "val-script", "pw", ["wget http://example.com/x -O /tmp/x", "ls -la /tmp/x"])
    assert out[0].strip() and out[1].strip(), f"a reply is missing, so the checks below prove nothing: {out!r}"
    assert "unable to resolve host address" in out[0], f"DNS was not blocked, so the DROP is not proven: {out[0]!r}"
    assert "saved" not in out[0].lower()
    assert "No such file" in out[1]


@pytest.mark.aws
@pytest.mark.stopship
@LIVE
def test_imds_credentials_not_reachable(host):
    """Covers Cowrie's own blocklist only, not IMDSv2 and not the DOCKER-USER DROP.

    Cowrie 3.1.8's curl and wget call communication_allowed() before they connect, and it refuses
    169.254.0.0/16 and every non-global address. So no request leaves Cowrie, and this test passes
    even with the DROP missing. It still guards the IMDS-credential goal against a Cowrie upgrade that loosens
    that blocklist. The DROP itself is covered by test_external_download_blocked (DNS egress) and
    tests/smoke/test_lockdown_ssm.py.
    """
    url = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
    # No non-empty check here: curl -s and wget -q print nothing on failure, so an empty reply is a pass.
    out = run_session(host, 22, "val-script", "pw", [f"curl -s {url}", f"wget -qO- {url}"])
    assert all("AccessKeyId" not in o for o in out)


@pytest.mark.aws
@pytest.mark.stopship
@LIVE
def test_only_port_22_open(host):
    assert probe(host, 22) == "open"
    # A refused connect means the packet reached a host, so the security group did not drop it.
    closed = (23, 80, 443, 2222, 3389, 6379, 2375)
    assert {p: probe(host, p) for p in closed} == {p: "timeout" for p in closed}


# Offline checks of the helpers the live tests rely on.

def test_global_ipv4_rejects_non_global():
    assert global_ipv4("1.1.1.1") == "1.1.1.1"  # the public resolver test_lockdown_ssm.py already probes
    for bad in ("", "example.com", "10.0.0.5", "127.0.0.1", "169.254.169.254", "192.0.2.10", "2606:4700::1"):
        with pytest.raises(ValueError):
            global_ipv4(bad)


def test_probe_tells_timeout_from_refused(monkeypatch):
    def raiser(exc):
        def fake(*a, **k):
            raise exc
        return fake

    monkeypatch.setattr(socket, "create_connection", raiser(TimeoutError()))
    assert probe("192.0.2.1", 80) == "timeout"
    monkeypatch.setattr(socket, "create_connection", raiser(ConnectionRefusedError()))
    assert probe("192.0.2.1", 80) == "refused"


class _ChattyChan:
    """Sends `chunk` forever and never a prompt."""

    def __init__(self, chunk: bytes):
        self.chunk = chunk

    def recv_ready(self):
        return True

    def recv(self, n):
        return self.chunk

    def exit_status_ready(self):
        return False


def test_read_stops_at_byte_cap():
    with pytest.raises(TimeoutError, match="bytes"):
        session._read_until_prompt(_ChattyChan(b"x" * 1000), 5.0, max_bytes=10_000, deadline=30.0)


def test_read_stops_at_overall_deadline():
    with pytest.raises(TimeoutError, match="overall"):
        session._read_until_prompt(_ChattyChan(b"x"), 5.0, max_bytes=10**9, deadline=0.2)
