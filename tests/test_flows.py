"""Spec for analysis/flows.py. Each test imports the module itself,
so a missing module fails these tests without stopping the rest of the suite."""
import importlib.util

import pytest

pytestmark = pytest.mark.xfail(
    importlib.util.find_spec("analysis.flows") is None, reason="analysis/flows.py is not written yet", raises=ImportError, strict=True)

HEADER = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"
ACCOUNT = "123456789012"
PRIVATE = "10.42.1.10"


def line(src, dport, action="REJECT", start=1764928800, packets=1, dst=PRIVATE):
    return f"2 {ACCOUNT} eni-0abc {src} {dst} 40000 {dport} 6 {packets} 40 {start} {start + 60} {action} OK"


NODATA = f"2 {ACCOUNT} eni-0abc - - - - - - - 1764928800 1764928860 - NODATA"
SKIPDATA = f"2 {ACCOUNT} eni-0abc - - - - - - - 1764928800 1764928860 - SKIPDATA"


def test_parse_skips_header_and_nodata():
    from analysis.flows import parse_flow_lines
    df = parse_flow_lines([HEADER, line("203.0.113.9", 22), NODATA, SKIPDATA])
    assert len(df) == 1
    assert df.iloc[0]["srcaddr"] == "203.0.113.9" and int(df.iloc[0]["dstport"]) == 22


def test_account_id_never_kept():
    from analysis.flows import parse_flow_lines
    df = parse_flow_lines([HEADER, line("203.0.113.9", 22)])
    assert not any("account" in c for c in df.columns)
    assert ACCOUNT not in df.to_csv()


def test_inbound_scans_filters_own_and_private():
    from analysis.flows import inbound_scans, parse_flow_lines
    df = parse_flow_lines([
        line("203.0.113.9", 6379),
        line("198.51.100.7", 3389),            # the operator's own IP
        line("10.42.1.5", 22),                 # inside the VPC
        line("172.16.0.1", 22),                # RFC 1918
        line("192.0.2.1", 22, dst="10.42.1.99"),  # not to the honeypot
    ])
    scans = inbound_scans(df, PRIVATE, "198.51.100.7")
    assert list(scans["srcaddr"]) == ["203.0.113.9"]


def test_ports_grouped_per_source():
    from analysis.flows import inbound_scans, parse_flow_lines
    df = parse_flow_lines([
        line("203.0.113.9", 6379, start=1764928800, packets=2),
        line("203.0.113.9", 2375, start=1764932400, packets=3),
        line("203.0.113.9", 6379, action="ACCEPT", start=1764936000, packets=1),
    ])
    row = inbound_scans(df, PRIVATE, None).set_index("srcaddr").loc["203.0.113.9"]
    assert list(row["ports"]) == [2375, 6379]
    assert int(row["packets"]) == 6 and int(row["rejected"]) == 2
    assert row["first_seen"] < row["last_seen"]
