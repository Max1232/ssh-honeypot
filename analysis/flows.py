"""VPC flow logs (default v2 format) → inbound traffic per source IP."""
import ipaddress

import pandas as pd

from analysis.report import own_ips

FIELDS = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status".split()
ACCOUNT = FIELDS.index("account-id")
COLUMNS = FIELDS[:ACCOUNT] + FIELDS[ACCOUNT + 1:]
INTS = ["srcport", "dstport", "protocol", "packets", "bytes", "start", "end"]
SCAN_COLUMNS = ["srcaddr", "ports", "first_seen", "last_seen", "packets", "rejected"]
RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def parse_flow_lines(lines) -> pd.DataFrame:
    """One row per OK record. The header, NODATA, SKIPDATA and malformed lines are skipped.

    The account ID is dropped before the frame is built, so it never reaches a column or a CSV.
    Only the flow-log service writes these files: a non-integer number field raises (fail closed).
    """
    rows = []
    for line in lines:
        f = line.split()
        if len(f) == len(FIELDS) and f[0] == "2" and f[-1] == "OK":
            rows.append(f[:ACCOUNT] + f[ACCOUNT + 1:])
    df = pd.DataFrame(rows, columns=COLUMNS)
    return df.astype({c: int for c in INTS})


def _rfc1918(ip: str) -> bool:
    # Not is_private: Python also calls the documentation ranges and others private, and those can be real sources.
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in RFC1918)


def inbound_records(flows: pd.DataFrame, private_ip: str, my_ip: str | None) -> pd.DataFrame:
    """The flow records inbound_scans counts: from public sources to the honeypot, replies and own IPs left out."""
    f = flows[(flows["dstaddr"] == private_ip) & ~flows["srcaddr"].isin(own_ips(my_ip))]
    # Replies to the instance's own tcp/443 calls (its only egress rule): from :443 to a Linux ephemeral port
    # (32768+), ACCEPT, or REJECT once the security group stops tracking the connection. Inbound allows only tcp,
    # so a non-tcp ACCEPT (an ICMP reply) is a reply too. Cost: a scanner sending from :443 to 32768+ is lost.
    f = f[~(((f["srcport"] == 443) & (f["dstport"] >= 32768)) | ((f["action"] == "ACCEPT") & (f["protocol"] != 6)))]
    private = {ip for ip in f["srcaddr"].unique() if _rfc1918(ip)}
    return f[~f["srcaddr"].isin(private)]


def inbound_scans(flows: pd.DataFrame, private_ip: str, my_ip: str | None) -> pd.DataFrame:
    """Every public source that sent to the honeypot, all ports (22 too): ports, first/last seen, packets, rejects.

    my_ip: the operator's IP(s), comma-separated, left out.
    Ports are per number, not per protocol: an ICMP record counts as port 0.
    """
    f = inbound_records(flows, private_ip, my_ip)
    if f.empty:
        return pd.DataFrame(columns=SCAN_COLUMNS).astype(
            {"first_seen": "datetime64[us, UTC]", "last_seen": "datetime64[us, UTC]", "packets": int, "rejected": int})
    out = f.assign(rejected=f["action"] == "REJECT").groupby("srcaddr", sort=True).agg(
        ports=("dstport", lambda s: sorted(int(p) for p in set(s))),
        first_seen=("start", "min"),
        last_seen=("end", "max"),
        packets=("packets", "sum"),
        rejected=("rejected", "sum"),
    ).reset_index()
    for c in ("first_seen", "last_seen"):
        out[c] = pd.to_datetime(out[c], unit="s", utc=True)
    return out[SCAN_COLUMNS]
