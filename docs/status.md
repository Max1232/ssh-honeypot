# Status: preliminary counts

**Preliminary.** The run is ongoing. These counts are a one-off snapshot of the export taken on 2026-12-10, and
this page is not updated as the run goes on. The full report comes at the end of the run and replaces this page.

The counts are aggregates only. This page names no attacker and says nothing about who the attackers are.

## Cowrie (SSH on port 22)

From the Cowrie events, 2026-12-04 to 2026-12-10. Four validation and marker sessions are left out.

| Count | Value |
|---|---|
| Sessions | 536 |
| Distinct source addresses | 288 |
| Login attempts (each success or failure counts once) | 81 |
| Logins the fake shell accepted | 74 |
| Sessions with at least one command after login | 70 |
| Sessions with more than one command | 13 |

Most sessions never try to log in: they connect and leave without trying. Cowrie accepts almost any username
and password on purpose (`docker/userdb.txt`), so most login attempts succeed.

## VPC flow logs (every port)

From the VPC flow logs, 2026-12-04 to 2026-12-10, counted with `analysis/flows.py` (`parse_flow_lines`,
`inbound_scans`). A flow record sums the packets between two addresses and ports over a window of up to one
minute. It is not one connection. Records from private addresses, the operator's address and replies to the honeypot's own
outbound HTTPS calls are left out. Older operator addresses from test runs are not, so the source counts can be
high by a few.

| Count | Value |
|---|---|
| Flow records kept | 119,843 |
| Distinct public source addresses that sent packets | 15,715 |
| Of those, to a port other than 22 | 15,487 |
| Of those, to port 22 | 619 |
| Distinct destination ports | 30,942 |

A source can send to port 22 and to other ports, so the two "Of those" rows overlap. Ports are counted by
number: TCP and UDP to the same number count once.

A source address is not always a scanner: the count also holds spoofed sources and backscatter. More sources
reach port 22 in the flow logs (619) than in Cowrie (288): a source that never finishes the TCP handshake, or a
spoofed one, opens no Cowrie session.

Flow records kept per UTC day. The first and last days are partial: the run started on 2026-12-04, and the export was
taken on 2026-12-10.

| Day | Records |
|---|---|
| 2026-12-04 (partial) | 3,187 |
| 2026-12-05 | 19,196 |
| 2026-12-06 | 19,877 |
| 2026-12-07 | 20,781 |
| 2026-12-08 | 20,361 |
| 2026-12-09 | 19,462 |
| 2026-12-10 (partial) | 16,979 |

Top 10 destination ports by number of distinct source addresses. Port 0 is mostly ICMP (for example ping). It also
counts other protocols that have no ports, and packets sent to port 0.

| Port | Sources |
|---|---|
| 0 | 815 |
| 23 | 701 |
| 443 | 669 |
| 22 | 619 |
| 80 | 577 |
| 8080 | 401 |
| 3389 | 313 |
| 8443 | 288 |
| 3000 | 258 |
| 8000 | 243 |
