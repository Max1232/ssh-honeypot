"""IP enrichment: Team Cymru (ASN, country), GreyNoise (classification), ThreatDefence (AI-agent infra).

CLI (stage 2 of the report, on the host, network on; see docs/RUNBOOK.md "Report"):
  MY_IP=<ip>[,<ip>...] [GREYNOISE_API_KEY=<key>] python -m analysis.enrich lookup [--max-lookups N]

Run it from the repo root: it always uses ./data, never HP_DATA. It reads data/derived/lookup-ips.txt (written by the container's `report ips` stage), checks every line
before any network call, and sends only attacker IPs out: the operator's and honeypot's IPs are dropped again.
"""
import ipaddress
import json
import os
import socket
import stat
import sys
import tempfile
import time

import pandas as pd
import requests

GREYNOISE_URL = "https://api.greynoise.io/v3/community/{}"
CLASSES = {"malicious", "benign", "unknown"}
# The same rule on every 3.12.x, whatever its is_global table says.
_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")]
COLUMNS = ["ip", "asn", "country", "as_name", "label", "label_sources", "sessions", "first_seen", "last_seen",
           "returns", "max_gap_hours", "scanned_ports"]


def is_lookup_ip(s) -> bool:
    """A public IPv4 address in canonical form: the only thing allowed to leave the laptop."""
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return (ip.version == 4 and str(ip) == s and ip.is_global and not ip.is_multicast
            and not any(ip in n for n in _BLOCKED))


def lookup_ips(text: str, exclude=frozenset()) -> list[str]:
    """Every line must pass is_lookup_ip, or nothing is returned. Excluded IPs and duplicates dropped, order kept."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    bad = [i for i, line in enumerate(lines, 1) if not is_lookup_ip(line)]
    if bad:
        # Line numbers only: the line itself may be attacker text.
        raise ValueError(f"{len(bad)} invalid lines, first at line(s) {bad[:10]}")
    return [ip for ip in dict.fromkeys(lines) if ip not in exclude]


def load_threatdefence(text: str) -> set[str]:
    """Feed entries as a set of IP strings. An IPv4 range of /24 or narrower is unpacked into its addresses."""
    out = set()
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "/" not in s:
            out.add(s)
            continue
        try:
            net = ipaddress.IPv4Network(s, strict=False)
        except ValueError:
            net = None
        if net is None or net.prefixlen < 24:
            raise ValueError(f"threatdefence line {n}: not an IPv4 range of /24 or narrower")
        out.update(map(str, net))
    return out


def parse_cymru(text: str) -> dict[str, dict]:
    """Verbose bulk answer: AS | IP | BGP prefix | CC | registry | allocated | AS name."""
    out = {}
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|", 6)]
        if len(parts) != 7 or line.startswith("Bulk mode;"):
            continue
        out[parts[1]] = {"asn": parts[0], "country": parts[3], "as_name": parts[6]}
    return out


def cymru_lookup(ips, host="whois.cymru.com", port=43, connect=socket.create_connection) -> str:
    query = "begin\nverbose\n" + "".join(f"{ip}\n" for ip in ips) + "end\n"
    with connect((host, port), timeout=60) as sock:
        sock.sendall(query.encode())
        chunks = []
        while data := sock.recv(65536):
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", "replace")


def _clean(body) -> dict:
    """Only the fields the report uses, from the allow-list: nothing else from the API is kept."""
    body = body if isinstance(body, dict) else {}
    cls = body.get("classification")
    return {"classification": cls if cls in CLASSES else "unknown",
            "noise": body.get("noise") is True, "riot": body.get("riot") is True}


def _write_atomic(path: str, text: str) -> None:
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def greynoise_lookup(ips, cache_path, max_lookups=10, fetch=requests.get, sleep=time.sleep, api_key=None,
                     status=None) -> dict:
    """GreyNoise Community classification per IP, cached in cache_path.

    Cached IPs never fetch. Up to max_lookups uncached IPs fetch, in order; a 404 (not observed) caches as
    unknown; 401, 429 or any other error stops all fetching. IPs not looked up return unchecked (not cached).
    The cache is rewritten only when an entry was added, so max_lookups=0 never writes.
    status, if a dict, gets "stopped": the HTTP code, or 0 for no answer, when fetching stopped early.
    """
    try:
        with open(cache_path) as fh:
            raw = json.load(fh)
        cache = {ip: _clean(v) for ip, v in raw.items()} if isinstance(raw, dict) else {}
    except FileNotFoundError:
        cache = {}
    headers = {"key": api_key} if api_key else {}
    out, fetched, added, stopped = {}, 0, False, False
    try:
        for ip in ips:
            if ip in cache:
                out[ip] = cache[ip]
                continue
            if stopped or fetched >= max_lookups:
                out[ip] = {"classification": "unchecked"}
                continue
            if fetched:
                sleep(1)
            fetched += 1
            try:
                # No redirects: requests would resend the key header to the new host.
                r = fetch(GREYNOISE_URL.format(ip), headers=headers, timeout=10, allow_redirects=False)
            except requests.RequestException:
                r = None
            body = None
            if r is not None and r.status_code == 200:
                try:
                    body = r.json()
                except ValueError:
                    r = None  # a 200 that is not JSON: treat as no answer
            if r is not None and r.status_code == 200:
                cache[ip] = out[ip] = _clean(body)
            elif r is not None and r.status_code == 404:
                cache[ip] = out[ip] = {"classification": "unknown", "noise": False, "riot": False}
            else:
                stopped = True  # 401, 429, 3xx, 5xx or no answer: stop, leave this IP unchecked
                if status is not None:
                    status["stopped"] = r.status_code if r is not None else 0
                out[ip] = {"classification": "unchecked"}
                continue
            added = True
    finally:
        if added:
            _write_atomic(cache_path, json.dumps(cache, indent=1, sort_keys=True))
    return out


def label_ip(ip, td, gn) -> tuple[str, list[str]]:
    entry = gn.get(ip)
    sources = (["threatdefence"] if ip in td else []) + (
        ["greynoise"] if entry and entry.get("classification") != "unchecked" else [])
    cls = (entry or {}).get("classification")
    if ip in td:
        label = "ai_agent_infra"
    elif cls == "malicious":
        label = "known_malicious"
    elif cls == "benign" or (entry or {}).get("riot") is True:
        label = "known_benign_scanner"
    elif cls == "unchecked":
        label = "unchecked"
    else:
        label = "unknown"
    return label, sources


def _gap_hours(s: pd.DataFrame) -> float:
    s = s.sort_values("start", kind="stable")
    prev_end = s["end"].cummax().shift()
    gap = (s["start"] - prev_end).dt.total_seconds().max()
    return max(float(gap), 0.0) / 3600 if pd.notna(gap) else 0.0


def enrich(sessions: pd.DataFrame, scans: pd.DataFrame, td, gn, asn) -> pd.DataFrame:
    """One row per IP in sessions.src_ip or scans.srcaddr, with the columns in COLUMNS."""
    ports = {ip: list(p) for ip, p in zip(scans["srcaddr"], scans["ports"])}
    by_ip = dict(tuple(sessions.groupby("src_ip", sort=False))) if len(sessions) else {}
    rows = []
    for ip in list(dict.fromkeys(list(sessions["src_ip"]) + list(scans["srcaddr"]))):
        s = by_ip.get(ip)
        label, sources = label_ip(ip, td, gn)
        info = asn.get(ip, {"asn": "NA", "country": "", "as_name": ""})
        rows.append({
            "ip": ip, "asn": info["asn"], "country": info["country"], "as_name": info["as_name"],
            "label": label, "label_sources": sources,
            "sessions": 0 if s is None else len(s),
            "first_seen": pd.NaT if s is None else s["start"].min(),
            "last_seen": pd.NaT if s is None else s["end"].max(),
            "returns": 0 if s is None else s["start"].dt.tz_convert("UTC").dt.date.nunique() - 1,
            "max_gap_hours": 0.0 if s is None else _gap_hours(s),
            "scanned_ports": ports.get(ip, []),
        })
    return pd.DataFrame(rows, columns=COLUMNS)


def read_derived(path: str) -> str:
    """Read a file the container wrote: no symlink, regular file only (the container could plant either)."""
    # O_NONBLOCK: a FIFO planted here would otherwise block the open forever; it has no effect on a file.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, encoding="utf-8") as fh:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path} is not a regular file")
        return fh.read()


def main(argv=None) -> int:  # pragma: no cover - network glue, run by hand as report stage 2 (docs/RUNBOOK.md)
    import argparse

    from analysis.report import honeypot_ips, own_ips

    p = argparse.ArgumentParser(prog="python -m analysis.enrich")
    p.add_argument("stage", choices=["lookup"])
    p.add_argument("--max-lookups", type=int, default=10)
    a = p.parse_args(argv)
    mine = own_ips(os.environ.get("MY_IP"))
    if not mine:
        print("set MY_IP to the operator's IP(s), comma-separated", file=sys.stderr)
        return 2
    try:
        with open("data/meta.json") as fh:
            exclude = mine | honeypot_ips(json.load(fh))
        ips = lookup_ips(read_derived("data/derived/lookup-ips.txt"), exclude)
    except (OSError, ValueError, KeyError, TypeError) as e:
        # No path or line content: the exception type, and for the gate only its line numbers.
        detail = str(e) if isinstance(e, ValueError) and "invalid lines" in str(e) else type(e).__name__
        print(f"lookup aborted before any network call: {detail}", file=sys.stderr)
        return 2
    print(f"lookup ips: {len(ips)}")
    try:
        st = {}
        gn = greynoise_lookup(ips, "data/cache/greynoise.json", a.max_lookups,
                              api_key=os.environ.get("GREYNOISE_API_KEY"), status=st)
        print(f"greynoise checked: {sum(v['classification'] != 'unchecked' for v in gn.values())}")
        if "stopped" in st:
            print(f"greynoise stopped: {st['stopped'] or 'no answer'}")
        # A stale answer must not survive a failed lookup: stage build then fails instead of using it.
        try:
            os.unlink("data/cache/cymru.txt")
        except FileNotFoundError:
            pass
        _write_atomic("data/cache/cymru.txt", cymru_lookup(ips))
        print(f"cymru answers: {len(parse_cymru(open('data/cache/cymru.txt').read()))}")
    except (OSError, ValueError) as e:
        print(f"lookup failed: {type(e).__name__}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("lookup interrupted (GreyNoise answers so far are cached)", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:  # before the network part: nothing to save
        print("lookup interrupted", file=sys.stderr)
        sys.exit(130)
