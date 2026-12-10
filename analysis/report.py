"""Build report/REPORT.md from the exported data.

CLI: MY_IP=<ip>[,<ip>...] AWS_ACCOUNT_ID=<id> python -m analysis.report   (the honeypot's IPs from data/meta.json)

Every attacker-controlled string (commands, usernames, passwords, client versions, IPs, AS names) goes
through safe() before it reaches the report: control characters removed, URLs and dots defanged,
HTML escaped, Markdown punctuation escaped. scrub() runs on the final text and removes the operator's
own IPs, every recorded public and private IP of the honeypot (raw and defanged) and the AWS account ID.
"""
import html
import re
import unicodedata
from collections import Counter

import pandas as pd

STACKMONSTERS = {"seconds_to_first_login_attempt": "74 s", "attempts_24h": "over 9,000", "distinct_ips_24h": "127"}
LOGIN_EVENTS = ("cowrie.login.failed", "cowrie.login.success")
EXPECTED = {"script": "script", "human": "human", "agent": "ai_agent"}
# Every username the operator's own runs use: validation (load.MARKERS) plus the lock-down runs' val-locked.
MARKER_LOGINS = {"val-script", "val-human", "val-agent", "val-locked"}

LOCKDOWN = """Cowrie 3.1.8 runs unchanged in Docker as uid 999 on one t3.micro. There is no admin SSH; the operator uses SSM only.
The container cannot reach anything: the DOCKER-USER chain drops every packet from docker0 except replies
to inbound connections, and two INPUT rules do the same for the host. IMDSv2 is required with hop limit 1.
The lock-down tests showed a download from the fake shell fails (its DNS lookup is dropped), that the
fake shell never returns IMDS credentials, and that only port 22 accepts connections."""

LIMITS = [
    "One sensor, one region, one IP: the traffic is a sample, not a census.",
    "Login-only sessions are grouped by client fingerprint (HASSH and version) alone, which is coarse.",
    "Actor labels come from TTY timing heuristics calibrated on three validation sessions. They are likely, not certain.",
    "Sessions that share a TTY file (Cowrie marks them duplicate) cannot be labelled from their own timing.",
    "IP labels depend on GreyNoise (capped lookups, so some IPs stay unchecked) and on the ThreatDefence feed at one commit.",
    "The public IP of the first deploy (2026-12-03) was not recorded, so the report cannot redact it if attacker text holds it.",
]

_MD = re.compile(r"([\\`*_{}\[\]()#+!|~])")
_INVISIBLE = {"Cc", "Cf", "Zl", "Zp"}  # controls, format chars (RTL override, zero-width), line/para separators
MAX_FIELD = 200
# A dot between IP octets, raw or as safe() writes it (\[.\]), or defanged without escapes ([.]).
_SEP = r"(?:\.|\\\[\.\\\]|\[\.\])"
# Between octets also a dash, as in AWS host names (ec2-203-0-113-7..., ip-10-42-0-5); not in the
# boundary checks, so "ec2-" before an IP does not stop the match.
_JOIN = r"(?:\.|-|\\\[\.\\\]|\[\.\])"
REDACTED = "[REDACTED]"  # plain text: GitHub would drop an HTML-like <redacted> as a tag


def safe(value) -> str:
    """Attacker text made inert for Markdown and HTML, with URLs and dots defanged, at most MAX_FIELD chars."""
    text = unicodedata.normalize("NFKC", str(value))  # fullwidth dots and letters become ASCII first
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = "".join(c for c in text if unicodedata.category(c) not in _INVISIBLE)
    if len(text) > MAX_FIELD:
        # No partial IP at the cut: three octets would no longer match scrub().
        text = re.sub(r"[\d.]+$", "", text[:MAX_FIELD]) + "…"
    # No word boundaries: "1https://" and "_http://" must be caught too. Every "://" is broken, whatever
    # the scheme, so no host (a dotless decimal IP included) can autolink, and script schemes are broken.
    text = re.sub(r"(?i)(h)tt(ps?)(?=:)", r"\1xx\2", text)
    text = re.sub(r"(?i)ftp(?=:)", "fxp", text)
    text = text.replace("://", "[:]//")
    text = re.sub(r"(?i)(javascript|vbscript|data):", r"\1[:]", text)
    # Every dot is defanged, file names too (x.sh -> x[.]sh): a little harder to read, never a live host.
    text = text.replace(".", "[.]")
    return _MD.sub(r"\\\1", html.escape(text, quote=False))


def own_ips(my_ip: str | None) -> set[str]:
    """MY_IP as a set: it may list several IPs, comma-separated, if the operator's IP changed during the run."""
    return {ip.strip() for ip in (my_ip or "").split(",") if ip.strip()}


def _ip_pattern(ip: str) -> str:
    octets = [rf"0*{int(o)}" for o in ip.split(".")]
    # Not part of a longer IP: no digit, and no separator followed by a digit, on either side.
    before = r"(?<!\d)(?<!\d\.)(?<!\d\\\[\.\\\])(?<!\d\[\.\])"
    return before + _JOIN.join(octets) + rf"(?!\d)(?!{_SEP}\d)"


def scrub(text: str, my_ip: str | None, account_id: str | None) -> str:
    """Replace the given IPs (raw, defanged or zero-padded) and the account ID (any - or space grouping)."""
    for ip in own_ips(my_ip):
        text = re.sub(_ip_pattern(ip), REDACTED, text)
    if account_id:
        digits = "[- ]?".join(re.escape(d) for d in account_id)
        text = re.sub(rf"(?<![\d-]){digits}(?!\d)", REDACTED, text)
    return text


def honeypot_ips(meta: dict, private_only: bool = False) -> set[str]:
    """The honeypot's own IPs over every deploy recorded in data/meta.json."""
    keys = ("private_ip",) if private_only else ("private_ip", "public_ip")
    return {d[k] for d in meta["deploys"] for k in keys if d.get(k)}


def tty_path(name) -> str | None:
    """data/tty/<name> only for a SHA-256 file name: the name comes from the events file."""
    return f"data/tty/{name}" if isinstance(name, str) and re.fullmatch(r"[0-9a-f]{64}", name) else None


def marker_ips(events: pd.DataFrame) -> set[str]:
    """Every src_ip that tried an exact marker login, successful or failed, from any IP.

    The analysis leaves these out and the scrub redacts them, so validation and lock-down runs stay out of
    the wild data even from an older operator IP. Cost: an attacker who uses a marker name is left out too.
    """
    if "username" not in events:
        return set()
    hit = events["eventid"].isin(LOGIN_EVENTS) & events["username"].isin(MARKER_LOGINS)
    return set(events.loc[hit, "src_ip"])


def baseline(events: pd.DataFrame, launch_time: str, my_ips: set[str] = frozenset()) -> dict:
    """First-24-hour numbers from launch_time (data/meta.json), own IPs and marker IPs excluded."""
    t0 = pd.Timestamp(launch_time)
    t0 = t0.tz_localize("UTC") if t0.tzinfo is None else t0.tz_convert("UTC")
    # Validation logins come from the operator's IPs; marker_ips() also drops any IP that tried a marker
    # name, so a validation or lock-down run from an IP no longer in MY_IP never counts.
    logins = events[events["eventid"].isin(LOGIN_EVENTS) & ~events["src_ip"].isin(set(my_ips) | marker_ips(events))]
    if logins.empty:
        return {"seconds_to_first_login_attempt": None, "attempts_24h": 0, "distinct_ips_24h": 0}
    day = logins[logins["timestamp"] < t0 + pd.Timedelta(hours=24)]
    return {
        "seconds_to_first_login_attempt": (logins["timestamp"].min() - t0).total_seconds(),
        "attempts_24h": len(day),
        "distinct_ips_24h": day["src_ip"].nunique(),
    }


def _table(header: list[str], rows: list[list]) -> list[str]:
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    return out + ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]


LABELS = {"no_interaction", "human", "script", "ai_agent", "unknown"}
CONFIDENCES = {"high", "low"}


def _ts(value) -> str:
    """A timestamp as ISO text; anything that is not a time raises instead of reaching the report."""
    return pd.Timestamp(value).isoformat()


def _likely(label, confidence) -> str:
    # Known values print as they are; anything else (the classifier is separate code) is escaped.
    label = label if label in LABELS else safe(label)
    confidence = confidence if confidence in CONFIDENCES else safe(confidence)
    return f"likely {label} ({confidence})"


_TECH = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")


def _tech(t) -> str:
    # A strictly valid ATT&CK ID cannot be a URL, host or markup, so it prints raw (pasteable); anything else is escaped.
    return t if isinstance(t, str) and _TECH.fullmatch(t) else safe(t)


def _list(values) -> str:
    return "; ".join(safe(v) for v in (values if isinstance(values, (list, tuple)) else []))


def build_report(*, baseline: dict, ips: pd.DataFrame, scans: pd.DataFrame, sessions: pd.DataFrame,
                 campaigns: pd.DataFrame, td_sha: str, foreign_marker_ips: int = 0) -> str:
    """The report as Markdown. sessions carries actor_label/actor_confidence, and techniques for real sessions.

    foreign_marker_ips: how many marker IPs (marker_ips()) are not the operator's, for the Limits section.
    """
    real = sessions[~sessions["is_validation"].astype(bool)]
    # The latest session per marker only, as tests/test_validation.py grades it.
    val = sessions[sessions["is_validation"].astype(bool)].sort_values("start", kind="stable")
    val = val.drop_duplicates("validation_label", keep="last")
    md = ["# SSH honeypot report", ""]

    md += ["## Baseline vs StackMonsters", ""]
    md += _table(["metric", "this honeypot", "StackMonsters"],
                 [[k, baseline.get(k), v] for k, v in STACKMONSTERS.items()]) + [""]

    md += ["## Setup and lock-down", "", LOCKDOWN, ""]

    md += ["## IP labels", ""]
    md += _table(["label", "IPs"], [[safe(k), v] for k, v in ips["label"].value_counts().items()]) + [""]
    asns = ips.groupby(["asn", "as_name"]).size().sort_values(ascending=False).head(10)
    md += _table(["ASN", "AS name", "IPs"], [[safe(a), safe(n), c] for (a, n), c in asns.items()]) + [""]
    md += _table(["country", "IPs"], [[safe(k), v] for k, v in ips["country"].value_counts().head(10).items()]) + [""]
    td = int((ips["label"] == "ai_agent_infra").sum())
    md += [f"ThreatDefence matches: {td} (feed commit {safe(td_sha)})", ""]

    md += ["## Port scans", ""]
    ports = Counter(int(p) for ps in scans["ports"] for p in ps)  # int(): a stray string fails closed
    md += _table(["port", "sources"], [[p, n] for p, n in ports.most_common(10)]) + [""]
    both = sorted(set(scans["srcaddr"]) & set(real["src_ip"]))
    md += [f"IPs that both scanned and tried SSH: {len(both)}", ""] + [f"- {safe(ip)}" for ip in both] + [""]

    md += ["## Campaigns", ""]
    md += _table(
        ["campaign", "kind", "sessions", "IPs", "first seen", "last seen", "techniques", "top usernames", "example commands"],
        [[safe(r.campaign_id), safe(r.kind), int(r.sessions), int(r.ips), _ts(r.first_seen), _ts(r.last_seen),
          "; ".join(_tech(t) for t in (r.techniques if isinstance(r.techniques, (list, tuple)) else [])),
          _list(r.top_usernames), _list(r.example_commands)] for r in campaigns.itertuples()]) + [""]
    tech = Counter(t for ts in real.get("techniques", pd.Series(dtype=object)) for t in (ts or []))
    md += _table(["ATT&CK technique", "sessions"], [[_tech(t), n] for t, n in tech.most_common()]) + [""]
    md += ["Login-only sessions are grouped by client fingerprint alone, so one campaign row can hold unrelated bots.", ""]

    md += ["## Actors", "", "Validation sessions:", ""]
    md += _table(["marker", "expected", "result"],
                 [[safe(r.validation_label), EXPECTED.get(r.validation_label, "?"),
                   _likely(r.actor_label, r.actor_confidence)] for r in val.itertuples()]) + [""]
    wild = Counter(_likely(r.actor_label, r.actor_confidence) for r in real.itertuples())
    md += ["Sessions in the wild:", ""] + _table(["label", "sessions"], wild.most_common()) + [""]
    if not real["actor_label"].isin(["human", "ai_agent"]).any():
        md += ["No humans or AI agents found in the wild.", ""]

    md += ["## Limits", ""] + [f"- {line}" for line in LIMITS]
    md += [f"- IPs other than the operator's that tried a validation marker login: {int(foreign_marker_ips)}. "
           "They are left out of the analysis and redacted, in case one was an older operator IP.", ""]
    return "\n".join(md)


def main() -> None:  # pragma: no cover - glue over the data/ directory, run by hand
    import glob
    import gzip
    import json
    import os

    from analysis import actors, campaigns, enrich, flows, ttylog
    from analysis.load import build_sessions, load_events, real_sessions

    my_ip, account = os.environ.get("MY_IP"), os.environ.get("AWS_ACCOUNT_ID")
    mine = own_ips(my_ip)
    if not mine:
        raise SystemExit("set MY_IP to the operator's IP(s), comma-separated, so own sessions are left out")
    account = re.sub(r"[- ]", "", account or "")
    if not re.fullmatch(r"\d{12}", account):
        raise SystemExit("set AWS_ACCOUNT_ID to the 12-digit account ID so the report can scrub it")
    meta = json.load(open("data/meta.json"))
    private_ips = sorted(honeypot_ips(meta, private_only=True))  # every deploy, recorded at export
    if not private_ips:
        raise SystemExit("data/meta.json records no deploy: run python -m analysis.export")
    events = load_events("data/events")
    sessions = build_sessions(events, my_ip)

    def actor(row):
        # Cowrie marked the TTY file a duplicate: it holds the first session's timing, not this one's,
        # so this session's actor cannot be read from it.
        if row.tty_duplicate:
            return "unknown", "low"
        path = tty_path(row.ttylog)
        chunks = ttylog.read(path) if path and os.path.exists(path) else []
        return actors.classify(actors.features(chunks))

    sessions[["actor_label", "actor_confidence"]] = [actor(r) for r in sessions.itertuples()]
    real = real_sessions(sessions, None)
    markers = marker_ips(events)
    excluded = mine | markers  # operator and marker IPs: never analysed, never looked up, always scrubbed
    grouped, camps = campaigns.group(real[~real["src_ip"].isin(excluded)])
    lines = []
    for f in sorted(glob.glob("data/flowlogs/**/*.gz", recursive=True)):
        with gzip.open(f, "rt") as fh:
            lines += fh.readlines()
    flow = flows.parse_flow_lines(lines)
    # One honeypot over several deploys: map every deploy's private IP to one so a source is one row.
    flow.loc[flow["dstaddr"].isin(private_ips), "dstaddr"] = private_ips[0]
    scans = flows.inbound_scans(flow, private_ips[0], None)
    scans = scans[~scans["srcaddr"].isin(excluded)]
    ranked = grouped["src_ip"].value_counts().index.tolist()
    ips = ranked + sorted(set(scans["srcaddr"]) - set(ranked))
    td = enrich.load_threatdefence(open("data/cache/threatdefence-ipv4.txt").read())
    gn = enrich.greynoise_lookup(ips, "data/cache/greynoise.json")
    asn = enrich.parse_cymru(enrich.cymru_lookup(ips))
    table = enrich.enrich(grouped, scans, td, gn, asn)
    report = build_report(
        baseline=baseline(events, meta["launch_time"], mine), ips=table, scans=scans,
        sessions=pd.concat([grouped, sessions[sessions["is_validation"] & sessions["src_ip"].isin(mine)]], ignore_index=True),
        campaigns=camps, td_sha=open("data/cache/threatdefence.sha").read().strip(),
        foreign_marker_ips=len(markers - mine))
    os.makedirs("report", exist_ok=True)
    with open("report/REPORT.md", "w") as fh:
        fh.write(scrub(report, ",".join(sorted(excluded | honeypot_ips(meta))), account))
    print("wrote report/REPORT.md")


if __name__ == "__main__":
    main()
