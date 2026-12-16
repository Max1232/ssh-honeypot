"""Build the report from the exported data, in three stages (docs/RUNBOOK.md "Report"):

  scripts/analysis_run.sh python -m analysis.report ips     container: data/derived/lookup-ips.txt
  python -m analysis.enrich lookup                          host, network: data/cache/greynoise.json, cymru.txt
  scripts/analysis_run.sh python -m analysis.report build   container: data/derived/REPORT.md, countries.svg

MY_IP=<ip>[,<ip>...] is needed by every stage, AWS_ACCOUNT_ID=<id> by build. The honeypot's IPs come from data/meta.json.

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

from analysis import worldmap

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

ACTOR_RULES = (
    "Labels are timing rules over each session's TTY log, not proof of who typed. Likely automated (script or "
    "agent): the first quartile of typing speed over 8-character windows inside one line is over 15 characters "
    "per second, adapted from Piet et al. (USENIX Security 2023), tuned on benign users, not validated here. "
    "Likely human: a backspace, or a pause over 0.1 s between keys of one line, and not automated, adapted from "
    "Picky Attackers (ACSAC 2017), unvalidated here. Exec sessions (one command sent without a shell) get no "
    "label. Limits: a person who pastes one long command among typed ones can be labelled automated, and a bot "
    "sending one key every 0.2 s or slower is labelled human. We found "
    "no public dataset "
    "with keystroke timing to check either rule.")

LIMITS = [
    "One sensor, one region, one IP: the traffic is a sample, not a census.",
    "Login-only and connect-only sessions are grouped by client fingerprint (HASSH and version) alone, which is coarse.",
    "Wild actor labels use timing rules adapted from Piet et al. and Picky Attackers, unvalidated here; the "
    "validation sessions check only the timing classifier, not these rules. Labels are likely, not certain.",
    "Sessions that share a TTY file (Cowrie marks them duplicate) cannot be labelled from their own timing.",
    "IP labels depend on GreyNoise (capped lookups, so some IPs stay unchecked) and on the ThreatDefence feed at one commit.",
    "The public IP of the first deploy (2026-12-03) was not recorded, so the report cannot redact it if attacker text holds it.",
    "ATT&CK techniques come from keyword rules over the typed commands: a keyword inside quoted text counts, a hidden "
    "command (base64, variables) is missed, and user discovery (w) is not mapped. Reading "
    "/etc/passwd counts as T1003.008. Login guessing is not tagged; the login counts show it.",
    "T1059.004 (Unix shell) is tagged on any session that ran an echo check (a one-word echo or a hex-escaped "
    "echo -e). It means only that the session sent a shell command, so its count is not evidence of what attackers "
    "did with the shell.",
]

# Captions approved by the operator (map and weekly tables, 2026-12-15); the map caption is the geolocation
# caption without its week sentences, plus the map sentence.
_GEO_HEAD = (
    "**Geolocation shows hosting location, not the attacker.** The country for each IP is where its address block is "
    "registered, according to Team Cymru. That is often the hosting company's country, not the country of the person "
    "using the server. That person may work through rented servers, VPNs or proxies anywhere.")
_UNKNOWN = '"Unknown" means the IP has no registry country.'
GEO_CAPTION = (f"{_GEO_HEAD} Weeks marked with a star (*) are part weeks: the honeypot ran for only some of those days, "
               f"so their counts are lower. An IP seen in two weeks is counted in both. {_UNKNOWN}")
MAP_CAPTION = (f"{_GEO_HEAD} {_UNKNOWN} Each IP is counted once for the whole run, whether it scanned, opened an SSH "
               "session or both. Grey means no IPs.")
SCAN_NOTE = "These sources only probed ports and never logged in, so a few addresses may be forged."
SHADES = "░▒▓█"
SHADE_LEGEND = ("Shade by quarter of the largest cell, other left out: ░ up to 1/4, ▒ up to 1/2, ▓ up to 3/4, █ above; "
                "· none. Other is capped at █.")

_MD = re.compile(r"([\\`*_{}\[\]()#+!|~])")
_INVISIBLE = {"Cc", "Cf", "Zl", "Zp"}  # controls, format chars (RTL override, zero-width), line/para separators
MAX_FIELD = 200
MAX_CAMPAIGNS = 20  # rows in the campaigns table; the rest get one summary line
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
    # GitHub renders $...$ as TeX math even when escaped (\$, &#36;); a $ inside its own span stays text.
    return _MD.sub(r"\\\1", html.escape(text, quote=False)).replace("$", "<span>$</span>")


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


def _table(header: list[str], rows: list[list], right: bool = False) -> list[str]:
    """right: every column after the first is right-aligned."""
    out = ["| " + " | ".join(header) + " |", "|" + ("---|" + "---:|" * (len(header) - 1) if right else "---|" * len(header))]
    return out + ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]


LABELS = {"no_interaction", "human", "script", "ai_agent", "automated", "unknown"}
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


def _more(n) -> str:
    """A note when a campaign's command list is longer than the 5 examples shown."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return ""
    return f" (first 5 of {n} commands)" if n > 5 else ""


def _cut_short(campaigns: pd.DataFrame, listed: set) -> list[str]:
    """One line per campaign that others are prefixes of (campaigns.prefix_of), built from the table."""
    if "prefix_of" not in campaigns or "commands" not in campaigns:
        return []
    n_of = dict(zip(campaigns["campaign_id"], campaigns["commands"]))
    lines = []
    for parent, kids in campaigns[campaigns["prefix_of"].notna()].groupby("prefix_of", sort=True):
        lo, hi = int(kids["commands"].min()), int(kids["commands"].max())
        span = f"{lo}" if lo == hi else f"{lo}–{hi}"
        total = n_of.get(parent)
        of = f" of {int(total)}" if pd.notna(total) else ""
        hidden = "" if parent in listed else " (not listed)"
        lines += [f"{len(kids)} campaigns ({int(kids['sessions'].sum())} sessions) are most likely cut-short runs of "
                  f"campaign {safe(parent)}{hidden}: their commands are its first {span}{of}, with the same HASSH. "
                  "Why they stopped is not known.", ""]
    return lines


def _list(values) -> str:
    return "; ".join(safe(v) for v in (values if isinstance(values, (list, tuple)) else []))


def _utc(t) -> pd.Timestamp:
    t = pd.Timestamp(t)
    return t.tz_localize("UTC") if t.tzinfo is None else t.tz_convert("UTC")


def _monday(t) -> pd.Timestamp:
    t = _utc(t).normalize()
    return t - pd.Timedelta(days=t.weekday())


def week_label(t) -> str:
    """The UTC week of t, named by its Monday: no ISO week number, so no year-boundary mislabel."""
    return _monday(t).strftime("w/c %Y-%m-%d")


def _weekly(seen: pd.DataFrame, country: dict, run_start, data_end) -> list[str]:
    """IPs per country per UTC week. seen: one row per sighting (ip, time); each IP counts once a week.

    Rows: the top 10 countries by distinct IPs, then other, then unknown (no registry country, never ranked).
    A week is starred when the run did not cover all of it (run_start to data_end).
    """
    run_start, data_end = _utc(run_start), _utc(data_end)
    times = pd.to_datetime(seen["time"], utc=True)
    first = min([run_start] + ([times.min()] if len(seen) else []))
    last = max([data_end] + ([times.max()] if len(seen) else []))
    weeks = list(pd.date_range(_monday(first), _monday(last), freq="7D"))
    weeks_of = times.dt.normalize() - pd.to_timedelta(times.dt.day_of_week, unit="D")  # vectorised _monday
    pairs = pd.DataFrame({"ip": seen["ip"].values, "week": weeks_of.array}).drop_duplicates()
    pairs["country"] = [c if isinstance(c := country.get(ip), str) else "" for ip in pairs["ip"]]
    per_ip = pairs.drop_duplicates("ip")
    ranked = per_ip[per_ip["country"] != ""]["country"].value_counts()
    top = sorted(ranked.index, key=lambda c: (-ranked[c], c))[:10]
    pairs["row"] = [c if c in top else ("unknown" if c == "" else "other") for c in pairs["country"]]
    counts = pairs.groupby(["row", "week"]).size()
    names = top + ["other", "unknown"]
    peak = max([int(counts.get((n, w), 0)) for n in names if n != "other" for w in weeks] + [0])

    def cell(name, n):
        if not n:
            return "·"
        level = 4 if name == "other" and (not peak or n > peak) else -(-4 * n // peak)
        return f"{n} {SHADES[min(level, 4) - 1]}"

    header = ["country"] + [week_label(w) + ("\\*" if w < run_start or w + pd.Timedelta(days=7) > data_end else "")
                            for w in weeks]
    rows = [[safe(n)] + [cell(n, int(counts.get((n, w), 0))) for w in weeks] for n in names]
    return _table(header, rows, right=True)


def build_report(*, baseline: dict, ips: pd.DataFrame, scans: pd.DataFrame, sessions: pd.DataFrame,
                 campaigns: pd.DataFrame, td_sha: str, run_start, data_end, scan_seen: pd.DataFrame,
                 foreign_marker_ips: int = 0) -> str:
    """The report as Markdown. sessions carries actor_label/actor_confidence, and techniques for real sessions.

    run_start: the stack's launch; data_end: the newest event. scan_seen: one row per inbound flow record
    (ip, time), for the scan-only weekly grid.
    foreign_marker_ips: how many marker IPs (marker_ips()) are not the operator's, for the Limits section.
    """
    real = sessions[~sessions["is_validation"].astype(bool)]
    # The latest session per marker only, as tests/test_validation.py grades it.
    val = sessions[sessions["is_validation"].astype(bool)].sort_values("start", kind="stable")
    val = val.drop_duplicates("validation_label", keep="last")
    md = ["# SSH honeypot report", "",
          f"Data to {_utc(data_end):%Y-%m-%d} UTC. The honeypot is still collecting; this report is updated weekly.", ""]

    md += ["## Baseline vs StackMonsters", ""]
    md += _table(["metric", "this honeypot", "StackMonsters"],
                 [[k, baseline.get(k), v] for k, v in STACKMONSTERS.items()]) + [""]

    md += ["## Setup and lock-down", "", LOCKDOWN, ""]

    md += ["## IP labels", ""]
    md += _table(["label", "IPs"], [[safe(k), v] for k, v in ips["label"].value_counts().items()]) + [""]
    asns = ips.groupby(["asn", "as_name"]).size().sort_values(ascending=False).head(10)
    md += _table(["ASN", "AS name", "IPs"], [[safe(a), safe(n), c] for (a, n), c in asns.items()]) + [""]
    td = int((ips["label"] == "ai_agent_infra").sum())
    md += [f"ThreatDefence matches: {td} (feed commit {safe(td_sha)})", ""]

    md += ["## Countries", "", "Top 10 countries, all sources (SSH + scans):", ""]
    by_country = ips["country"].fillna("").value_counts()
    md += _table(["country", "IPs"], [[safe(k) if k else "unknown", v] for k, v in by_country.head(10).items()]) + [""]
    md += ["![World map: IPs per country, all sources](countries.svg)", "", MAP_CAPTION, "",
           "Boundaries: Natural Earth, 1:110m countries, v5.1.2 (public domain).", ""]
    _, unplaced = worldmap.split(by_country.to_dict())
    if unplaced:
        listed = sorted(unplaced.items(), key=lambda kv: (-kv[1], kv[0]))
        md += ["Codes not on the map, with IPs: " + ", ".join(f"{safe(c) if c else 'unknown'} {n}" for c, n in listed)
               + ".", ""]
    country = dict(zip(ips["ip"], ips["country"]))
    ssh_ips = set(real["src_ip"])
    md += [GEO_CAPTION, "", "IPs that opened an SSH session, per week:", ""]
    md += _weekly(real.rename(columns={"src_ip": "ip", "start": "time"})[["ip", "time"]], country, run_start, data_end)
    md += ["", SHADE_LEGEND, "", "Scan-only sources, per week:", ""]
    md += _weekly(scan_seen[~scan_seen["ip"].isin(ssh_ips)], country, run_start, data_end)
    md += ["", SHADE_LEGEND, "", SCAN_NOTE, ""]

    md += ["## Port scans", ""]
    ports = Counter(int(p) for ps in scans["ports"] for p in ps)  # int(): a stray string fails closed
    md += _table(["port", "sources"], [[p, n] for p, n in ports.most_common(10)]) + [""]
    both = sorted(set(scans["srcaddr"]) & set(real["src_ip"]))
    md += [f"IPs that both scanned and tried SSH: {len(both)}", ""] + [f"- {safe(ip)}" for ip in both] + [""]

    md += ["## Campaigns", ""]
    campaigns = campaigns.sort_values("sessions", ascending=False, kind="stable")  # defensive: group() sorts too
    cut = _cut_short(campaigns, set(campaigns["campaign_id"].iloc[:MAX_CAMPAIGNS]))
    rest = campaigns.iloc[MAX_CAMPAIGNS:]
    campaigns = campaigns.iloc[:MAX_CAMPAIGNS]
    md += _table(
        ["campaign", "kind", "sessions", "IPs", "first seen", "last seen", "techniques", "top usernames", "example commands"],
        [[safe(r.campaign_id), safe(r.kind), int(r.sessions), int(r.ips), _ts(r.first_seen), _ts(r.last_seen),
          "; ".join(_tech(t) for t in (r.techniques if isinstance(r.techniques, (list, tuple)) else [])),
          _list(r.top_usernames), _list(r.example_commands) + _more(getattr(r, "commands", 0))]
         for r in campaigns.itertuples()]) + [""]
    if len(rest):
        md += [f"{len(rest)} smaller campaigns, {int(rest['sessions'].sum())} sessions, not listed", ""]
    md += cut
    tech = Counter(t for ts in real.get("techniques", pd.Series(dtype=object)) for t in (ts or []))
    md += _table(["ATT&CK technique", "sessions"], [[_tech(t), n] for t, n in tech.most_common()]) + [""]
    md += ["A campaign is a group of sessions with the same SSH client fingerprint (HASSH) that sent the same "
           "normalized commands: IPv4 addresses, URLs with a scheme (x://), random file names in paths (a path "
           "component of 20 or more characters holding a digit), numbers inside $((...)) and long numbers "
           "(runs of 4 or more digits or hex characters that hold a digit) are masked. It is not one actor: a HASSH "
           "identifies a client implementation, which many unrelated users can share, and a campaign resting on one "
           "generic command (an echo or uname) can join unrelated clients; the IPs column shows how many sources it has. Kinds: cmd sent commands; login has a recorded login attempt (password or public "
           "key) but no command; connect has neither (this can include probes and some auth attempts Cowrie does not "
           "log). Example commands are a campaign's first 5, shown normalized and lower-cased; in them, <HOST> and <TOKEN> also replace "
           "bare domain names and long tokens such as wallet addresses.", ""]
    if "campaign_id" in real:
        md += [f"Sessions with no client fingerprint (sent no complete line and no key exchange), not grouped: "
               f"{int(real['campaign_id'].isna().sum())}", ""]

    md += ["## Actors", "", "Validation sessions:", ""]
    md += _table(["marker", "expected", "result"],
                 [[safe(r.validation_label), EXPECTED.get(r.validation_label, "?"),
                   _likely(r.actor_label, r.actor_confidence)] for r in val.itertuples()]) + [""]
    if val.empty:
        md += ["Validation sessions have not run: the classify() thresholds are uncalibrated starting values.", ""]
    is_exec = real["actor_label"] == "exec"
    wild = Counter(_likely(r.actor_label, r.actor_confidence) for r in real[~is_exec].itertuples())
    rows = wild.most_common() + ([["exec, not labelled", int(is_exec.sum())]] if is_exec.any() else [])
    md += ["Sessions in the wild:", ""] + _table(["label", "sessions"], rows) + [""]
    dup = int(real["tty_duplicate"].astype(bool).sum())
    md += [f"Of these, unknown because the session's input matched an earlier session's: {dup}. Cowrie keeps one TTY "
           "file per distinct input (core/ttylog.py ttylog_inputhash, insults/insults.py ttylogClose), so these sessions keep no timing of their own.",
           "", ACTOR_RULES, ""]
    if not (real["actor_label"] == "human").any():
        md += ["No session met the human rule in the wild; this does not show that none took part, and AI agents "
               "cannot be told apart from scripts by timing.", ""]

    md += ["## Limits", ""] + [f"- {line}" for line in LIMITS]
    md += [f"- IPs other than the operator's that tried a validation marker login: {int(foreign_marker_ips)}. "
           "They are left out of the analysis and redacted, in case one was an older operator IP.", ""]
    return "\n".join(md)


def _actor_label(row, chunks):
    """(label, confidence, ok) for one session; never raises. Validation sessions get the spec classifier,
    wild ones the adapted published rules (analysis/actors.py). ok is False when the classifier failed."""
    from analysis import actors
    # Cowrie marked the TTY file a duplicate: it holds the first session's timing, not this one's,
    # so this session's actor cannot be read from it.
    if row.tty_duplicate:
        return "unknown", "low", True
    try:
        f = actors.features(chunks)
        # The events hold commands the TTY log does not: the log is missing, cut or unreadable.
        if not f["commands"] and len(row.commands):
            return "unknown", "low", True
        return (*(actors.classify(f) if row.is_validation else actors.wild_label(f)), True)
    except Exception:
        return "unknown", "low", False


def _tables(my_ip: str):  # pragma: no cover - glue over data/, run in the container
    """Every table both stages need, computed the same way each time, so stage build sees stage ips' IP list."""
    import glob
    import gzip
    import json
    import os

    from analysis import actors, campaigns, flows, ttylog
    from analysis.load import build_sessions, load_events, real_sessions

    mine = own_ips(my_ip)
    with open("data/meta.json") as fh:
        meta = json.load(fh)
    private_ips = sorted(honeypot_ips(meta, private_only=True))  # every deploy, recorded at export
    if not private_ips:
        raise SystemExit("data/meta.json records no deploy: run python -m analysis.export")
    events = load_events("data/events")
    sessions = build_sessions(events, my_ip)
    unreadable = 0

    def actor(row):
        nonlocal unreadable
        if row.tty_duplicate:  # also checked in _actor_label; here it only skips reading the file
            return "unknown", "low"
        path = tty_path(row.ttylog)
        try:
            chunks = ttylog.read(path) if path and os.path.exists(path) else []
        except OSError:
            unreadable += 1
            chunks = []
        label, confidence, ok = _actor_label(row, chunks)
        unreadable += not ok
        return label, confidence

    sessions[["actor_label", "actor_confidence"]] = [actor(r) for r in sessions.itertuples()]
    real = real_sessions(sessions, None)
    markers = marker_ips(events)
    excluded = mine | markers  # operator and marker IPs: never analysed, never looked up, always scrubbed
    grouped, camps = campaigns.group(real[~real["src_ip"].isin(excluded)])
    lines = []
    for f in sorted(glob.glob("data/flowlogs/**/*.gz", recursive=True)):
        try:
            with gzip.open(f, "rt") as fh:
                lines += fh.readlines()
        except (OSError, EOFError, UnicodeDecodeError):
            unreadable += 1
    flow = flows.parse_flow_lines(lines)
    # One honeypot over several deploys: map every deploy's private IP to one so a source is one row.
    flow.loc[flow["dstaddr"].isin(private_ips), "dstaddr"] = private_ips[0]
    scans = flows.inbound_scans(flow, private_ips[0], None)
    scans = scans[~scans["srcaddr"].isin(excluded)]
    seen = flows.inbound_records(flow, private_ips[0], None)
    seen = seen[~seen["srcaddr"].isin(excluded)]
    scan_seen = pd.DataFrame({"ip": seen["srcaddr"].values, "time": pd.to_datetime(seen["start"].values, unit="s", utc=True)})
    ranked = grouped["src_ip"].value_counts().index.tolist()  # most active SSH sources first
    ips = ranked + sorted(set(scans["srcaddr"]) - set(ranked))
    return dict(meta=meta, events=events, sessions=sessions, grouped=grouped, camps=camps, scans=scans, scan_seen=scan_seen,
                ips=ips, mine=mine, markers=markers, excluded=excluded, unreadable=unreadable)


def _write_derived(name: str, text: str) -> None:  # pragma: no cover - run in the container
    """data/derived/<name> through a temp file and os.replace: never half-written, never through a link."""
    import os
    import tempfile

    fd, tmp = tempfile.mkstemp(dir="data/derived", prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.replace(tmp, os.path.join("data/derived", name))
    except BaseException:
        os.unlink(tmp)
        raise


def main(argv=None) -> int:  # pragma: no cover - glue over the data/ directory, run in the container
    """Stage ips: data/derived/lookup-ips.txt. Stage build: data/derived/REPORT.md. See docs/RUNBOOK.md."""
    import os
    import sys

    from analysis import enrich

    stage = (argv if argv is not None else sys.argv[1:])[:1]
    if stage not in (["ips"], ["build"]):
        print("usage: python -m analysis.report ips|build", file=sys.stderr)
        return 2
    my_ip, account = os.environ.get("MY_IP"), os.environ.get("AWS_ACCOUNT_ID")
    if not own_ips(my_ip):
        print("set MY_IP to the operator's IP(s), comma-separated, so own sessions are left out", file=sys.stderr)
        return 2
    account = re.sub(r"[- ]", "", account or "")
    if stage == ["build"] and not re.fullmatch(r"\d{12}", account):
        print("set AWS_ACCOUNT_ID to the 12-digit account ID so the report can scrub it", file=sys.stderr)
        return 2
    try:
        t = _tables(my_ip)
        print(f"sessions: {len(t['sessions'])}")
        print(f"scan sources: {len(t['scans'])}")
        print(f"unreadable files: {t['unreadable']}")
        ips = [ip for ip in t["ips"] if enrich.is_lookup_ip(ip)]
        if stage == ["ips"]:
            print(f"skipped ips: {len(t['ips']) - len(ips)}")
            _write_derived("lookup-ips.txt", "".join(f"{ip}\n" for ip in ips))
            print(f"lookup ips: {len(ips)}")
            return 0
        with open("data/cache/threatdefence-ipv4.txt") as fh:
            td = enrich.load_threatdefence(fh.read())
        with open("data/cache/threatdefence.sha") as fh:
            td_sha = fh.read().strip()
        gn = enrich.greynoise_lookup(ips, "data/cache/greynoise.json", max_lookups=0)  # cache only
        with open("data/cache/cymru.txt") as fh:
            asn = enrich.parse_cymru(fh.read())
        table = enrich.enrich(t["grouped"], t["scans"], td, gn, asn)
        sessions, mine = t["sessions"], t["mine"]
        report = build_report(
            baseline=baseline(t["events"], t["meta"]["launch_time"], mine), ips=table, scans=t["scans"],
            sessions=pd.concat([t["grouped"], sessions[sessions["is_validation"] & sessions["src_ip"].isin(mine)]],
                               ignore_index=True),
            campaigns=t["camps"], td_sha=td_sha, foreign_marker_ips=len(t["markers"] - mine),
            run_start=t["meta"]["launch_time"], data_end=t["events"]["timestamp"].max(), scan_seen=t["scan_seen"])
        checked = sum(v["classification"] != "unchecked" for v in gn.values())
        report = report.rstrip("\n") + (f"\n- GreyNoise checked {checked} of {len(ips)} IPs (the most active SSH "
                                         "sources); the rest are labelled unchecked.\n")
        redact = ",".join(sorted(t["excluded"] | honeypot_ips(t["meta"])))
        report = scrub(report, redact, account)
        _write_derived("REPORT.md", report)
        print(f"report lines: {report.count(chr(10))}")
        counts = table["country"].fillna("").value_counts().to_dict()
        _write_derived("countries.svg", scrub(worldmap.render(counts), redact, account))
        print(f"map unplaced: {sum(worldmap.split(counts)[1].values())}")
        return 0
    except (OSError, ValueError, KeyError) as e:
        # The type only: a message could carry a path or attacker text. Details stay in data/derived.log.
        print(f"report {stage[0]} failed: {type(e).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
