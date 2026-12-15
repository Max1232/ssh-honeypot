"""Group sessions into campaigns: the same SSH client fingerprint (HASSH) sending the same normalized commands
(IPv4, URLs, random file names in paths and numbers masked: see normalize).

A campaign is not evidence of one operator: a HASSH identifies a client implementation, which many
unrelated users can share.

example_commands go through _example: normalize plus bare domains and long tokens (wallets) masked. SSH keys,
e-mail addresses and passwords inside commands are not reliably masked, IPv6 not at all, and top_usernames are raw: the report read
before publishing must check them.
"""
import hashlib
import re
import unicodedata
from collections import Counter

import numpy as np
import pandas as pd

from analysis import mitre

# Every regex is linear on attacker strings: no nested quantifiers (tests/test_campaign_edges.py times them).
_URL = re.compile(r"[a-z][a-z0-9+.-]{0,15}://[^\s;&|'\"<>()`]*")  # any scheme; stops at a shell separator
_IP4 = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
_HEX = re.compile(r"[0-9a-f]{4,}")  # masked only if it holds a digit, so "cafe" and "added" stay
# Arithmetic expansion: every number inside $((...)) is masked, short ones too (they vary per session).
# Gap: arithmetic with nested parentheses, $(( (1+2)*3 )), is not masked, so such sessions stay split.
_ARITH = re.compile(r"\$\(\([^()]{0,200}\)\)")

# Long tokens (random file names, wallets, base64) holding a digit. Examples mask them anywhere; keys mask
# only a path component (right after "/"), so sessions that differ in a payload or wallet stay apart.
_TOKEN = re.compile(r"(?<![\w+=-])[\w+=-]{20,}")
_PATH_TOKEN = re.compile(r"(?<=/)[\w+=-]{20,}")
# Only for example_commands, never for campaign keys (masking here cannot merge or split a campaign).
# A dotted name; the lookbehinds keep it linear and let it start after "<IP>." or a leading dot
_HOST = re.compile(r"(?<![\w-])(?<![\w-]\.)[\w-]+(?:\.[\w-]+)+")
_EXT = {"sh", "py", "pl", "txt", "log", "tar", "gz", "tgz", "zip", "bz2", "xz", "so", "bin", "conf", "cfg", "json",
        "out", "tmp", "x86", "arm", "arm7", "mips", "mpsl"}

COLUMNS = ["campaign_id", "kind", "hassh", "client_version", "sessions", "ips", "first_seen", "last_seen",
           "top_usernames", "shared_credential_lists", "techniques", "example_commands", "commands",
           "prefix_of"]


def normalize(cmd) -> str:
    """Lower-cased, URLs -> <URL>, IPv4 -> <IP>, a path component of 20+ characters (word, +, =, -) holding a digit
    (a random file name) -> <TOKEN>, every number inside $((...)) and runs of 4+ digits or hex holding a digit -> <N>,
    whitespace collapsed. Not a string -> ""."""
    if not isinstance(cmd, str):
        return ""
    s = _IP4.sub("<IP>", _URL.sub("<URL>", cmd.lower()))
    s = _PATH_TOKEN.sub(lambda m: "<TOKEN>" if _digit(m) else m.group(), s)
    s = _ARITH.sub(lambda m: re.sub(r"\d+", "<N>", m.group()), s)
    s = _HEX.sub(lambda m: "<N>" if any(c.isdigit() for c in m.group()) else m.group(), s)
    return " ".join(s.split())


def _digit(m) -> bool:
    return any(c.isdigit() for c in m.group())


def _file(s: str, m) -> bool:
    """A dotted name that is a file, not a host: inside a path (/tmp/a.b, ./x.tar.gz), or one dot and a file
    extension (x.sh) with no / or : after it (evil.sh/x is a host).
    Gaps: a domain whose TLD is also a file extension, with nothing after it (curl payload.pl), stays; so does
    a domain-like name after a single / (wget /evil.example, x/evil.example)."""
    i = m.start()
    if i and s[i - 1] == "/" and s[max(0, i - 2):i] != "//":
        return True
    name = m.group()
    return name.count(".") == 1 and name.rsplit(".", 1)[1] in _EXT and not s.startswith(("/", ":"), m.end())


def _example(cmd) -> str:
    """normalize, plus bare domains -> <HOST> and long tokens (wallets) -> <TOKEN>. For the report only."""
    if not isinstance(cmd, str):
        return ""
    s = unicodedata.normalize("NFKC", cmd.lower()).lower().replace("\u3002", ".").replace("\uff61", ".")
    # zero-width (Cf) and every mark (M*) inside a domain: "i" + U+0307 from "İ", Indic vowel signs are not \w
    s = "".join(c for c in s if unicodedata.category(c) != "Cf" and unicodedata.category(c)[0] != "M")
    s = _TOKEN.sub(lambda m: "<TOKEN>" if _digit(m) else m.group(), s)  # before the number mask cuts it up
    s = _IP4.sub("<IP>", _URL.sub("<URL>", s))
    s = _HOST.sub(lambda m: m.group() if _file(s, m) else "<HOST>", s)
    s = _ARITH.sub(lambda m: re.sub(r"\d+", "<N>", m.group()), s)
    s = _HEX.sub(lambda m: "<N>" if _digit(m) else m.group(), s)
    return " ".join(s.split())


def _str(v):
    return v if isinstance(v, str) else None


def _seq(v) -> list:
    return list(v) if isinstance(v, (list, tuple, np.ndarray)) else []


def _commands(row) -> list[str]:
    """String commands that are not empty once normalized (a bare Enter is not a command)."""
    return [c for c in _seq(row.get("commands")) if isinstance(c, str) and normalize(c)]


def campaign_key(row) -> tuple:
    hassh = _str(row.get("hassh"))
    cmds = _commands(row)
    if cmds:
        digest = hashlib.sha1("\n".join(normalize(c) for c in cmds).encode("utf-8", "surrogatepass")).hexdigest()
        return ("cmd", hassh, digest)
    # Limit: login-only and connect-only sessions group by client fingerprint (HASSH, version) alone, so one
    # campaign can hold unrelated clients that use the same SSH library.
    kind = "login" if _seq(row.get("logins")) else "connect"
    return (kind, hassh, _str(row.get("client_version")))


def _creds(logins) -> tuple:
    # Public-key attempts have no password: skipped, so key-only sessions do not form a false shared list.
    return tuple((str(x[0]), x[1]) for x in _seq(logins)
                 if isinstance(x, (list, tuple)) and len(x) >= 2 and isinstance(x[1], str))


def _mark_prefixes(table: list[dict], lists: dict[str, list[str]]) -> None:
    """prefix_of = the campaign whose command list this one's is a strict prefix of, with the same HASSH, when
    this list has more than 5 commands (so its 5 examples look identical to the other's). Most likely a run cut
    short; why it stopped is not known. Picks the longest such list.
    ponytail: compares every pair of cmd campaigns, fine at dozens; index by first command if it grows."""
    # A HASSH is required: two campaigns without one would not share "the same HASSH"
    cmd = [r for r in table if r["kind"] == "cmd" and r["hassh"] is not None and len(lists[r["campaign_id"]]) > 5]
    for r in cmd:
        mine = lists[r["campaign_id"]]
        parents = [p for p in table if p["kind"] == "cmd" and p["hassh"] == r["hassh"]
                   and len(lists[p["campaign_id"]]) > len(mine) and lists[p["campaign_id"]][:len(mine)] == mine]
        if parents:
            r["prefix_of"] = max(parents, key=lambda p: (len(lists[p["campaign_id"]]), p["campaign_id"]))["campaign_id"]


def group(sessions: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(sessions with campaign_id (None: no fingerprint) and techniques, campaigns table sorted biggest first)."""
    out = sessions.copy()
    rows = out.to_dict("records")
    keys = [campaign_key(r) for r in rows]
    # ponytail: 8 hex chars, a collision is possible but unlikely at hundreds of campaigns
    # Limit: a session with neither a HASSH nor a client version line sent no fingerprint at all, so nothing
    # ties it to any other session; it gets no campaign (None) and the report gives only their count.
    ids = [None if _str(r.get("hassh")) is None and _str(r.get("client_version")) is None
           else "C" + hashlib.sha1(repr(k).encode()).hexdigest()[:8] for r, k in zip(rows, keys)]
    techs = [mitre.techniques(_commands(r)) for r in rows]
    out["campaign_id"] = pd.Series(ids, index=out.index, dtype=object)
    out["techniques"] = pd.Series(techs, index=out.index, dtype=object)

    members: dict[str, list[int]] = {}
    for i, cid in enumerate(ids):
        if cid is not None:
            members.setdefault(cid, []).append(i)
    table = []
    for cid, idx in members.items():
        kind, hassh, third = keys[idx[0]]
        first = rows[idx[0]]
        users = Counter(x[0] for i in idx for x in _seq(rows[i].get("logins"))
                        if isinstance(x, (list, tuple)) and len(x) >= 2 and isinstance(x[0], str))
        creds = Counter(c for c in (_creds(rows[i].get("logins")) for i in idx) if c)
        table.append({
            "campaign_id": cid, "kind": kind, "hassh": hassh,
            "client_version": _str(first.get("client_version")) if kind == "cmd" else third,
            "sessions": len(idx),
            "ips": len({rows[i].get("src_ip") for i in idx}),
            "first_seen": min(rows[i].get("start") for i in idx),
            "last_seen": max(rows[i].get("end") for i in idx),
            "top_usernames": [u for u, _ in users.most_common(5)],
            "shared_credential_lists": [c for c, n in creds.most_common() if n >= 2],
            "techniques": sorted({t for i in idx for t in techs[i]}),
            "example_commands": [_example(c) for c in _commands(first)][:5],
            "commands": len(_commands(first)),  # the whole list; examples show the first 5
            "prefix_of": None,
        })
    _mark_prefixes(table, {cid: [normalize(c) for c in _commands(rows[idx[0]])] for cid, idx in members.items()})
    camps = pd.DataFrame(table, columns=COLUMNS)
    if len(camps):
        camps = camps.sort_values(["sessions", "first_seen", "campaign_id"], ascending=[False, True, True],
                                  kind="stable").reset_index(drop=True)
    return out, camps
