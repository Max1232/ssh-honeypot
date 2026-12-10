"""Cowrie JSON events → one row per session."""
import glob
import json
import os

import pandas as pd

from analysis.report import own_ips

VALIDATION_PREFIX = "val-"
MARKERS = {"val-script", "val-human", "val-agent"}
NULLABLE = ("client_version", "hassh", "ttylog", "validation_label")


def load_events(path: str) -> pd.DataFrame:
    """Every event in path/cowrie.json*, one row each, timestamp as UTC.

    A bad last line is skipped silently: a sync can copy cowrie.json while Cowrie is mid-write.
    Any other line that is not a JSON object is skipped too, and counted.
    """
    rows = []
    for fn in sorted(glob.glob(os.path.join(path, "cowrie.json*"))):
        with open(fn, encoding="utf-8") as f:
            lines = f.read().split("\n")  # not splitlines(): U+2028 or \x85 inside a string is not a line end
        if lines and lines[-1] == "":
            lines.pop()
        bad = 0
        for i, line in enumerate(lines):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                bad += i < len(lines) - 1
                continue
            if isinstance(row, dict):
                rows.append(row)
            else:
                bad += 1
        if bad:
            print(f"{fn}: {bad} bad lines skipped")
    df = pd.DataFrame(rows)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        df = df.sort_values("timestamp", kind="stable").reset_index(drop=True)
    return df


def _session_row(sid: str, ev: pd.DataFrame, mine: set[str]) -> dict:
    def first(eventid, field):
        hit = ev.loc[ev["eventid"] == eventid, field] if field in ev else []
        return hit.iloc[0] if len(hit) else None

    logins = [(r.username, r.password, r.eventid == "cowrie.login.success")
              for r in ev[ev["eventid"].isin(["cowrie.login.success", "cowrie.login.failed"])].itertuples()]
    closed = ev[ev["eventid"] == "cowrie.log.closed"]
    src_ip = ev["src_ip"].iloc[0]
    # Anyone can log in as val-*: only an exact marker name from the operator's own IP is validation.
    users = [u for u, _, _ in logins if u in MARKERS] if src_ip in mine else []
    label = users[0][len(VALIDATION_PREFIX):] if users else None
    dup = closed["duplicate"].iloc[-1] if len(closed) and "duplicate" in closed else None
    return {
        "session": sid,
        "src_ip": src_ip,
        "start": ev["timestamp"].min(),
        "end": ev["timestamp"].max(),
        "client_version": first("cowrie.client.version", "version"),
        "hassh": first("cowrie.client.kex", "hassh"),
        "logins": logins,
        "commands": list(ev.loc[ev["eventid"] == "cowrie.command.input", "input"]) if "input" in ev else [],
        "ttylog": closed["shasum"].iloc[-1] if len(closed) else None,
        # A duplicate TTY log was deleted: the file holds another session's timing (image-facts.md).
        "tty_duplicate": bool(pd.notna(dup) and bool(dup)),
        "is_validation": label is not None,
        "validation_label": label,
        # A val-* login that is not validation: someone else using the public marker names.
        "suspicious_marker": label is None and any(str(u).startswith(VALIDATION_PREFIX) for u, _, _ in logins),
    }


def build_sessions(events: pd.DataFrame, my_ip: str | None = None) -> pd.DataFrame:
    """my_ip: the operator's IP(s), comma-separated. Without it no session counts as validation."""
    mine = own_ips(my_ip)
    rows = [_session_row(sid, ev, mine) for sid, ev in events.groupby("session", sort=False)]
    df = pd.DataFrame(rows)
    for col in NULLABLE:  # keep None as None: pandas 3 would turn it into NaN in a string column
        df[col] = pd.Series([r[col] for r in rows], dtype=object)
    return df.sort_values("start", kind="stable").reset_index(drop=True)


def real_sessions(sessions: pd.DataFrame, my_ip: str | None) -> pd.DataFrame:
    keep = ~sessions["is_validation"]
    keep &= ~sessions["src_ip"].isin(own_ips(my_ip))
    return sessions[keep].reset_index(drop=True)
