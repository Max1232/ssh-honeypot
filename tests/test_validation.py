"""The three validation sessions classify as their known actors (docs/validation.md).

Run as the exit test, in the safe-read container (it reads data/events/), in one shell line, after the export:

    MY_IP=<ip>[,<ip>...] scripts/analysis_run.sh env HONEYPOT_DATA=1 python -m pytest -p no:cacheprovider -m data -v tests/test_validation.py

On the host a -m data run exits 1 before any test runs (tests/conftest.py). See docs/validation.md section 4.

Without HONEYPOT_DATA=1 it skips. With it, a missing MY_IP or data/events/ fails: the exit test must run.
"""
import os
from pathlib import Path

import pytest

from analysis.load import build_sessions, load_events

REPO = Path(__file__).resolve().parent.parent
EVENTS, TTY = REPO / "data/events", REPO / "data/tty"
EXPECTED = {"script": "script", "human": "human", "agent": "ai_agent"}
# Anyone can log in as val-*, so only sessions from the operator's own IPs count (comma-separated).
MY_IP = os.environ.get("MY_IP", "")
MY_IPS = {ip.strip() for ip in MY_IP.split(",") if ip.strip()}

pytestmark = [
    pytest.mark.data,
    pytest.mark.skipif(os.environ.get("HONEYPOT_DATA") != "1", reason="exit test: set HONEYPOT_DATA=1 (see docstring)"),
]


def test_validation_sessions_classified():
    # Second lock after tests/conftest.py (which --noconftest would skip): never read data/ outside the container.
    assert os.environ.get("HP_SAFE_READ") == "1", "run it in the safe-read container (docs/validation.md section 4)"
    assert MY_IPS, "set MY_IP to the operator's IP(s), comma-separated"
    assert EVENTS.is_dir(), f"no {EVENTS}: run python -m analysis.export first"
    from analysis import actors, ttylog  # actors is written separately; import here so collection never fails

    sessions = build_sessions(load_events(str(EVENTS)), MY_IP)
    val = sessions[sessions["is_validation"] & sessions["src_ip"].isin(MY_IPS)].sort_values("start")
    got = {}
    for marker in EXPECTED:
        rows = val[val["validation_label"] == marker]
        assert not rows.empty, f"no val-{marker} session from MY_IP in {EVENTS}: run it first (docs/validation.md)"
        row = rows.iloc[-1]
        assert row["ttylog"] and not row["tty_duplicate"], f"val-{marker}: no own TTY log, re-run it"
        path = TTY / row["ttylog"]
        assert path.exists(), f"val-{marker}: {path} missing, export after the sync timer"
        got[marker] = actors.classify(actors.features(ttylog.read(str(path))))[0]
    assert got == EXPECTED
