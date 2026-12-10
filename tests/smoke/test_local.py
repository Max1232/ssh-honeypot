"""Local integration test: the pinned Cowrie image with docker/ config bind-mounted.

Run: docker compose -f docker/compose.local.yml up -d, then HONEYPOT_LOCAL=1 pytest tests/smoke/test_local.py -v
Never add wget or curl here: the local container has no egress block.
"""
import configparser
import json
import os
import time
from pathlib import Path

import paramiko
import pytest

from tests.smoke.session import run_session

pytestmark = [
    pytest.mark.local,
    pytest.mark.skipif(os.environ.get("HONEYPOT_LOCAL") != "1", reason="set HONEYPOT_LOCAL=1 with the local stack up"),
]

ROOT = Path(__file__).resolve().parents[2]
LOG = ROOT / "data/local/log/cowrie.json"
TTY = ROOT / "data/local/tty"


def _expected_hostname() -> str:
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read(ROOT / "docker/cowrie.cfg")
    return cfg["honeypot"]["hostname"]


def test_config_files_are_used():
    out = run_session("127.0.0.1", 2222, "val-script", "pw", ["hostname"])
    assert out[0].strip() == _expected_hostname()  # proves cowrie.cfg arrived through VOLUME etc/
    with pytest.raises(paramiko.AuthenticationException):  # proves userdb.txt arrived
        run_session("127.0.0.1", 2222, "val-locked", "pw", ["true"])


def test_session_reaches_json_log_and_tty():
    nonce = f"echo nonce-{time.time_ns()}"  # unique input, so the TTY log is never a duplicate
    out = run_session("127.0.0.1", 2222, "val-script", "pw", [nonce, "uname -a", "whoami"])
    assert len(out) == 3
    time.sleep(2)
    events = [json.loads(line) for line in LOG.read_text().splitlines() if line.strip()]
    sid = next(e["session"] for e in events
               if e["eventid"] == "cowrie.command.input" and e["input"] == nonce)
    mine = [e for e in events if e["session"] == sid]
    ids = {e["eventid"] for e in mine}
    assert {"cowrie.login.success", "cowrie.command.input", "cowrie.client.kex", "cowrie.log.closed"} <= ids
    closed = next(e for e in mine if e["eventid"] == "cowrie.log.closed")
    assert closed["duplicate"] is False
    assert (TTY / closed["shasum"]).is_file()
