"""Spec for analysis/actors.py. Synthetic TTY chunks, no fixtures needed."""
import importlib.util

import pytest

from analysis.ttylog import Chunk

pytestmark = pytest.mark.xfail(
    importlib.util.find_spec("analysis.actors") is None, reason="analysis/actors.py is not written yet", raises=ImportError, strict=True)


def typed(cmds, start=0.0, key_gap=0.25, think=3.0):
    """A human: one character per chunk, then Enter, then the shell's output."""
    chunks, t = [], start
    for cmd, out in cmds:
        for ch in cmd:
            t += key_gap
            chunks.append(Chunk(t, "in", ch.encode()))
        t += key_gap
        chunks.append(Chunk(t, "in", b"\r"))
        t += 0.05
        chunks.append(Chunk(t, "out", out.encode()))
        t += think
    return chunks


def burst(cmds, gap):
    """A script or an agent: each command arrives as one chunk."""
    chunks, t = [], 0.0
    for cmd, out in cmds:
        chunks.append(Chunk(t, "in", (cmd + "\r").encode()))
        t += 0.05
        chunks.append(Chunk(t, "out", out.encode()))
        t += gap
    return chunks


def test_keystroke_session_is_human():
    from analysis.actors import classify, features
    f = features(typed([("uname -a", "Linux\r\n"), ("whoami", "root\r\n"), ("ls", "a b\r\n")]))
    assert f["commands"] == ["uname -a", "whoami", "ls"]
    assert f["keystroke_ratio"] >= 0.6
    assert classify(f) == ("human", "high")


def test_burst_session_is_script():
    from analysis.actors import classify, features
    f = features(burst([("uname -a", "Linux\r\n"), ("cat /proc/cpuinfo", "cpu\r\n"), ("ls -la /", "bin\r\n")], 0.05))
    assert f["keystroke_ratio"] == 0 and f["median_gap"] < 1.0 and f["output_dependence"] == 0
    assert classify(f) == ("script", "high")


def test_dependent_slow_session_is_ai_agent():
    from analysis.actors import classify, features
    f = features(burst([
        ("find /tmp -name 'abc*'", "/tmp/abc123\r\n"),
        ("cat /tmp/abc123", "see /var/run/xyz789\r\n"),
        ("rm /var/run/xyz789", "\r\n"),
    ], 4.0))
    assert f["output_dependence"] == 2
    assert 1.5 <= f["median_gap"] <= 60
    assert classify(f) == ("ai_agent", "high")


def test_no_commands_is_no_interaction():
    from analysis.actors import classify, features
    assert classify(features([]))[0] == "no_interaction"


def test_two_commands_is_low_confidence():
    from analysis.actors import classify, features
    f = features(burst([("uname -a", "Linux\r\n"), ("whoami", "root\r\n")], 0.05))
    assert classify(f) == ("script", "low")
