import json
import shutil
from pathlib import Path

from analysis.load import build_sessions, load_events, real_sessions

FIXTURE = Path(__file__).parent / "fixtures/cowrie_events.jsonl"


def _ev(session, eventid, t, **kw):
    return {"session": session, "eventid": eventid, "timestamp": f"2026-12-05T10:00:{t:02d}.000000Z",
            "src_ip": kw.pop("src_ip", "203.0.113.9"), **kw}


def _write(dirpath, name, events, tail=""):
    (dirpath / name).write_text("".join(json.dumps(e) + "\n" for e in events) + tail)


def test_load_reads_fixture_and_parses_utc(tmp_path):
    shutil.copy(FIXTURE, tmp_path / "cowrie.json")
    ev = load_events(str(tmp_path))
    assert len(ev) == 29
    assert str(ev["timestamp"].dt.tz) == "UTC"


def test_load_reads_rotated_files(tmp_path):
    _write(tmp_path, "cowrie.json.2026-12-04", [_ev("a", "cowrie.session.connect", 1)])
    _write(tmp_path, "cowrie.json", [_ev("b", "cowrie.session.connect", 2)])
    (tmp_path / "other.txt").write_text("not an event\n")
    assert sorted(load_events(str(tmp_path))["session"]) == ["a", "b"]


def test_load_skips_truncated_last_line(tmp_path):
    _write(tmp_path, "cowrie.json", [_ev("a", "cowrie.session.connect", 1)], tail='{"session": "b", "eventid"')
    assert list(load_events(str(tmp_path))["session"]) == ["a"]


def test_build_sessions_orders_logins_and_commands(tmp_path):
    shutil.copy(FIXTURE, tmp_path / "cowrie.json")
    s = build_sessions(load_events(str(tmp_path))).set_index("session")
    first = s.loc["c5762d826e19"]
    assert first["commands"] == ["uname -a", "cat /proc/cpuinfo", "ls -la /", "exit"]
    assert first["logins"] == [("root", "pw", True)]
    assert first["ttylog"] == "79b17f6a5f64f529304ca0aff7f991dd0c9acceb493a45a908628f9443d870d0"
    assert not first["tty_duplicate"] and s.loc["cd80826c04cd"]["tty_duplicate"]
    assert first["hassh"] and first["client_version"].startswith("SSH-2.0-")
    failed = s.loc["743c6cf4e1b0"]
    assert failed["logins"] == [("root", "root", False)] and failed["commands"] == [] and failed["ttylog"] is None
    assert first["start"] < first["end"]


def test_validation_session_flagged(tmp_path):
    _write(tmp_path, "cowrie.json", [
        _ev("v", "cowrie.login.failed", 1, username="root", password="x", src_ip="198.51.100.7"),
        _ev("v", "cowrie.login.success", 2, username="val-agent", password="pw", src_ip="198.51.100.7"),
        _ev("n", "cowrie.login.success", 3, username="root", password="pw"),
    ])
    s = build_sessions(load_events(str(tmp_path)), "198.51.100.7").set_index("session")
    assert s.loc["v"]["is_validation"] and s.loc["v"]["validation_label"] == "agent"
    assert not s.loc["n"]["is_validation"] and s.loc["n"]["validation_label"] is None


def test_real_sessions_excludes_validation_and_own_ip(tmp_path):
    _write(tmp_path, "cowrie.json", [
        _ev("v", "cowrie.login.success", 1, username="val-script", password="pw", src_ip="198.51.100.7"),
        _ev("me", "cowrie.login.success", 2, username="root", password="pw", src_ip="198.51.100.7"),
        _ev("them", "cowrie.login.success", 3, username="root", password="pw"),
    ])
    s = build_sessions(load_events(str(tmp_path)), "198.51.100.7")
    assert list(real_sessions(s, "198.51.100.7")["session"]) == ["them"]
    assert sorted(real_sessions(s, None)["session"]) == ["me", "them"]


def test_val_marker_from_other_ip_stays_real_and_flagged(tmp_path):
    _write(tmp_path, "cowrie.json", [
        _ev("ok", "cowrie.login.success", 1, username="val-human", password="pw", src_ip="198.51.100.7"),
        _ev("ip", "cowrie.login.success", 2, username="val-human", password="pw"),
        _ev("name", "cowrie.login.success", 3, username="val-x", password="pw", src_ip="198.51.100.7"),
        _ev("plain", "cowrie.login.success", 4, username="root", password="pw"),
    ])
    s = build_sessions(load_events(str(tmp_path)), "198.51.100.7").set_index("session")
    assert s.loc["ok"]["is_validation"] and s.loc["ok"]["validation_label"] == "human"
    assert not s.loc["ok"]["suspicious_marker"]
    for sid in ("ip", "name"):
        assert not s.loc[sid]["is_validation"] and s.loc[sid]["validation_label"] is None, sid
        assert s.loc[sid]["suspicious_marker"], sid
    assert not s.loc["plain"]["suspicious_marker"]
    assert sorted(real_sessions(s.reset_index(), None)["session"]) == ["ip", "name", "plain"]
    # Without the operator's IPs nothing counts as validation.
    assert not build_sessions(load_events(str(tmp_path)))["is_validation"].any()


def test_real_sessions_takes_a_list_of_own_ips(tmp_path):
    _write(tmp_path, "cowrie.json", [
        _ev("a", "cowrie.login.success", 1, username="root", password="pw", src_ip="198.51.100.7"),
        _ev("b", "cowrie.login.success", 2, username="root", password="pw", src_ip="198.51.100.8"),
        _ev("c", "cowrie.login.success", 3, username="root", password="pw"),
    ])
    s = build_sessions(load_events(str(tmp_path)))
    assert list(real_sessions(s, "198.51.100.7, 198.51.100.8")["session"]) == ["c"]


def test_load_counts_corrupt_middle_lines(tmp_path, capsys):
    good = [json.dumps(_ev(x, "cowrie.session.connect", i)) for i, x in enumerate("abc", 1)]
    (tmp_path / "cowrie.json").write_text("\n".join([good[0], "{broken", "[1, 2]", good[1], good[2]]) + "\n")
    assert list(load_events(str(tmp_path))["session"]) == ["a", "b", "c"]
    assert "2 bad lines" in capsys.readouterr().out


def test_tty_duplicate_missing_is_false(tmp_path):
    _write(tmp_path, "cowrie.json", [
        _ev("d", "cowrie.log.closed", 1, shasum="ab" * 32, duplicate=True),
        _ev("n", "cowrie.log.closed", 2, shasum="cd" * 32),
    ])
    s = build_sessions(load_events(str(tmp_path))).set_index("session")
    assert s.loc["d"]["tty_duplicate"] and not s.loc["n"]["tty_duplicate"]


def test_unicode_line_separator_inside_a_value_is_one_event(tmp_path):
    ev = [_ev("a", "cowrie.command.input", 1, input="echo a b\x85c"), _ev("b", "cowrie.session.connect", 2)]
    (tmp_path / "cowrie.json").write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in ev), encoding="utf-8")
    df = load_events(str(tmp_path))
    assert list(df["session"]) == ["a", "b"] and df.loc[0, "input"] == "echo a b\x85c"
