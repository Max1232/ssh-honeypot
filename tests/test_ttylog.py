import struct
from pathlib import Path

from analysis.ttylog import Chunk, read

FIXTURE = Path(__file__).parent / "fixtures/sample.ttylog"


def test_read_fixture():
    chunks = read(str(FIXTURE))
    assert {c.direction for c in chunks} == {"in", "out"}
    times = [c.t for c in chunks]
    assert times == sorted(times)
    typed = b"".join(c.data for c in chunks if c.direction == "in")
    assert b"uname -a" in typed and b"cat /proc/cpuinfo" in typed


def test_only_write_records_carry_data(tmp_path):
    rec = lambda op, length, direction, sec: struct.pack("<iLiiLL", op, 0, length, direction, sec, 500_000)
    p = tmp_path / "t"
    p.write_bytes(rec(1, 0, 0, 10) + rec(3, 2, 1, 11) + b"ls" + rec(3, 3, 2, 12) + b"a\r\n" + rec(2, 0, 0, 13))
    assert read(str(p)) == [Chunk(11.5, "in", b"ls"), Chunk(12.5, "out", b"a\r\n")]


def test_truncated_record_is_dropped(tmp_path):  # a sync can copy a file mid-write
    p = tmp_path / "t"
    p.write_bytes(struct.pack("<iLiiLL", 3, 0, 10, 1, 1, 0) + b"abc")
    assert read(str(p)) == []


def test_non_write_record_payload_is_skipped(tmp_path):
    rec = lambda op, length, direction, sec: struct.pack("<iLiiLL", op, 0, length, direction, sec, 500_000)
    p = tmp_path / "t"
    p.write_bytes(rec(4, 2, 0, 10) + b"xx" + rec(3, 2, 1, 11) + b"ls")
    assert read(str(p)) == [Chunk(11.5, "in", b"ls")]


def test_negative_length_stops(tmp_path):
    # A negative length once moved the read position backwards forever; run in a child so a hang is a failure.
    import subprocess
    import sys
    p = tmp_path / "t"
    p.write_bytes(struct.pack("<iLiiLL", 3, 0, -24, 1, 1, 0) + b"abcd")
    code = f"from analysis.ttylog import read; print(len(read({str(p)!r})))"
    out = subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).resolve().parent.parent,
                         capture_output=True, text=True, timeout=10)
    assert out.stdout.strip() == "0", out.stderr
