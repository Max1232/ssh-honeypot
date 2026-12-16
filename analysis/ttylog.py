"""Read a Cowrie TTY log. Format: docs/image-facts.md, "TTY log record format"."""
import struct
from typing import NamedTuple

TTYSTRUCT = "<iLiiLL"  # op, tty, length, direction, sec, usec
HEADER = struct.calcsize(TTYSTRUCT)
OP_WRITE = 3
TYPE_INPUT, TYPE_OUTPUT, TYPE_INTERACT = 1, 2, 3


class Chunk(NamedTuple):
    t: float  # Unix time, seconds
    direction: str  # "in" (attacker), "out" (fake shell) or "exec" (an exec session's command)
    data: bytes


def read(path: str) -> list[Chunk]:
    with open(path, "rb") as f:
        buf = f.read()
    chunks, pos = [], 0
    while pos + HEADER <= len(buf):
        op, _tty, length, direction, sec, usec = struct.unpack_from(TTYSTRUCT, buf, pos)
        pos += HEADER
        if length < 0 or pos + length > len(buf):
            break  # truncated last record, or a corrupt length
        data = buf[pos:pos + length]
        pos += length
        if op != OP_WRITE:
            continue
        kind = {TYPE_OUTPUT: "out", TYPE_INTERACT: "exec"}.get(direction, "in")  # any other value counts as input
        chunks.append(Chunk(sec + usec / 1_000_000, kind, data))
    return chunks
