"""Who typed: timing features of one session's TTY chunks (analysis/ttylog.py), and two labellers.

classify() holds the spec rules (tests/test_actors.py) for the validation table. wild_label() holds the
published rules, adapted, for sessions in the wild; neither is validated on outside data:
  automated: first quartile of characters per second over 8-character windows inside one line > 15
             (Piet, Sharma, Paxson, Wagner, USENIX Security 2023, section 4.3; characters, not packets).
  human:     a backspace or DEL, or a pause over 0.1 s between keys of one line, and not automated
             (Barron and Nikiforakis, "Picky Attackers", ACSAC 2017, section 3.4; within a line, not per session).
Rates count decoded characters, not bytes (a non-ASCII character is one).
Every input is attacker-controlled: features() never raises on odd bytes and is linear in the data size.
Not handled (they stay in the command text): backspace and DEL bytes, escape sequences, tab completion.
"""
import itertools
import math
import re
import statistics
from array import array
from dataclasses import dataclass

import numpy as np

TOKEN = re.compile(r"[\w.-]{4,}")  # case-sensitive; "/" and every other character separate tokens
EOL = re.compile(r"(\r\n|\r|\n)")
WINDOW = 8  # characters, Piet section 4.3


@dataclass(frozen=True)
class Thresholds:
    human_ratio: float = 0.6
    script_gap: float = 1.0
    agent_gap_min: float = 1.5
    agent_gap_max: float = 60.0
    min_commands: int = 3
    human_key_gap: float = 0.1  # Picky section 3.4
    automated_cps: float = 15.0  # Piet section 4.3


DEFAULT = Thresholds()


def _num(v):
    """v as a float, or None when it is missing, not a number or NaN."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or math.isnan(v):
        return None
    return float(v)


def _key_stats(times: array, bounds: array):
    """(q1_cps, max_key_gap) over the character times of lines with 2+ characters, stored back to back;
    bounds holds start, end pairs. Linear: numpy over the whole array, partition instead of sort."""
    if not bounds:
        return None, None
    t = np.frombuffer(times, dtype=np.float64)
    b = np.frombuffer(bounds, dtype=np.int64).reshape(-1, 2)
    lens = b[:, 1] - b[:, 0]
    start, end = np.repeat(b[:, 0], lens), np.repeat(b[:, 1], lens)
    j = np.arange(len(t))
    lo = np.maximum(start, j - WINDOW // 2)
    hi = np.minimum(end, j + WINDOW // 2) - 1
    span = np.maximum(t[hi] - t[lo], 0.0)  # time going backwards counts as 0, never negative
    rates = np.full(len(t), np.inf)
    np.divide(hi - lo, span, out=rates, where=span > 0)
    k = len(rates) // 4
    q1 = float(np.partition(rates, k)[k])
    inside = np.ones(len(t) - 1, dtype=bool)
    inside[b[1:, 0] - 1] = False  # the step from one line's last character to the next line's first
    steps = np.diff(t)[inside]
    gap = float(max(steps.max(), 0.0)) if steps.size else 0.0
    return q1, gap


def features(chunks) -> dict:
    commands, gaps = [], []
    in_chunks = out_chunks = one_byte = 0
    exec_seen = backspace = False
    line, line_start, line_chunk = [], None, None
    prev_end = prev_end_chunk = last_out = None
    window, before_first, baseline, seen_in = [], [], None, set()
    dependence = 0
    times, bounds, line_keys = array("d"), array("q"), 0  # per-character times of typed lines

    def end_line(t, i):
        nonlocal prev_end, prev_end_chunk, last_out, dependence, window, line, line_keys, baseline
        text = "".join(line).strip()
        line = []
        if line_keys >= 2:
            bounds.extend((len(times) - line_keys, len(times)))
        else:
            del times[len(times) - line_keys:]
        line_keys = 0
        if not text:
            return
        if baseline is None:
            baseline = set(TOKEN.findall("".join(before_first)))
        tokens = set(TOKEN.findall(text))
        if commands:
            ref = prev_end if last_out is None else max(prev_end, last_out)
            gaps.append(0.0 if line_chunk == prev_end_chunk else max(0.0, line_start - ref))
            out = "".join(window)
            # The text after the window's last line end is the prompt: never evidence of dependence.
            # Output with no final line end loses its tail tokens too (dependence under-counted, the safe side).
            baseline.update(TOKEN.findall(EOL.split(out)[-1]))
            if (tokens & set(TOKEN.findall(out))) - seen_in - baseline:
                dependence += 1
        seen_in.update(tokens)
        commands.append(text)
        prev_end, prev_end_chunk, last_out, window = t, i, None, []

    for i, c in enumerate(chunks):
        t, d, data = c
        raw = data if isinstance(data, (bytes, bytearray)) else b""
        s = raw.decode("utf-8", "replace")
        if d == "out":
            out_chunks += 1
            if not commands and not line:
                before_first.append(s)
            elif not line:  # echo while a line is typed does not move the gap reference
                window.append(s)
                last_out = t
            continue
        typed = d != "exec"
        exec_seen |= not typed
        if typed:
            in_chunks += 1
            if s.strip("\r\n"):
                one_byte += len(raw) == 1
            else:
                in_chunks -= 1  # only line ends: not a key press
            backspace |= b"\x08" in raw or b"\x7f" in raw
        if baseline is None:
            baseline = set(TOKEN.findall("".join(before_first)))
        for part in EOL.split(s):
            if not part:
                continue
            if EOL.fullmatch(part):
                end_line(t, i)
            else:
                if not line:
                    line_start, line_chunk = t, i
                line.append(part)
                if typed:
                    times.extend(itertools.repeat(t, len(part)))
                    line_keys += len(part)
    if line:
        end_line(chunks[-1][0], len(chunks))
    q1, key_gap = _key_stats(times, bounds)
    return {
        "commands": commands, "keystroke_ratio": one_byte / in_chunks if in_chunks else 0.0, "gaps": gaps,
        "median_gap": statistics.median(gaps) if gaps else None, "output_dependence": dependence,
        "exec": exec_seen, "backspace": backspace, "max_key_gap": key_gap, "q1_cps": q1,
        "in_chunks": in_chunks, "out_chunks": out_chunks,
    }


def _count(f) -> int:
    cmds = f.get("commands")
    return len(cmds) if isinstance(cmds, list) else 0


def classify(f: dict, thresholds: Thresholds = DEFAULT) -> tuple[str, str]:
    """The spec rules (tests/test_actors.py); for the validation table only."""
    n = _count(f)
    if n == 0:
        return "no_interaction", "high"
    conf = "high" if n >= thresholds.min_commands else "low"
    ratio, gap, dep = _num(f.get("keystroke_ratio")), _num(f.get("median_gap")), _num(f.get("output_dependence"))
    if ratio is not None and ratio >= thresholds.human_ratio:
        return "human", conf
    if gap is None or dep is None:
        return "unknown", "low"
    if gap < thresholds.script_gap and dep == 0:
        return "script", conf
    if thresholds.agent_gap_min <= gap <= thresholds.agent_gap_max and dep >= 1:
        return "ai_agent", conf
    return "unknown", "low"


def wild_label(f: dict, thresholds: Thresholds = DEFAULT) -> tuple[str, str | None]:
    """The adapted published rules (module docstring), for sessions in the wild. Exec sessions get no label:
    the ssh client sends their command in one packet however it was typed."""
    if f.get("exec") is True:
        return "exec", None
    n = _count(f)
    if n == 0:
        return "no_interaction", "high"
    conf = "high" if n >= thresholds.min_commands else "low"
    q1, key_gap = _num(f.get("q1_cps")), _num(f.get("max_key_gap"))  # inf passes: a line in one chunk
    if q1 is not None and q1 > thresholds.automated_cps:
        return "automated", conf
    if f.get("backspace") is True or (key_gap is not None and key_gap > thresholds.human_key_gap):
        return "human", conf
    return "unknown", "low"
