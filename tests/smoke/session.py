"""Drive one SSH session against the honeypot: log in, run commands, return their output.

CLI: python tests/smoke/session.py HOST PORT USER PASS "cmd1" "cmd2" ...
"""
import re
import sys
import time

import paramiko

# Cowrie's fake prompt, e.g. "root@web-prod-03:~# " or "val-script@web-prod-03:~$ ".
PROMPT = re.compile(rb"[#$] $")
# Cowrie's wget waits on DNS, which the egress DROP blocks: measured 28-61 s to fail on AWS.
DEFAULT_TIMEOUT = 150.0
CONNECT_TIMEOUT = 10.0  # a dead host fails fast; DEFAULT_TIMEOUT is for slow replies only
# Hard limits per read, so a host that keeps talking cannot hold the session open.
READ_DEADLINE = 600.0
MAX_READ_BYTES = 1_000_000
# Terminal control sequences Cowrie sends, e.g. "\x1b[4l".
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _read_until_prompt(chan, timeout: float, echo: bytes = b"",
                       max_bytes: int = MAX_READ_BYTES, deadline: float = READ_DEADLINE) -> bytes:
    """Read until a prompt that comes after `echo`, and return the bytes from `echo` on.

    Anchoring on the echo stops a stale prompt, or a late reply such as wget's, being
    given to the wrong command. `timeout` is idle time: it restarts on every chunk.
    `deadline` (seconds overall) and `max_bytes` bound the whole read regardless.
    """
    buf = b""
    end = time.monotonic() + timeout
    hard_end = time.monotonic() + deadline
    while time.monotonic() < end:
        if time.monotonic() > hard_end:
            raise TimeoutError(f"no prompt after {echo!r} within {deadline}s overall: {buf[-200:]!r}")
        if chan.recv_ready():
            buf += chan.recv(65535)
            if len(buf) > max_bytes:
                raise TimeoutError(f"no prompt after {echo!r} within {max_bytes} bytes: {buf[-200:]!r}")
            end = time.monotonic() + timeout
            i = buf.find(echo)
            if i >= 0 and PROMPT.search(buf, i + len(echo)):
                return buf[i:]
        elif chan.exit_status_ready():
            i = buf.find(echo)
            return buf[i:] if i >= 0 else b""
        else:
            time.sleep(0.05)
    raise TimeoutError(f"no prompt after {echo!r} within {timeout}s idle: {buf[-200:]!r}")


def run_session(host: str, port: int, username: str, password: str,
                commands: list[str], delay: float = 0.0, timeout: float = DEFAULT_TIMEOUT) -> list[str]:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, port, username, password, allow_agent=False, look_for_keys=False,
                   timeout=CONNECT_TIMEOUT, banner_timeout=CONNECT_TIMEOUT, auth_timeout=CONNECT_TIMEOUT)
    try:
        chan = client.invoke_shell(width=1000)  # no line wrap, so the echo matches whole
        _read_until_prompt(chan, timeout)  # banner and first prompt
        outputs = []
        for i, cmd in enumerate(commands):
            if i and delay:
                time.sleep(delay)
            chan.send(cmd.encode() + b"\n")
            raw = _read_until_prompt(chan, timeout, echo=cmd.encode())
            lines = ANSI.sub("", raw.decode("utf-8", "replace")).replace("\r\n", "\n").split("\n")
            outputs.append("\n".join(lines[1:-1]))  # drop the echoed command and the trailing prompt
        chan.send(b"exit\n")
        time.sleep(0.2)
        return outputs
    finally:
        client.close()


if __name__ == "__main__":
    if len(sys.argv) < 6:
        sys.exit(__doc__)
    h, p, u, pw, *cmds = sys.argv[1:]
    for out in run_session(h, int(p), u, pw, cmds):
        print(out)
