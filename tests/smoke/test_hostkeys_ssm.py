"""Cowrie's SSH host keys survive a container restart, checked over SSM.

The keys live in Cowrie's state dir, bind-mounted from /var/lib/honeypot/state (infra/user-data.sh).
If they were lost on restart, Cowrie would make new ones, and every returning scanner would see a
new host key: an easy honeypot tell. Over SSM, as root on the host, this test hashes the keys,
restarts honeypot-cowrie.service, waits until Cowrie listens on 2222 inside the container (read from
/proc/net/tcp, so it opens no connection and adds no session to the logs), then hashes them again.

Not in the stop-ship set. It restarts the honeypot, so it runs only on a go that names SSM and the
restart. The restart drops any open attacker sessions, so time the go with that in mind.
It also checks that the egress DROP is back and that the new container reads the same keys.
Run, from the repo root, in one shell line:

    HONEYPOT_AWS=1 HONEYPOT_SSM=1 .venv/bin/pytest -v tests/smoke/test_hostkeys_ssm.py
"""
import os
import time

import pytest

from analysis.export import stack_outputs

STATE_DIR = "/var/lib/honeypot/state"

# Runs as root on the host through AWS-RunShellScript.
HOST_SCRIPT = r"""
set -eu
keys() { (cd /var/lib/honeypot/state && sha256sum ssh_host_* 2>/dev/null) || true; }
listening() {
  docker exec cowrie /cowrie/cowrie-env/bin/python3 -c "
import sys
rows = [l.split() for f in ('/proc/net/tcp', '/proc/net/tcp6') if __import__('os').path.exists(f) for l in open(f).readlines()[1:]]
sys.exit(0 if any(r[1].endswith(':08AE') and r[3] == '0A' for r in rows) else 1)" 2>/dev/null
}
echo "BEFORE"
keys
systemctl restart honeypot-cowrie
for _ in $(seq 1 60); do listening && break; sleep 2; done
if listening; then echo "UP"; else echo "DOWN"; systemctl is-active honeypot-cowrie || true; fi
if iptables -w -C DOCKER-USER -i docker0 -j DROP 2>/dev/null; then echo "EGRESS_OK"; else echo "EGRESS_MISSING"; fi
echo "AFTER"
keys
echo "INSIDE"
docker exec cowrie /cowrie/cowrie-env/bin/python3 -c "import glob,hashlib,os; [print(hashlib.sha256(open(p,'rb').read()).hexdigest(), os.path.basename(p)) for p in sorted(glob.glob('/cowrie/cowrie-git/var/lib/cowrie/ssh_host_*'))]" || true
"""


def parse(out: str) -> tuple[dict[str, str], dict[str, str], dict[str, str], bool]:
    """({key file: sha256} before, after, inside the new container, whether Cowrie listened again) from stdout."""
    sections: dict[str, dict[str, str]] = {"BEFORE": {}, "AFTER": {}, "INSIDE": {}}
    current = None
    up = False
    for line in out.splitlines():
        word = line.strip()
        if word in sections:
            current = sections[word]
        elif word in ("UP", "DOWN"):
            up = up or word == "UP"
            current = None
        elif current is not None and len(parts := line.split()) == 2 and parts[1].startswith("ssh_host_"):
            current[parts[1]] = parts[0]
    return sections["BEFORE"], sections["AFTER"], sections["INSIDE"], up


def check(out: str) -> None:
    before, after, inside, up = parse(out)
    assert up, f"Cowrie did not listen on 2222 within about 2 minutes of the restart: {out!r}"
    assert "EGRESS_OK" in out.split(), f"the DOCKER-USER DROP is missing after the restart: {out!r}"
    assert {"ssh_host_rsa_key", "ssh_host_ed25519_key"} <= set(before), \
        f"expected RSA and Ed25519 host keys in {STATE_DIR} before the restart: {sorted(before)}"
    assert after == before, f"host keys changed across the restart: before {before}, after {after}"
    assert inside == before, f"the new container reads other keys than the host holds: before {before}, inside {inside}"


KEYS = ("aaa1  ssh_host_rsa_key\nbbb2  ssh_host_rsa_key.pub\n"
        "ccc3  ssh_host_ed25519_key\nddd4  ssh_host_ed25519_key.pub\n")
GOOD = "BEFORE\n" + KEYS + "UP\nEGRESS_OK\nAFTER\n" + KEYS + "INSIDE\n" + KEYS


def test_check_passes_on_good_output():
    check(GOOD)


@pytest.mark.parametrize("bad", [
    # Keys regenerated on restart.
    GOOD.replace("AFTER\naaa1", "AFTER\neee5"),
    # No keys at all.
    "BEFORE\nUP\nEGRESS_OK\nAFTER\nINSIDE\n",
    # A key missing after the restart.
    GOOD.replace("AFTER\n" + KEYS, "AFTER\n" + KEYS.replace("ddd4  ssh_host_ed25519_key.pub\n", "")),
    # Only public keys.
    "".join(f"{s}\nbbb2  ssh_host_rsa_key.pub\n" for s in ("BEFORE", "UP\nEGRESS_OK\nAFTER", "INSIDE")),
    # No Ed25519 key, the same on every side.
    GOOD.replace("ccc3  ssh_host_ed25519_key\n", ""),
    # The new container reads other keys.
    GOOD.replace("INSIDE\naaa1", "INSIDE\neee5"),
    # The new container shows no keys.
    GOOD.split("INSIDE")[0] + "INSIDE\n",
    # The egress DROP did not come back.
    GOOD.replace("EGRESS_OK", "EGRESS_MISSING"),
    # Cowrie never came back.
    GOOD.replace("UP\n", "DOWN\nfailed\n"),
    # The script died before AFTER.
    GOOD.split("AFTER")[0],
])
def test_check_fails_on_bad_output(bad):
    with pytest.raises(AssertionError):
        check(bad)


@pytest.mark.aws
@pytest.mark.skipif(os.environ.get("HONEYPOT_SSM") != "1", reason="set HONEYPOT_SSM=1 to run over SSM")
def test_host_keys_survive_restart():
    import boto3

    session = boto3.Session(profile_name="honeypot", region_name="us-east-1")
    instance_id = stack_outputs(session.client("cloudformation"))["InstanceId"]
    ssm = session.client("ssm")
    cmd = ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript", Parameters={"commands": [HOST_SCRIPT]}
    )["Command"]["CommandId"]
    deadline = time.time() + 240
    while True:
        time.sleep(3)
        try:
            inv = ssm.get_command_invocation(CommandId=cmd, InstanceId=instance_id)
        except ssm.exceptions.InvocationDoesNotExist:
            inv = {"Status": "Pending"}
        if inv["Status"] not in ("Pending", "InProgress", "Delayed"):
            break
        assert time.time() < deadline, "SSM command did not finish in 240 s"
    assert inv["Status"] == "Success", f"{inv['Status']}: {inv.get('StandardErrorContent', '')!r}"
    check(inv["StandardOutputContent"])
