"""The safe-read container's lock-down holds (scripts/analysis_run.sh). Synthetic data only.

Builds the image, so it runs only when asked:

    HONEYPOT_CONTAINER=1 .venv/bin/pytest -v tests/test_container.py
"""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

pytestmark = [pytest.mark.container, pytest.mark.skipif(
    os.environ.get("HONEYPOT_CONTAINER") != "1", reason="builds a Docker image; set HONEYPOT_CONTAINER=1")]

# Prints one "name: 0|1" line per check, then lines the output filter must hold back.
PROBE = r'''
import errno, os, socket, sys, traceback
def ok(name, cond): print(f"{name}: {int(bool(cond))}")
def raises(fn, want=None):
    try: fn()
    except OSError as e: return want is None or e.errno == want
    return False
def write(path): open(path, "w").close()
ok("net", raises(lambda: socket.create_connection(("1.1.1.1", 53), 3), errno.ENETUNREACH) and os.listdir("/sys/class/net") == ["lo"])
for name, d in [("ro_events", "data/events"), ("ro_tty", "data/tty"), ("ro_cache", "data/cache"), ("ro_code", "analysis")]:
    ok(name, raises(lambda d=d: write(d + "/probe"), errno.EROFS))
root = [line.split() for line in open("/proc/mounts") if line.split()[1] == "/"]
ok("ro_root", root and "ro" in root[-1][3].split(","))
ok("rw_derived", not raises(lambda: write("data/derived/probe")))
ok("uid", os.getuid() == int(sys.argv[1]) != 0)
status = dict(line.split(":", 1) for line in open("/proc/self/status"))
ok("caps", int(status["CapBnd"], 16) == 0)
ok("nnp", status["NoNewPrivs"].strip() == "1")
print("user root: 1")
print("leak 203.0.113.9")
try:
    raise RuntimeError("traceback 198.51.100.7")
except RuntimeError:
    traceback.print_exc()
'''
CHECKS = ["net", "ro_events", "ro_tty", "ro_cache", "ro_code", "ro_root", "rw_derived", "uid", "caps", "nnp"]


def _data(root: Path) -> Path:
    for d in ("events", "tty", "cache"):
        (root / d).mkdir(parents=True)
    (root / "events/cowrie.json").write_text('{"eventid": "cowrie.session.connect", "src_ip": "203.0.113.5"}\n')
    (root / "tty/x").write_bytes(b"\0" * 8)
    return root


def _run(script: Path, env_extra: dict) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in ("HP_DATA", "MY_IP", "AWS_ACCOUNT_ID")}
    # HP_TIMEOUT below the subprocess timeout: the container stops itself before pytest kills the script.
    try:
        return subprocess.run([str(script), "python", "-c", PROBE, str(os.getuid())],
                              env={**env, "HP_TIMEOUT": "120", **env_extra}, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        pytest.fail("analysis_run.sh timed out", pytrace=False)


def test_container_lockdown(tmp_path):
    try:
        build = subprocess.run(["docker", "buildx", "build", "-q", "-f", "docker/analysis.Dockerfile", "-t",
                                "hp-analysis", "--load", "."], cwd=REPO, capture_output=True, timeout=900)
    except subprocess.TimeoutExpired:
        pytest.fail("image build timed out", pytrace=False)
    if build.returncode:
        pytest.fail(f"image build failed (rc {build.returncode}): {build.stderr[-1500:].decode(errors='replace')}", pytrace=False)

    # 1. Every flag holds, and only count lines reach stdout.
    data = _data(tmp_path / "d")
    out = _run(REPO / "scripts/analysis_run.sh", {"HP_DATA": str(data)})
    assert out.returncode == 0, out.stdout + out.stderr
    assert out.stdout.splitlines() == [f"{c}: 1" for c in CHECKS] + ["exit: 0"]
    log = (data / "derived.log").read_text()
    assert "user root: 1" in log and "203.0.113.9" in log and "Traceback" in log
    assert not (data / "events/probe").exists()

    # 2. The default path (no HP_DATA) binds the repo's own data/, not a Docker volume.
    root = tmp_path / "repo"
    shutil.copytree(REPO / "scripts", root / "scripts")
    shutil.copytree(REPO / "analysis", root / "analysis", ignore=shutil.ignore_patterns("__pycache__"))
    _data(root / "data")
    out = _run(root / "scripts/analysis_run.sh", {})
    assert out.returncode == 0, out.stdout + out.stderr
    assert "rw_derived: 1" in out.stdout and "ro_events: 1" in out.stdout
    assert (root / "data/derived/probe").exists()
