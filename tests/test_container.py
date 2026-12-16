"""The safe-read container's lock-down holds (scripts/analysis_run.sh). Synthetic data only.

The lock-down tests build the image, so they run only when asked:

    HONEYPOT_CONTAINER=1 .venv/bin/pytest -v tests/test_container.py

The first two tests run always: they need no Docker.
"""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

# What the container sees of the repo besides analysis/ and data/ (scripts/analysis_run.sh mounts each read-only).
MOUNTED = ["pyproject.toml", "tests/__init__.py", "tests/conftest.py", "tests/test_validation.py"]
VALIDATION_RUN = ["env", "HONEYPOT_DATA=1", "python", "-m", "pytest", "-p", "no:cacheprovider", "-m", "data", "-v",
                  "tests/test_validation.py"]


def test_image_pytest_matches_host():
    pin = re.compile(r"\bpytest==[0-9][^\s]*")
    dev = pin.findall((REPO / "requirements-dev.txt").read_text())
    image = pin.findall((REPO / "docker/analysis.Dockerfile").read_text())
    assert len(dev) == 1 and image == dev


def test_data_run_refused_on_host(tmp_path):
    # A copy, so REPO in test_validation.py is tmp_path, which has no data/: even a broken guard reads nothing real.
    for f in MOUNTED:
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / f, tmp_path / f)
    (tmp_path / "analysis").symlink_to(REPO / "analysis")
    env = {k: v for k, v in os.environ.items() if k not in ("HP_SAFE_READ", "PYTEST_ADDOPTS")}
    # With -m data, without -m, with conftest.py switched off, and -m data without the opt-in.
    for args, opt_in in ((["-m", "data"], True), ([], True), (["--noconftest"], True), (["-m", "data"], False)):
        run_env = {**env, "MY_IP": "192.0.2.1", **({"HONEYPOT_DATA": "1"} if opt_in else {})}
        if not opt_in:
            run_env.pop("HONEYPOT_DATA", None)
        out = subprocess.run([str(REPO / ".venv/bin/pytest"), "-p", "no:cacheprovider", *args,
                              "tests/test_validation.py"], cwd=tmp_path, capture_output=True, text=True, timeout=120,
                             env=run_env)
        assert out.returncode != 0, args
        assert "run it in the" in out.stdout, args
        assert "no " + str(tmp_path) not in out.stdout, args  # never got as far as looking for data/events
        if args != ["--noconftest"]:
            lines = out.stdout.splitlines()
            assert "validation passed: 0" in lines and "validation failed: 0" in lines, args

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
for name, d in [("ro_events", "data/events"), ("ro_tty", "data/tty"), ("ro_cache", "data/cache"), ("ro_code", "analysis"),
                ("ro_tests", "tests")]:
    ok(name, raises(lambda d=d: write(d + "/probe"), errno.EROFS))
ok("ro_config", all(raises(lambda f=f: open(f, "a").close(), errno.EROFS)
                    for f in ["pyproject.toml", "tests/__init__.py", "tests/conftest.py", "tests/test_validation.py"]))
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
CHECKS = ["net", "ro_events", "ro_tty", "ro_cache", "ro_code", "ro_tests", "ro_config", "ro_root", "rw_derived", "uid",
          "caps", "nnp"]


def _data(root: Path) -> Path:
    for d in ("events", "tty", "cache"):
        (root / d).mkdir(parents=True)
    (root / "events/cowrie.json").write_text('{"eventid": "cowrie.session.connect", "src_ip": "203.0.113.5"}\n')
    (root / "tty/x").write_bytes(b"\0" * 8)
    return root


def _run(script: Path, env_extra: dict, cmd=None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in ("HP_DATA", "MY_IP", "AWS_ACCOUNT_ID")}
    # HP_TIMEOUT below the subprocess timeout: the container stops itself before pytest kills the script.
    try:
        return subprocess.run([str(script), *(cmd or ["python", "-c", PROBE, str(os.getuid())])],
                              env={**env, "HP_TIMEOUT": "120", **env_extra}, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        pytest.fail("analysis_run.sh timed out", pytrace=False)


@pytest.mark.container
@pytest.mark.skipif(os.environ.get("HONEYPOT_CONTAINER") != "1", reason="builds a Docker image; set HONEYPOT_CONTAINER=1")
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
    for f in MOUNTED:
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / f, root / f)
    _data(root / "data")
    out = _run(root / "scripts/analysis_run.sh", {})
    assert out.returncode == 0, out.stdout + out.stderr
    assert "rw_derived: 1" in out.stdout and "ro_events: 1" in out.stdout
    assert (root / "data/derived/probe").exists()

    # 3. The validation exit test runs in the container, on the read-only data mount; only counts reach stdout.
    data = _data(tmp_path / "v")
    shutil.copy(REPO / "tests/fixtures/cowrie_events.jsonl", data / "events/cowrie.json")  # no val-* session
    out = _run(REPO / "scripts/analysis_run.sh", {"HP_DATA": str(data), "MY_IP": "192.0.2.1"}, VALIDATION_RUN)
    assert out.stdout.splitlines() == ["validation passed: 0", "validation failed: 1", "validation skipped: 0", "exit: 1"]
    assert "no val-script session from MY_IP in /app/data/events" in (data / "derived.log").read_text()

    # 4. The data gate holds in there too: without the opt-in the test skips, and a skip fails the run.
    out = _run(REPO / "scripts/analysis_run.sh", {"HP_DATA": str(data), "MY_IP": "192.0.2.1"},
               [a for a in VALIDATION_RUN if a not in ("env", "HONEYPOT_DATA=1")])
    assert out.stdout.splitlines() == ["validation passed: 0", "validation failed: 0", "validation skipped: 1", "exit: 1"]
    assert "DATA EXIT TEST FAILED" in (data / "derived.log").read_text()
