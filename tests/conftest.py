"""Gates for the runs that must not pass without running: the stop-ship set and the data exit test.

Run the stop-ship set from the repo root, in one shell line, against the deployed stack:

    HONEYPOT_AWS=1 HONEYPOT_SSM=1 .venv/bin/pytest -m stopship -v tests/smoke

The only pass is "4 passed" with exit code 0. A `-m stopship` run in which any test is skipped,
or fewer or more than EXPECTED pass, exits 1 here: a missing opt-in variable, a `-k`/`--deselect`
or a lost marker must never look like a pass. Each gated marker runs alone: any other `-m` expression
that names one (`stopship or data`, `(stopship)`, `not data`, or `-m stopship -m aws`) exits 1, so a combined run can
never look like a pass either. Any other run whose arguments contain "stopship" or "data"
(e.g. `-k stopship`) exits 1 too; select such tests by node ID instead.

Run the data exit test in the safe-read container (it reads data/events/), in one shell line, after the export:

    MY_IP=<ip>[,<ip>...] scripts/analysis_run.sh env HONEYPOT_DATA=1 python -m pytest -p no:cacheprovider -m data -v tests/test_validation.py

The same rule holds for `-m data`: the only pass is "1 passed", no skip, exit code 0. A `-m data` run outside
the container (no HP_SAFE_READ=1, which only the image sets) exits 1 before any test runs, and so does any
run with HONEYPOT_DATA=1 there, whatever its -m (so unset HONEYPOT_DATA before a stop-ship run). Only the image
sets HP_SAFE_READ; never set it by hand on the host. Every `-m data` run
prints three count lines (validation passed/failed/skipped), the only pytest lines the container script shows.

The stop-ship set is the 3 lock-down tests in test_lockdown.py plus test_container_egress_dropped
(over SSM), which joined after 3 passing runs after the 2026-12-04 redeploy. A connect result of 0
in that test (the container got out) is a stop-ship: stop, no re-run.
"""
import os

import pytest

EXPECTED = {
    "stopship": 4,  # the 3 tests in test_lockdown.py and test_container_egress_dropped
    "data": 1,  # test_validation.py
}

_counts = {"passed": 0, "failed": 0, "skipped": 0}


def _print_counts():
    # The container script lets only these lines through (scripts/analysis_run.sh).
    print("".join(f"\nvalidation {k}: {v}" for k, v in _counts.items()), flush=True)


def pytest_sessionstart(session):
    # Keyed on the opt-in as well as the marker: a run with HONEYPOT_DATA=1 and any -m (or none) is refused too.
    data_run = session.config.option.markexpr.strip() == "data" or os.environ.get("HONEYPOT_DATA") == "1"
    if data_run and os.environ.get("HP_SAFE_READ") != "1":
        _print_counts()  # pytest_sessionfinish does not run after an exit here
        pytest.exit("DATA EXIT TEST FAILED: run it in the container (docs/validation.md section 4); "
                    "it reads data/events/, which never happens on the host.", returncode=1)


def pytest_runtest_logreport(report):
    if report.skipped:
        _counts["skipped"] += 1
    elif report.failed:
        _counts["failed"] += 1
    elif report.passed and report.when == "call":
        _counts["passed"] += 1


def pytest_collectreport(report):
    if report.failed:
        _counts["failed"] += 1


def pytest_sessionfinish(session, exitstatus):
    mark = session.config.option.markexpr.strip()
    if mark == "data":
        _print_counts()
    if mark not in EXPECTED:
        # pytest keeps only the last -m, so look at every argument: -m stopship -m aws, -qmstopship.
        args = " ".join([mark, *session.config.invocation_params.args])
        named = {k for k in EXPECTED if k in args}  # substring: a false hit only fails a run, never passes one
        if named:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            print(f"\nGATE FAILED: -m {mark!r} names {sorted(named)}. Run each gated marker alone, "
                  f"exactly as in tests/conftest.py.")
        return
    if exitstatus != 0:
        return
    if _counts["skipped"] or _counts["passed"] != EXPECTED[mark]:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
        name = {"stopship": "STOP-SHIP", "data": "DATA EXIT TEST"}[mark]
        print(f"\n{name} FAILED: {_counts['passed']} passed, {_counts['skipped']} skipped, "
              f"{EXPECTED[mark]} must pass. Every test must run and pass; see tests/conftest.py for the command.")
