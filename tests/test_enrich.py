"""Spec for analysis/enrich.py. No test makes a network call.

The interface leaves enrich()'s extra arguments open; these tests fix them as
enrich(sessions, scans, td, gn, asn) with td from load_threatdefence, gn from greynoise_lookup
and asn from parse_cymru. Change the tests if the signature changes."""
import importlib.util
import json

import pandas as pd
import pytest

pytestmark = pytest.mark.xfail(
    importlib.util.find_spec("analysis.enrich") is None, reason="analysis/enrich.py is not written yet", raises=ImportError, strict=True)

CYMRU = """Bulk mode; whois.cymru.com [2026-12-05 10:00:00 +0000]
15169   | 8.8.8.8          | 8.8.8.0/24          | US | arin     | 2023-12-28 | GOOGLE, US
4134    | 202.97.0.1       | 202.97.0.0/19       | CN | apnic    | 2002-03-25 | CHINANET-BACKBONE No.31,Jin-rong Street, CN
"""


class FakeResponse:
    def __init__(self, body, status=200):
        self.body, self.status_code = body, status

    def json(self):
        return self.body

    def raise_for_status(self):
        pass


class FakeFetch:
    def __init__(self):
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append(url)
        return FakeResponse({"ip": url.rsplit("/", 1)[-1], "noise": True, "riot": False, "classification": "malicious"})


def test_parse_cymru_sample():
    from analysis.enrich import parse_cymru
    info = parse_cymru(CYMRU)
    assert set(info) == {"8.8.8.8", "202.97.0.1"}
    assert str(info["8.8.8.8"]["asn"]) == "15169"
    assert info["8.8.8.8"]["country"] == "US" and info["8.8.8.8"]["as_name"] == "GOOGLE, US"
    assert info["202.97.0.1"]["country"] == "CN"


def test_threatdefence_ignores_comments():
    from analysis.enrich import load_threatdefence
    assert load_threatdefence("# feed\n\n1.2.3.4\n 5.6.7.8 \n# 9.9.9.9\n") == {"1.2.3.4", "5.6.7.8"}


def test_threatdefence_unpacks_small_ranges():
    from analysis.enrich import load_threatdefence
    td = load_threatdefence("1.2.3.4\n10.0.0.0/30\n192.0.2.7/24\n")
    assert td == {"1.2.3.4", "10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"} | {f"192.0.2.{i}" for i in range(256)}
    for bad in ("10.0.0.0/23", "2001:db8::/120", "x/24"):
        with pytest.raises(ValueError, match=r"line 2") as e:
            load_threatdefence(f"1.2.3.4\n{bad}\n")
        assert bad not in str(e.value)


def test_label_precedence():
    from analysis.enrich import label_ip
    gn = {"1.2.3.4": {"classification": "benign", "riot": False}}
    label, sources = label_ip("1.2.3.4", {"1.2.3.4"}, gn)
    assert label == "ai_agent_infra" and len(sources) == 2


def test_label_each_rung():
    from analysis.enrich import label_ip
    gn = {"a": {"classification": "malicious", "riot": False},
          "b": {"classification": "benign", "riot": False},
          "c": {"classification": "unknown", "riot": True},
          "d": {"classification": "unchecked"},
          "e": {"classification": "unknown", "riot": False}}
    assert [label_ip(ip, set(), gn)[0] for ip in "abcdef"] == [
        "known_malicious", "known_benign_scanner", "known_benign_scanner", "unchecked", "unknown", "unknown"]


def test_greynoise_cap_marks_unchecked(tmp_path):
    from analysis.enrich import greynoise_lookup
    fetch = FakeFetch()
    out = greynoise_lookup(["1.1.1.1", "2.2.2.2"], str(tmp_path / "gn.json"), max_lookups=1, fetch=fetch)
    assert len(fetch.calls) == 1 and fetch.calls[0].endswith("/1.1.1.1")
    assert out["2.2.2.2"] == {"classification": "unchecked"}


def test_greynoise_uses_cache(tmp_path):
    from analysis.enrich import greynoise_lookup
    cache = str(tmp_path / "gn.json")
    greynoise_lookup(["1.1.1.1"], cache, fetch=FakeFetch())
    fetch = FakeFetch()
    out = greynoise_lookup(["1.1.1.1"], cache, fetch=fetch)
    assert fetch.calls == [] and out["1.1.1.1"]["classification"] == "malicious"


def test_returns_and_gap():
    from analysis.enrich import enrich
    t = pd.to_datetime(["2026-12-05T01:00Z", "2026-12-05T03:00Z", "2026-12-06T03:00Z", "2026-12-07T09:00Z"], utc=True)
    sessions = pd.DataFrame({"session": list("abcd"), "src_ip": ["8.8.8.8"] * 4, "start": t, "end": t})
    scans = pd.DataFrame({"srcaddr": ["8.8.8.8"], "ports": [[23, 6379]]})
    from analysis.enrich import parse_cymru
    row = enrich(sessions, scans, set(), {}, parse_cymru(CYMRU)).set_index("ip").loc["8.8.8.8"]
    assert row["sessions"] == 4 and row["returns"] == 2
    assert row["max_gap_hours"] == 30
    assert list(row["scanned_ports"]) == [23, 6379]
    assert row["country"] == "US" and row["label"] == "unknown"


def test_lookup_ips_gate():
    from analysis.enrich import lookup_ips
    assert lookup_ips("8.8.8.8\n1.1.1.1\n8.8.8.8\n", exclude={"1.1.1.1"}) == ["8.8.8.8"]
    for bad in ["10.0.0.1", "100.64.0.1", "224.0.0.1", "::1", "8.8.8.8 ", "8.8.8.8\r", "08.8.8.8"]:
        with pytest.raises(ValueError, match=r"line\(s\) \[2\]") as e:
            lookup_ips(f"8.8.8.8\n{bad}\n")
        assert bad.strip() not in str(e.value)


def test_greynoise_cache_only_readonly(tmp_path):
    import os
    from analysis.enrich import greynoise_lookup
    cache = tmp_path / "gn.json"
    cache.write_text(json.dumps({"1.1.1.1": {"classification": "malicious", "noise": True, "riot": False}}))
    before = (cache.read_bytes(), cache.stat().st_mtime_ns)
    os.chmod(tmp_path, 0o555)
    try:
        fetch = FakeFetch()
        out = greynoise_lookup(["1.1.1.1", "2.2.2.2"], str(cache), max_lookups=0, fetch=fetch)
    finally:
        os.chmod(tmp_path, 0o755)
    assert fetch.calls == []
    assert out == {"1.1.1.1": {"classification": "malicious", "noise": True, "riot": False},
                   "2.2.2.2": {"classification": "unchecked"}}
    assert (cache.read_bytes(), cache.stat().st_mtime_ns) == before
