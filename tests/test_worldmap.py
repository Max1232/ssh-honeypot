"""Spec for analysis/worldmap.py. Synthetic counts only."""
import hashlib
import re

from analysis import worldmap

# ne_110m_admin_0_countries.geojson at tag v5.1.2 of nvkelso/natural-earth-vector, 838,726 bytes.
NE_SHA256 = "6866c877d39cba9c357620878839b336d569f8c662d3cfab4cb1dbe2d39c977f"


def test_vendored_file_unchanged():
    assert hashlib.sha256(worldmap.GEOJSON.read_bytes()).hexdigest() == NE_SHA256


def test_codes_match_iso_a2_eh_exactly():
    placed, unplaced = worldmap.split({"FR": 1, "NO": 2, "XK": 3, "EU": 4, "ZZ": 5, "fr": 6, "": 7, "AQ": 8})
    assert placed == {"FR": 1, "NO": 2, "XK": 3}
    assert unplaced == {"EU": 4, "ZZ": 5, "fr": 6, "": 7, "AQ": 8}  # AQ: Antarctica is dropped


def test_band_edges():
    assert [worldmap.band(n) for n in (0, 1, 9, 10, 9999, 10000)] == [None, 0, 0, 1, 3, 4]


def test_svg_has_titles_grey_and_no_ip_like_text():
    svg = worldmap.render({"FR": 12, "203.0.113.7": 5})
    assert svg.startswith("<svg") and "<script" not in svg.lower()
    assert "<title>FR: 12</title>" in svg
    assert re.search(r'fill="#e5e7eb"><title>NO: 0</title>', svg)
    assert not re.search(r"\d{1,3}([.-]\d{1,3}){3}", svg)


def test_equal_earth():
    assert worldmap.equal_earth(0, 0) == (0, 0)
    assert abs(abs(worldmap.equal_earth(0, 90)[1]) - 1.3173) < 0.001
