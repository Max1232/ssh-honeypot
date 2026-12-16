"""One world map of IPs per country, as a plain SVG (no plotting library).

Boundaries: Natural Earth 1:110m countries, v5.1.2, public domain, vendored unchanged in analysis/data/
(SHA-256 checked by tests/test_worldmap.py). Countries are matched on ISO_A2_EH, exactly as Team Cymru's
code arrives; Antarctica is dropped. Equal Earth projection (Šavrič, Patterson and Jenny, 2018).
Only the vendored file's codes and names and integer counts reach the SVG, never an input string.
"""
import html
import json
import math
import re
from functools import lru_cache
from pathlib import Path

GEOJSON = Path(__file__).parent / "data" / "ne_110m_admin_0_countries.geojson"
BANDS = ["1–9", "10–99", "100–999", "1,000–9,999", "10,000+"]
RAMP = ["#c6dbef", "#9ecae1", "#6baed6", "#3182bd", "#08519c"]  # one hue, light to dark
GREY = "#e5e7eb"  # no IPs
WIDTH = 960
A1, A2, A3, A4 = 1.340264, -0.081106, 0.000893, 0.003796


@lru_cache(maxsize=1)
def shapes() -> list[tuple[str, str, list]]:
    """(code, name, polygons) per country; code "" when the file has no alpha-2 for it (-99)."""
    with open(GEOJSON, encoding="utf-8") as fh:
        features = json.load(fh)["features"]
    out = []
    for f in features:
        code, geom = f["properties"].get("ISO_A2_EH") or "", f["geometry"]
        if code == "AQ":
            continue
        polys = geom["coordinates"] if geom["type"] == "MultiPolygon" else [geom["coordinates"]]
        out.append((code if re.fullmatch(r"[A-Z]{2}", code) else "", f["properties"].get("NAME", ""), polys))
    return out


def equal_earth(lon: float, lat: float) -> tuple[float, float]:
    lam, theta = math.radians(lon), math.asin(math.sqrt(3) / 2 * math.sin(math.radians(lat)))
    t2 = theta * theta
    x = 2 * math.sqrt(3) * lam * math.cos(theta) / (3 * (9 * A4 * t2**4 + 7 * A3 * t2**3 + 3 * A2 * t2 + A1))
    return x, theta * (A1 + A2 * t2 + A3 * t2**3 + A4 * t2**4)


def band(n: int) -> int | None:
    """Index into BANDS: 1–9 is 0, ..., 10,000+ is 4. None for 0."""
    return None if n <= 0 else min(len(str(int(n))) - 1, 4)


def split(counts) -> tuple[dict, dict]:
    """(placed, unplaced): placed holds the codes that have a shape on the map."""
    codes = {c for c, _, _ in shapes() if c}
    placed = {c: n for c, n in counts.items() if c in codes}
    return placed, {c: n for c, n in counts.items() if c not in placed}


def render(counts) -> str:
    placed, _ = split(counts)
    xmax, ymax = equal_earth(180, 0)[0], equal_earth(0, 90)[1]
    s = WIDTH / (2 * xmax)
    h = round(2 * ymax * s)

    def pt(lon, lat):
        x, y = equal_earth(lon, lat)
        return f"{(x + xmax) * s:.1f},{(ymax - y) * s:.1f}"  # one dot per number, no dash: never IP-like

    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {h + 40}" width="{WIDTH}" height="{h + 40}">',
           f'<g stroke="#ffffff" stroke-width="0.5">']
    for code, name, polys in shapes():
        n = placed.get(code, 0)
        d = "".join("M" + " ".join(pt(*p) for p in ring) + "Z" for poly in polys for ring in poly)
        fill = GREY if band(n) is None else RAMP[band(n)]
        title = f"{code}: {int(n)}" if code else name
        out.append(f'<path d="{d}" fill="{fill}"><title>{html.escape(title)}</title></path>')
    out.append("</g>")
    legend = [(GREY, "no IPs")] + list(zip(RAMP, BANDS))
    for i, (fill, label) in enumerate(legend):
        x = 10 + i * 130
        out.append(f'<rect x="{x}" y="{h + 12}" width="16" height="16" fill="{fill}"/>'
                   f'<text x="{x + 22}" y="{h + 25}" font-family="sans-serif" font-size="13">{html.escape(label)}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"
