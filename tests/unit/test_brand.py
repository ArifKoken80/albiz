"""Brand mark (geometry shared by Qt, SVG and ICO) and the pearl theme."""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from albiz.ui import brand
from albiz.ui.theme import COLORS

REPO = Path(__file__).parents[2]


def _luminance(hex_color: str) -> float:
    rgb = [int(hex_color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


class TestGeometry:
    def test_all_shapes_inside_grid(self) -> None:
        for detail in (True, False):
            for s in brand.mark(detail):
                for _, xs in s.cmds:
                    assert all(0 <= v <= 256 for v in xs), s.role

    def test_star_is_symmetric(self) -> None:
        pts = brand.star_points(128, 130, 70)
        assert len(pts) == 16
        assert pytest.approx(sum(x for x, _ in pts) / 16, abs=1e-6) == 128
        assert pytest.approx(sum(y for _, y in pts) / 16, abs=1e-6) == 130

    def test_small_variant_has_no_hairlines_or_hole(self) -> None:
        roles = {s.role for s in brand.mark(detail=False)}
        assert {"inlay", "star-line", "lens"}.isdisjoint(roles)  # a hole reads as a gear

    def test_svg_is_well_formed(self) -> None:
        root = ET.fromstring(brand.mark_svg())
        assert root.attrib["viewBox"] == "0 0 256 256"
        assert len(root.findall("{http://www.w3.org/2000/svg}path")) == len(brand.mark())


class TestGeneratedAssets:
    @pytest.mark.parametrize(
        "name", ["albiz-mark.svg", "albiz-mark-small.svg", "albiz-hero.svg", "albiz-pillars.svg"]
    )
    def test_committed_svgs_match_generator(self, name: str) -> None:
        import sys

        sys.path.insert(0, str(REPO / "tools"))
        import make_brand

        fresh = {
            "albiz-mark.svg": brand.mark_svg(256, True),
            "albiz-mark-small.svg": brand.mark_svg(32, False),
            "albiz-hero.svg": make_brand.hero(),
            "albiz-pillars.svg": make_brand.pillars(),
        }[name]
        committed = (REPO / "docs" / "brand" / name).read_text(encoding="utf-8")
        assert committed == fresh, "run: uv run python tools/make_brand.py"
        ET.fromstring(committed)

    @pytest.mark.parametrize("name", ["albiz-hero.svg", "albiz-pillars.svg"])
    def test_readme_animations_are_sandbox_safe(self, name: str) -> None:
        text = (REPO / "docs" / "brand" / name).read_text(encoding="utf-8")
        assert "<script" not in text and 'href="http' not in text
        assert "prefers-reduced-motion" in text


class TestQt:
    def test_icon_sizes_and_ico(self, qapp: Any) -> None:
        from albiz.ui.logo import app_icon, ico_bytes, mark_pixmap

        assert not mark_pixmap(16).isNull()
        assert len(app_icon().availableSizes()) >= 6
        data = ico_bytes((16, 32, 256))
        reserved, kind, count = struct.unpack("<HHH", data[:6])
        assert (reserved, kind, count) == (0, 1, 3)
        w, h = struct.unpack("<BB", data[6 + 32 : 6 + 34])
        assert (w, h) == (0, 0)  # 256 px is stored as 0
        _size, offset = struct.unpack("<II", data[6 + 8 : 6 + 16])
        assert data[offset : offset + 8] == b"\x89PNG\r\n\x1a\n"


class TestTheme:
    @pytest.mark.parametrize("key", ["critical", "high", "medium", "low", "ok", "text"])
    def test_meaningful_colours_readable_on_pearl(self, key: str) -> None:
        assert contrast(COLORS[key], COLORS["panel"]) >= 4.5
        assert contrast(COLORS[key], COLORS["bg"]) >= 4.5

    def test_sidebar_text_readable(self) -> None:
        assert contrast(COLORS["sidebar_text"], COLORS["sidebar"]) >= 7
        assert contrast(COLORS["sidebar_muted"], COLORS["sidebar"]) >= 4.5
