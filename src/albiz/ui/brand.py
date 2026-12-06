"""ALBIZ mark: geometry defined once, rendered to Qt, SVG and ICO.

The mark is a shield (defend) holding an eight-pointed Seljuk star, the star of
Anatolian illumination (tezhip), with a lens at its centre (inspect). Everything
is built from straight lines and cubic curves on a 256-unit grid so the same
shapes can be painted by QPainter and written as SVG path data. Pure Python: no
Qt import here, so tools and tests can use it without a display.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

# Palette of the brand (the UI theme reuses these).
INK = "#18263a"  # deep ink navy
INK_2 = "#24374f"
GOLD = "#b08d57"  # antique gold leaf
GOLD_LIGHT = "#d8bf8a"
PEARL = "#f8f5ef"  # pearl white
PEARL_SHADE = "#ece5d8"

Cmd = tuple[str, tuple[float, ...]]  # ("M"|"L"|"C"|"Z", coords)


@dataclass(frozen=True)
class Shape:
    cmds: tuple[Cmd, ...]
    fill: str | None = None
    stroke: str | None = None
    width: float = 0.0
    role: str = ""  # used by the animated SVG to target parts


def _poly(points: list[tuple[float, float]]) -> tuple[Cmd, ...]:
    first, *rest = points
    return (("M", first), *(("L", p) for p in rest), ("Z", ()))


def _shield(scale: float = 1.0, cx: float = 128.0, cy: float = 132.0) -> tuple[Cmd, ...]:
    """Pointed shield with gently drawn-in shoulders, centred on (cx, cy)."""

    def p(x: float, y: float) -> tuple[float, float]:
        return (cx + (x - 128) * scale, cy + (y - 132) * scale)

    # pointed (ogee) top like a Seljuk portal arch, rounded shoulders, pointed foot
    return (
        ("M", p(128, 10)),
        ("C", (*p(138, 28), *p(164, 42), *p(204, 44))),
        ("C", (*p(216, 45), *p(222, 54), *p(222, 68))),
        ("C", (*p(222, 150), *p(190, 206), *p(128, 246))),
        ("C", (*p(66, 206), *p(34, 150), *p(34, 68))),
        ("C", (*p(34, 54), *p(40, 45), *p(52, 44))),
        ("C", (*p(92, 42), *p(118, 28), *p(128, 10))),
        ("Z", ()),
    )


def star_points(cx: float, cy: float, r: float, rot: float = 0.0) -> list[tuple[float, float]]:
    """Eight-pointed star {8/2}: the outline of two squares turned 45 degrees."""
    inner = r * math.cos(math.radians(45)) / math.cos(math.radians(22.5))
    pts = []
    for i in range(16):
        a = math.radians(rot - 90 + i * 22.5)
        rad = r if i % 2 == 0 else inner
        pts.append((cx + rad * math.cos(a), cy + rad * math.sin(a)))
    return pts


def _diamond(cx: float, cy: float, r: float) -> tuple[Cmd, ...]:
    return _poly([(cx, cy - r), (cx + r, cy), (cx, cy + r), (cx - r, cy)])


def _circle(cx: float, cy: float, r: float) -> tuple[Cmd, ...]:
    k = 0.5522847498 * r
    return (
        ("M", (cx, cy - r)),
        ("C", (cx + k, cy - r, cx + r, cy - k, cx + r, cy)),
        ("C", (cx + r, cy + k, cx + k, cy + r, cx, cy + r)),
        ("C", (cx - k, cy + r, cx - r, cy + k, cx - r, cy)),
        ("C", (cx - r, cy - k, cx - k, cy - r, cx, cy - r)),
        ("Z", ()),
    )


STAR_C = (128.0, 130.0)


def mark(detail: bool = True) -> list[Shape]:
    """The mark. ``detail=False`` drops hairlines for 16-32 px icons."""
    cx, cy = STAR_C
    shapes = [
        Shape(_shield(), fill=INK, role="shield"),
    ]
    if detail:
        shapes.append(Shape(_shield(0.86, cy=134), stroke=GOLD, width=5.0, role="inlay"))
    shapes.append(Shape(_poly(star_points(cx, cy, 70 if detail else 80)), fill=PEARL, role="star"))
    if detail:
        # inner star line, as in illuminated rosettes
        shapes.append(
            Shape(_poly(star_points(cx, cy, 53)), stroke=GOLD, width=2.5, role="star-line")
        )
    if detail:
        shapes += [
            Shape(_circle(cx, cy, 24), fill=INK, role="lens"),
            Shape(_diamond(cx, cy, 10), fill=GOLD_LIGHT, role="pupil"),
        ]
    else:
        # small sizes: a solid star reads as a star; a hole in it reads as a gear
        shapes.append(Shape(_diamond(cx, cy, 13), fill=GOLD, role="pupil"))
    # finial on the arch point
    shapes.append(Shape(_diamond(128, 12, 9), fill=GOLD, role="finial"))
    if detail:
        # three gold drops along the point, the way tezhip ends a border
        shapes += [
            Shape(_circle(128, 220, 4.5), fill=GOLD, role="drop"),
            Shape(_circle(128, 207, 3.0), fill=GOLD, role="drop"),
        ]
    return shapes


# ------------------------------------------------------------------ SVG


def _fmt(v: float) -> str:
    s = f"{v:.2f}".rstrip("0").rstrip(".")
    return s if s != "-0" else "0"


def path_d(cmds: tuple[Cmd, ...]) -> str:
    out = []
    for op, xs in cmds:
        out.append(op + " ".join(_fmt(x) for x in xs))
    return " ".join(out)


def shape_svg(s: Shape, extra: str = "") -> str:
    attrs = [f'd="{path_d(s.cmds)}"']
    attrs.append(f'fill="{s.fill}"' if s.fill else 'fill="none"')
    if s.stroke:
        attrs.append(f'stroke="{s.stroke}" stroke-width="{_fmt(s.width)}" stroke-linejoin="round"')
    if s.role:
        attrs.append(f'class="{s.role}"')
    return f"<path {' '.join(attrs)}{extra}/>"


def mark_svg(size: int = 256, detail: bool = True, title: str = "ALBIZ") -> str:
    body = "\n  ".join(shape_svg(s) for s in mark(detail))
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="{size}" '
        f'height="{size}" role="img" aria-label="{title}">\n  <title>{title}</title>\n  '
        f"{body}\n</svg>\n"
    )
