"""Write the brand SVGs used by the README from the shared mark geometry.

    uv run python tools/make_brand.py

Output (docs/brand/):
    albiz-mark.svg        the mark, static
    albiz-mark-small.svg  the simplified mark for 16-32 px
    albiz-hero.svg        animated README banner
    albiz-pillars.svg     animated Inspect / Detect / Defend strip

The animated files use CSS keyframes only (GitHub shows README images in a
sandbox without scripts), honour prefers-reduced-motion, and end in a still
final state.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from albiz.ui import brand  # noqa: E402
from albiz.ui.brand import GOLD, GOLD_LIGHT, INK, PEARL, PEARL_SHADE  # noqa: E402

OUT = REPO / "docs" / "brand"
FONT = "'Segoe UI', 'Helvetica Neue', Helvetica, Arial, sans-serif"


def _star_d(cx: float, cy: float, r: float) -> str:
    pts = brand.star_points(cx, cy, r)
    return "M" + " L".join(f"{x:.2f} {y:.2f}" for x, y in pts) + " Z"


def _mark_group(extra_class: dict[str, str] | None = None) -> str:
    """The detailed mark as SVG paths, each tagged with its role for animation."""
    extra_class = extra_class or {}
    out = []
    for s in brand.mark(detail=True):
        attrs = ""
        if s.role in ("inlay", "star-line"):
            attrs = ' pathLength="1"'
        out.append(brand.shape_svg(s, attrs))
    return "\n      ".join(out)


def _lattice_pattern(pid: str, cell: int, color: str, opacity: float) -> str:
    c = cell
    stars = "".join(
        f'<path d="{_star_d(x, y, c * 0.3)}"/>'
        for x, y in ((c / 2, c / 2), (0, 0), (c, 0), (0, c), (c, c))
    )
    return (
        f'<pattern id="{pid}" width="{c}" height="{c}" patternUnits="userSpaceOnUse">'
        f'<g fill="none" stroke="{color}" stroke-opacity="{opacity}" stroke-width="1">'
        f"{stars}</g></pattern>"
    )


def _corner(x: float, y: float, sx: int, sy: int) -> str:
    """Tezhip corner bracket: two arms meeting in a small star."""
    d = f"M{x + sx * 70} {y} L{x + sx * 14} {y} Q{x} {y} {x} {y + sy * 14} L{x} {y + sy * 70}"
    star = _star_d(x + sx * 18, y + sy * 18, 6)
    return (
        f'<path class="corner" pathLength="1" d="{d}" fill="none" stroke="{GOLD}" '
        f'stroke-width="1.6"/><path class="corner-star" d="{star}" fill="{GOLD}"/>'
    )


def hero() -> str:
    w, h = 1280, 420
    letters = "ALBIZ"
    lx0, lspace = 520, 112
    letter_svg = "".join(
        f'<text class="ltr" style="animation-delay:{1.1 + i * 0.12:.2f}s" x="{lx0 + i * lspace}" '
        f'y="214">{ch}</text>'
        for i, ch in enumerate(letters)
    )
    words = ["INSPECT", "DETECT", "DEFEND"]
    word_svg = ""
    x = 524.0
    char_w, gap = 18.0, 44.0  # measured advance of the 21px letter-spaced caps
    for i, wd in enumerate(words):
        word_svg += (
            f'<text class="word" style="animation-delay:{2.0 + i * 0.35:.2f}s" x="{x:.0f}" y="268">'
            f"{wd}</text>"
        )
        end = x + len(wd) * char_w  # visible end of the word (measured)
        x = end + gap
        if i < 2:
            word_svg += (
                f'<path class="word" style="animation-delay:{2.15 + i * 0.35:.2f}s" '
                f'd="{_star_d(end + gap / 2, 261, 5)}" fill="{GOLD}"/>'
            )
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="ALBIZ - Inspect. Detect. Defend. Portable Windows endpoint security assessment">
  <title>ALBIZ - Inspect. Detect. Defend.</title>
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#fbf9f4"/><stop offset="0.55" stop-color="{PEARL}"/>
      <stop offset="1" stop-color="{PEARL_SHADE}"/>
    </linearGradient>
    <radialGradient id="glow" cx="0.5" cy="0.5" r="0.5">
      <stop offset="0" stop-color="{GOLD_LIGHT}" stop-opacity="0.55"/>
      <stop offset="1" stop-color="{GOLD_LIGHT}" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="beam" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#ffffff" stop-opacity="0"/>
      <stop offset="0.5" stop-color="#fff6df" stop-opacity="0.55"/>
      <stop offset="1" stop-color="#ffffff" stop-opacity="0"/>
    </linearGradient>
    <linearGradient id="sheen" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="{INK}"/><stop offset="0.45" stop-color="{INK}"/>
      <stop offset="0.5" stop-color="{GOLD}"/><stop offset="0.55" stop-color="{INK}"/>
      <stop offset="1" stop-color="{INK}"/>
    </linearGradient>
    {_lattice_pattern("lattice", 56, GOLD, 0.16)}
    <clipPath id="shieldClip"><path d="{brand.path_d(brand.mark()[0].cmds)}"/></clipPath>
    <clipPath id="frame"><rect x="0" y="0" width="{w}" height="{h}" rx="22"/></clipPath>
  </defs>
  <style>
    text {{ font-family: {FONT}; }}
        .halo {{ animation: breathe 6s ease-in-out 1s infinite; opacity: .5; }}
    .mark {{ transform-box: view-box; animation: rise 1.1s cubic-bezier(.2,.8,.2,1) both; }}
    .shield {{ animation: fade .8s ease-out both; }}
    .inlay {{ stroke-dasharray: 1; stroke-dashoffset: 1; animation: draw 1.6s cubic-bezier(.65,0,.35,1) .35s forwards; }}
    .star, .star-line {{ transform-box: fill-box; transform-origin: center; }}
    .star {{ animation: bloom 1s cubic-bezier(.2,.9,.25,1.2) .7s both, spin 90s linear 2s infinite; }}
    .star-line {{ stroke-dasharray: 1; stroke-dashoffset: 1; animation: draw 1.4s ease-out 1.1s forwards, spin 90s linear 2s infinite; }}
    .lens {{ animation: fade .5s ease-out 1.2s both; }}
    .pupil {{ transform-box: fill-box; transform-origin: center; animation: fade .4s ease-out 1.4s both, pulse 3.2s ease-in-out 2.4s infinite; }}
    .finial, .drop {{ animation: fade .6s ease-out 1.5s both; }}
    .beam {{ animation: sweep 5.5s cubic-bezier(.45,0,.55,1) 2.2s infinite; transform: translateX(-200px); }}
    .ltr {{ font-size: 104px; font-weight: 300; fill: {INK}; letter-spacing: 0; opacity: 0; animation: letter .9s cubic-bezier(.2,.8,.2,1) both; }}
    .rule {{ stroke-dasharray: 1; stroke-dashoffset: 1; animation: draw 1.4s ease-out 1.7s forwards; }}
    .rule-star {{ transform-box: fill-box; transform-origin: center; animation: bloom .7s ease-out 2.6s both; }}
    .word {{ font-size: 21px; font-weight: 600; letter-spacing: 7px; fill: {GOLD}; opacity: 0; animation: fade .7s ease-out both; }}
    .sub {{ font-size: 18px; fill: #5b5a57; letter-spacing: .5px; opacity: 0; animation: fade 1s ease-out 3.1s both; }}
    .chip {{ opacity: 0; animation: fade .8s ease-out 3.4s both; }}
    .chip text {{ font-size: 14px; font-weight: 600; letter-spacing: 1.5px; fill: {INK}; }}
    .corner {{ stroke-dasharray: 1; stroke-dashoffset: 1; animation: draw 1.6s ease-out .2s forwards; }}
    .corner-star {{ animation: fade .6s ease-out 1.2s both; }}
    @keyframes fade {{ from {{ opacity: 0; }} to {{ opacity: 1; }} }}
    @keyframes draw {{ to {{ stroke-dashoffset: 0; }} }}
    @keyframes rise {{ from {{ opacity: 0; transform: translateY(18px); }} to {{ opacity: 1; transform: none; }} }}
    @keyframes bloom {{ from {{ opacity: 0; transform: scale(.4) rotate(-45deg); }} to {{ opacity: 1; transform: none; }} }}
    @keyframes spin {{ to {{ transform: rotate(360deg); }} }}
    @keyframes pulse {{ 0%, 100% {{ transform: scale(1); }} 50% {{ transform: scale(1.28); }} }}
    @keyframes breathe {{ 0%, 100% {{ opacity: .4; }} 50% {{ opacity: .85; }} }}
    @keyframes sweep {{ 0% {{ transform: translateX(-200px); }} 55%, 100% {{ transform: translateX(300px); }} }}
    @keyframes letter {{ from {{ opacity: 0; transform: translateY(26px); }} to {{ opacity: 1; transform: none; }} }}
    @media (prefers-reduced-motion: reduce) {{
      *, *::before, *::after {{ animation-duration: .01s !important; animation-delay: 0s !important; animation-iteration-count: 1 !important; }}
      .beam {{ display: none; }}
    }}
  </style>
  <g clip-path="url(#frame)">
    <rect width="{w}" height="{h}" fill="url(#bg)"/>
    <rect x="0" y="0" width="{w}" height="{h}" fill="url(#lattice)"/>
    <rect width="{w}" height="{h}" fill="url(#bg)" opacity="0.55"/>
    <rect x="0.75" y="0.75" width="{w - 1.5}" height="{h - 1.5}" rx="22" fill="none" stroke="{GOLD}" stroke-opacity=".45" stroke-width="1.5"/>
    <rect x="12" y="12" width="{w - 24}" height="{h - 24}" rx="14" fill="none" stroke="{GOLD}" stroke-opacity=".25" stroke-width="1"/>
    {_corner(28, 28, 1, 1)}{_corner(w - 28, 28, -1, 1)}{_corner(28, h - 28, 1, -1)}{_corner(w - 28, h - 28, -1, -1)}
    <ellipse class="halo" cx="270" cy="212" rx="210" ry="190" fill="url(#glow)"/>
    <g transform="translate(130 64) scale(1.12)">
      <g class="mark">
      {_mark_group()}
      <g clip-path="url(#shieldClip)"><rect class="beam" x="0" y="0" width="90" height="256" fill="url(#beam)"/></g>
      </g>
    </g>
    {letter_svg}
    <path class="rule" pathLength="1" d="M526 236 H1150" stroke="{GOLD}" stroke-width="1.2" fill="none" stroke-opacity=".8"/>
    <path class="rule-star" d="{_star_d(1162, 236, 7)}" fill="{GOLD}"/>
    {word_svg}
    <text class="sub" x="524" y="312">Portable, read-only security assessment for authorized Windows systems.</text>
    <g class="chip" transform="translate(524 336)">
      <rect width="148" height="32" rx="16" fill="{INK}"/><text x="74" y="21" text-anchor="middle" fill="{PEARL}" style="fill:{PEARL}">v0.1 PREVIEW</text>
      <rect x="160" width="156" height="32" rx="16" fill="none" stroke="{GOLD}"/><text x="238" y="21" text-anchor="middle">NO INSTALL · USB</text>
      <rect x="328" width="176" height="32" rx="16" fill="none" stroke="{GOLD}"/><text x="416" y="21" text-anchor="middle">NEVER SAYS "CLEAN"</text>
    </g>
  </g>
</svg>
"""


def _icon(kind: str) -> str:
    """Line icons on a 48-unit grid, drawn on with stroke dashes."""
    if kind == "inspect":
        return (
            '<circle cx="21" cy="21" r="12" pathLength="1"/>'
            '<path d="M30 30 L41 41" pathLength="1"/>'
            f'<path d="{_star_d(21, 21, 5.5)}" pathLength="1"/>'
        )
    if kind == "detect":
        return (
            '<path d="M4 26 H13 L18 12 L25 38 L30 22 L33 26 H44" pathLength="1"/>'
            '<circle cx="25" cy="38" r="2.4" pathLength="1"/>'
        )
    return (
        '<path d="M24 5 C28 10 34 12 41 12 C41 28 35 38 24 44 C13 38 7 28 7 12 '
        'C14 12 20 10 24 5 Z" pathLength="1"/>'
        '<path d="M16 24 L22 30 L33 18" pathLength="1"/>'
    )


def pillars() -> str:
    w, h = 1280, 250
    cards = [
        (
            "inspect",
            "INSPECT",
            "Inventory, Defender health, processes,",
            "startup, network, accounts, event logs.",
        ),
        (
            "detect",
            "DETECT",
            "Defender, YARA-X and SHA-256 indicators,",
            "with severity and confidence kept apart.",
        ),
        (
            "defend",
            "DEFEND",
            "Explainable risk, honest coverage, and",
            "six reversible fixes, only with approval.",
        ),
    ]
    cw, gap, x0, y0 = 380, 34, 26, 30
    body = []
    for i, (icon, title, l1, l2) in enumerate(cards):
        x = x0 + i * (cw + gap)
        d = 0.25 + i * 0.45
        body.append(
            f"""<g class="card" style="animation-delay:{d:.2f}s">
      <rect x="{x}" y="{y0}" width="{cw}" height="190" rx="16" fill="#fffdf9" stroke="{GOLD}" stroke-opacity=".45"/>
      <path d="M{x + 24} {y0 + 1} H{x + cw - 24}" stroke="{GOLD}" stroke-width="2" class="topline" pathLength="1" style="animation-delay:{d + 0.3:.2f}s"/>
      <g transform="translate({x + 28} {y0 + 30})">
        <circle cx="24" cy="24" r="31" fill="{PEARL}" stroke="{GOLD}" stroke-opacity=".5"/>
        <g class="icon" style="animation-delay:{d + 0.35:.2f}s" fill="none" stroke="{INK}" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">{_icon(icon)}</g>
      </g>
      <text x="{x + 110}" y="{y0 + 66}" class="title">{title}</text>
      <text x="{x + 28}" y="{y0 + 132}" class="txt">{l1}</text>
      <text x="{x + 28}" y="{y0 + 156}" class="txt">{l2}</text>
    </g>"""
        )
    flow_y = y0 + 95
    flows = "".join(
        f'<path d="M{x0 + (i + 1) * cw + i * gap + 2} {flow_y} h{gap - 4}" stroke="{GOLD}" '
        f'stroke-width="2" stroke-dasharray="3 5" class="flow"/>'
        for i in range(2)
    )
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="Inspect, detect, defend">
  <title>Inspect. Detect. Defend.</title>
  <style>
    text {{ font-family: {FONT}; }}
    .title {{ font-size: 22px; font-weight: 600; letter-spacing: 6px; fill: {INK}; }}
    .txt {{ font-size: 16px; fill: #55534f; }}
    .card {{ opacity: 0; animation: up .8s cubic-bezier(.2,.8,.2,1) both; }}
    .icon * {{ stroke-dasharray: 1; stroke-dashoffset: 1; animation: draw 1.3s ease-out forwards; animation-delay: inherit; }}
    .icon {{ animation: none; }}
    .topline {{ stroke-dasharray: 1; stroke-dashoffset: 1; animation: draw 1s ease-out forwards; }}
    .flow {{ animation: dash 1.2s linear infinite; }}
    @keyframes up {{ from {{ opacity: 0; transform: translateY(16px); }} to {{ opacity: 1; transform: none; }} }}
    @keyframes draw {{ to {{ stroke-dashoffset: 0; }} }}
    @keyframes dash {{ to {{ stroke-dashoffset: -16; }} }}
    @media (prefers-reduced-motion: reduce) {{
      * {{ animation-duration: .01s !important; animation-delay: 0s !important; animation-iteration-count: 1 !important; }}
    }}
  </style>
  {flows}
  {"".join(body)}
</svg>
"""


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    files = {
        "albiz-mark.svg": brand.mark_svg(256, True),
        "albiz-mark-small.svg": brand.mark_svg(32, False),
        "albiz-hero.svg": hero(),
        "albiz-pillars.svg": pillars(),
    }
    for name, text in files.items():
        (OUT / name).write_text(text, encoding="utf-8", newline="\n")
        print(OUT / name)


if __name__ == "__main__":
    main()
