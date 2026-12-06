"""Ornament (tezhip-inspired) painted in code: sidebar lattice and title rules.

Decoration only: gold is never used to signal state, so meaning stays in the
severity colours and in text.
"""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QColor,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPen,
    QPolygonF,
)
from PySide6.QtWidgets import QSizePolicy, QWidget

from albiz.ui import brand


def _star(cx: float, cy: float, r: float) -> QPolygonF:
    return QPolygonF([QPointF(x, y) for x, y in brand.star_points(cx, cy, r)])


class OrnamentSidebar(QWidget):
    """Ink panel with a faint lattice of eight-pointed stars and a gold edge."""

    CELL = 46.0

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("sidebar")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def paintEvent(self, event: QPaintEvent) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        g = QLinearGradient(0, 0, 0, h)
        g.setColorAt(0, QColor(brand.INK_2))
        g.setColorAt(1, QColor(brand.INK))
        p.fillRect(self.rect(), g)

        # lattice: stars on a square grid, small diamonds between them
        gold = QColor(brand.GOLD)
        gold.setAlphaF(0.10)
        p.setPen(QPen(gold, 1.0))
        p.setBrush(Qt.BrushStyle.NoBrush)
        c = self.CELL
        y = c / 2
        row = 0
        while y < h + c:
            x = c / 2 if row % 2 == 0 else 0.0
            while x < w + c:
                p.drawPolygon(_star(x, y, c * 0.30))
                x += c
            y += c / 2
            row += 1
        # fade the lattice out under the brand block and the bottom rosette
        fade = QLinearGradient(0, 0, 0, h)
        top = QColor(brand.INK_2)
        clear = QColor(brand.INK)
        clear.setAlphaF(0.0)
        fade.setColorAt(0.0, top)
        fade.setColorAt(0.13, top)
        fade.setColorAt(0.30, clear)
        fade.setColorAt(0.80, clear)
        end = QColor(brand.INK)
        end.setAlphaF(0.85)
        fade.setColorAt(1.0, end)
        p.fillRect(self.rect(), fade)

        # gold hairline edge
        edge = QLinearGradient(0, 0, 0, h)
        for at, a in ((0.0, 0.0), (0.2, 0.9), (0.8, 0.9), (1.0, 0.0)):
            col = QColor(brand.GOLD)
            col.setAlphaF(a)
            edge.setColorAt(at, col)
        p.setPen(QPen(edge, 1.2))
        p.drawLine(QPointF(w - 0.6, 0), QPointF(w - 0.6, h))

        # rosette near the bottom
        cx, cy = w / 2, h - 34
        ring = QColor(brand.GOLD)
        ring.setAlphaF(0.55)
        p.setPen(QPen(ring, 1.1))
        p.drawPolygon(_star(cx, cy, 14))
        p.drawPolygon(_star(cx, cy, 9))
        p.setBrush(QColor(brand.GOLD))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(cx, cy), 2.2, 2.2)
        for dx in (-1, 1):
            line = QLinearGradient(cx, 0, cx + dx * 80, 0)
            line.setColorAt(0, ring)
            fadec = QColor(ring)
            fadec.setAlphaF(0.0)
            line.setColorAt(1, fadec)
            p.setPen(QPen(line, 1.0))
            p.drawLine(QPointF(cx + dx * 18, cy), QPointF(cx + dx * 80, cy))
        p.end()


class OrnamentRule(QWidget):
    """A gold rule fading at both ends with a small star: a page-title divider."""

    def __init__(self, parent: QWidget | None = None, align_left: bool = True) -> None:
        super().__init__(parent)
        self.align_left = align_left
        self.setFixedHeight(14)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def paintEvent(self, event: QPaintEvent) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, cy = float(self.width()), self.height() / 2
        cx = 7.0 if self.align_left else w / 2
        gold = QColor(brand.GOLD)
        clear = QColor(brand.GOLD)
        clear.setAlphaF(0.0)
        g = QLinearGradient(cx, 0, w, 0)
        g.setColorAt(0, gold)
        g.setColorAt(1, clear)
        p.setPen(QPen(g, 1.0))
        p.drawLine(QPointF(cx + 10, cy), QPointF(w, cy))
        if not self.align_left:
            g2 = QLinearGradient(cx, 0, 0, 0)
            g2.setColorAt(0, gold)
            g2.setColorAt(1, clear)
            p.setPen(QPen(g2, 1.0))
            p.drawLine(QPointF(cx - 10, cy), QPointF(0, cy))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(gold)
        p.drawPolygon(_star(cx, cy, 6.0))
        p.setBrush(QColor(brand.PEARL))
        path = QPainterPath()
        path.addEllipse(QRectF(cx - 1.6, cy - 1.6, 3.2, 3.2))
        p.drawPath(path)
        p.end()
