"""Minimal geometric shield logo, drawn in code (no binary asset to tamper with)."""

from __future__ import annotations

from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

from albiz.ui.theme import COLORS


def shield_pixmap(size: int = 64) -> QPixmap:
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    s = size / 64.0

    outer = QPainterPath()
    outer.moveTo(QPointF(32 * s, 4 * s))
    outer.lineTo(QPointF(56 * s, 13 * s))
    outer.lineTo(QPointF(56 * s, 32 * s))
    outer.cubicTo(QPointF(56 * s, 46 * s), QPointF(45 * s, 55 * s), QPointF(32 * s, 60 * s))
    outer.cubicTo(QPointF(19 * s, 55 * s), QPointF(8 * s, 46 * s), QPointF(8 * s, 32 * s))
    outer.lineTo(QPointF(8 * s, 13 * s))
    outer.closeSubpath()
    p.fillPath(outer, QColor(COLORS["panel_alt"]))
    p.setPen(QPen(QColor(COLORS["accent"]), 2.5 * s))
    p.drawPath(outer)

    # stylised "A" chevron inside the shield
    pen = QPen(QColor(COLORS["text"]), 3.5 * s)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    chevron = QPainterPath()
    chevron.moveTo(QPointF(21 * s, 44 * s))
    chevron.lineTo(QPointF(32 * s, 18 * s))
    chevron.lineTo(QPointF(43 * s, 44 * s))
    p.drawPath(chevron)
    p.setPen(QPen(QColor(COLORS["accent"]), 3 * s))
    p.drawLine(QPointF(26 * s, 36 * s), QPointF(38 * s, 36 * s))
    p.end()
    return pm


def app_icon() -> QIcon:
    icon = QIcon()
    for sz in (16, 32, 48, 64, 128, 256):
        icon.addPixmap(shield_pixmap(sz))
    return icon
