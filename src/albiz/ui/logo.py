"""Paint the ALBIZ mark with QPainter from the shared geometry in ``brand``.

Drawn in code: there is no binary logo asset on the stick to tamper with.
"""

from __future__ import annotations

from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

from albiz.ui.brand import Shape, mark


def to_path(shape: Shape, s: float) -> QPainterPath:
    path = QPainterPath()
    for op, xs in shape.cmds:
        pts = [QPointF(xs[i] * s, xs[i + 1] * s) for i in range(0, len(xs), 2)]
        if op == "M":
            path.moveTo(pts[0])
        elif op == "L":
            path.lineTo(pts[0])
        elif op == "C":
            path.cubicTo(*pts)
        else:
            path.closeSubpath()
    return path


def paint_mark(p: QPainter, size: float, detail: bool | None = None) -> None:
    detail = size >= 40 if detail is None else detail
    s = size / 256.0
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    for shape in mark(detail):
        path = to_path(shape, s)
        if shape.fill:
            p.fillPath(path, QColor(shape.fill))
        if shape.stroke:
            pen = QPen(QColor(shape.stroke), max(shape.width * s, 0.8))
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            p.strokePath(path, pen)


def mark_pixmap(size: int = 64) -> QPixmap:
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    paint_mark(p, size)
    p.end()
    return pm


# Backwards-compatible name used by pages and tests.
shield_pixmap = mark_pixmap


def app_icon() -> QIcon:
    icon = QIcon()
    for sz in (16, 20, 24, 32, 48, 64, 128, 256):
        icon.addPixmap(mark_pixmap(sz))
    return icon


def ico_bytes(sizes: tuple[int, ...] = (16, 20, 24, 32, 40, 48, 64, 128, 256)) -> bytes:
    """A Windows .ico with one PNG image per size (Vista+ format), for the exe icon."""
    import struct

    from PySide6.QtCore import QBuffer, QByteArray, QIODevice

    images = []
    for sz in sizes:
        data = QByteArray()
        buf = QBuffer(data)
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        mark_pixmap(sz).save(buf, "PNG")
        buf.close()
        images.append((sz, bytes(data.data())))
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries, blobs = b"", b""
    for sz, png in images:
        dim = 0 if sz >= 256 else sz  # 0 means 256 in the directory entry
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset)
        offset += len(png)
        blobs += png
    return header + entries + blobs
