"""PDF rendering with Qt's own text engine (QTextDocument + QPdfWriter).

No browser engine and no extra dependency. Requires a QGuiApplication; when
called from the CLI one is created with the native platform plugin (no window
is shown) because the 'offscreen' plugin may have no fonts.
"""

from __future__ import annotations

from pathlib import Path


def _ensure_app() -> object:
    from PySide6.QtGui import QGuiApplication

    app = QGuiApplication.instance()
    if app is None:
        app = QGuiApplication(["albiz-report"])
    return app


def html_to_pdf(html: str, path: Path) -> None:
    from PySide6.QtCore import QMarginsF, QSizeF
    from PySide6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument

    _ensure_app()
    writer = QPdfWriter(str(path))
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setPageMargins(QMarginsF(14, 14, 14, 14), QPageLayout.Unit.Millimeter)
    writer.setResolution(96)
    writer.setTitle("ALBIZ security assessment")
    writer.setCreator("ALBIZ")
    doc = QTextDocument()
    doc.setHtml(html)
    layout = writer.pageLayout().paintRectPixels(writer.resolution())
    doc.setPageSize(QSizeF(layout.width(), layout.height()))
    doc.print_(writer)
    if not path.is_file() or path.stat().st_size == 0:
        raise RuntimeError("PDF writer produced no output")
