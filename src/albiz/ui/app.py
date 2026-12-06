"""GUI bootstrap."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from albiz import PRODUCT_NAME, __version__
from albiz.application.context import AppContext
from albiz.ui.i18n import resolve, set_language
from albiz.ui.logo import app_icon
from albiz.ui.main_window import MainWindow
from albiz.ui.theme import STYLESHEET, apply_palette
from albiz.ui.workers import TaskRunner


def run_gui(ctx: AppContext) -> int:
    set_language(resolve(ctx.settings.ui.language))
    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication(sys.argv)
    app.setApplicationName(PRODUCT_NAME)
    app.setApplicationVersion(__version__)
    app.setWindowIcon(app_icon())
    app.setStyle("Fusion")
    apply_palette(app)
    app.setStyleSheet(STYLESHEET)
    runner = TaskRunner(max_threads=ctx.settings.scan.max_workers)
    window = MainWindow(ctx, runner)
    window.show()
    return app.exec()
