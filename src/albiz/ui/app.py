"""GUI bootstrap."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from albiz import PRODUCT_NAME, __version__
from albiz.infra.config import Settings
from albiz.infra.paths import AppPaths
from albiz.ui.logo import app_icon
from albiz.ui.main_window import MainWindow
from albiz.ui.theme import STYLESHEET
from albiz.ui.workers import TaskRunner


def run_gui(paths: AppPaths, settings: Settings) -> int:
    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication(sys.argv)
    app.setApplicationName(PRODUCT_NAME)
    app.setApplicationVersion(__version__)
    app.setWindowIcon(app_icon())
    app.setStyle("Fusion")
    app.setStyleSheet(STYLESHEET)
    runner = TaskRunner(max_threads=settings.scan.max_workers)
    window = MainWindow(paths, runner)
    window.show()
    return app.exec()
