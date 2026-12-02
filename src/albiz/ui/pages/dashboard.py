"""Dashboard page.

Every card states where its value comes from. Values that ALBIZ cannot know yet
(no scan has run) are shown as "No data" — never as a green "secure" state.
"""

from __future__ import annotations

import platform
import socket
from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from albiz import __version__
from albiz.application.self_check import SelfCheckReport, SelfCheckTask
from albiz.domain.enums import CoverageState
from albiz.infra.paths import AppPaths
from albiz.ui.theme import COLORS
from albiz.ui.widgets import Card, Page
from albiz.ui.workers import TaskRunner, TaskWorker

STATE_COLORS = {
    CoverageState.COMPLETED: COLORS["ok"],
    CoverageState.PARTIAL: COLORS["medium"],
    CoverageState.SKIPPED: COLORS["muted"],
    CoverageState.UNSUPPORTED: COLORS["muted"],
    CoverageState.ERROR: COLORS["critical"],
    CoverageState.PERMISSION_DENIED: COLORS["high"],
    CoverageState.NOT_APPLICABLE: COLORS["muted"],
}


@dataclass(frozen=True)
class DashboardState:
    hostname: str
    os_label: str
    last_scan: str | None = None
    assessment: str | None = None
    critical: int | None = None
    high: int | None = None
    coverage_percent: float | None = None
    rule_version: str | None = None


def preliminary_state() -> DashboardState:
    """Stdlib-only host identity until the Windows platform adapter lands (Phase 3)."""
    return DashboardState(
        hostname=socket.gethostname(),
        os_label=f"{platform.system()} {platform.release()} ({platform.version()})",
    )


class DashboardPage(Page):
    page_id = "dashboard"

    def __init__(self, paths: AppPaths, runner: TaskRunner, parent: QWidget | None = None):
        super().__init__("Dashboard", "Overview of this host and the latest assessment.", parent)
        self._paths = paths
        self._runner = runner
        self._worker: TaskWorker | None = None

        grid = QGridLayout()
        grid.setSpacing(12)
        self.cards = {
            "host": Card("Host", note="Preliminary (platform adapter: Phase 3)"),
            "os": Card("Operating system", note="Preliminary (platform adapter: Phase 3)"),
            "last_scan": Card("Last scan"),
            "assessment": Card("Overall assessment"),
            "critical": Card("Critical findings"),
            "high": Card("High-risk findings"),
            "coverage": Card("Scan coverage"),
            "versions": Card("Engine / rules"),
        }
        for i, card in enumerate(self.cards.values()):
            grid.addWidget(card, i // 4, i % 4)
        self.root.addLayout(grid)

        # --- self-check panel: exercises the background worker infrastructure
        bar = QHBoxLayout()
        self.check_btn = QPushButton("Run self-check")
        self.check_btn.setObjectName("primary")
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setEnabled(False)
        self.progress = QProgressBar()
        self.progress.setRange(0, 1000)
        self.progress.setTextVisible(False)
        self.status = QLabel("Self-check not run.")
        self.status.setObjectName("pageSubtitle")
        bar.addWidget(self.check_btn)
        bar.addWidget(self.cancel_btn)
        bar.addWidget(self.progress, 1)
        self.root.addLayout(bar)
        self.root.addWidget(self.status)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Check", "State", "Detail"])
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.root.addWidget(self.table, 1)

        self.check_btn.clicked.connect(self.start_self_check)
        self.cancel_btn.clicked.connect(self.cancel_self_check)
        self.apply_state(preliminary_state())

    # ---------------------------------------------------------------- state

    def apply_state(self, s: DashboardState) -> None:
        c = self.cards
        c["host"].set(s.hostname)
        c["os"].set(s.os_label)
        c["last_scan"].set(s.last_scan or "No scan yet", "" if s.last_scan else "Run an assessment")
        c["assessment"].set(
            s.assessment or "Not assessed",
            "" if s.assessment else "No scan has been performed on this host",
            None if s.assessment else COLORS["muted"],
        )
        c["critical"].set("—" if s.critical is None else str(s.critical), "No data")
        c["high"].set("—" if s.high is None else str(s.high), "No data")
        c["coverage"].set(
            "—" if s.coverage_percent is None else f"{s.coverage_percent:.0f}%", "No data"
        )
        c["versions"].set(f"ALBIZ {__version__}", f"Rules: {s.rule_version or 'not installed'}")

    # ----------------------------------------------------------- self-check

    def start_self_check(self) -> None:
        if self._worker is not None:
            return
        self.table.setRowCount(0)
        self.progress.setValue(0)
        self.status.setText("Running self-check…")
        self.check_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        w = self._runner.start(SelfCheckTask(self._paths))
        w.signals.progress.connect(self._on_progress)
        w.signals.succeeded.connect(self._on_done)
        w.signals.failed.connect(lambda msg: self.status.setText(f"Self-check failed: {msg}"))
        w.signals.cancelled.connect(lambda: self.status.setText("Self-check cancelled."))
        w.signals.finished.connect(self._on_finished)
        self._worker = w

    def cancel_self_check(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self.cancel_btn.setEnabled(False)
            self.status.setText("Cancelling…")

    def _on_progress(self, fraction: float, message: str) -> None:
        self.progress.setValue(int(fraction * 1000))
        self.status.setText(f"Checking: {message}")

    def _on_done(self, report: SelfCheckReport) -> None:
        self.table.setRowCount(len(report.checks))
        for row, chk in enumerate(report.checks):
            state = QTableWidgetItem(chk.state.value)
            state.setForeground(QColor(STATE_COLORS[chk.state]))
            self.table.setItem(row, 0, QTableWidgetItem(chk.title))
            self.table.setItem(row, 1, state)
            self.table.setItem(row, 2, QTableWidgetItem(chk.detail))
        self.table.resizeColumnToContents(0)
        self.table.resizeColumnToContents(1)
        incomplete = sum(c.state is not CoverageState.COMPLETED for c in report.checks)
        self.status.setText(
            "Self-check completed: all checks passed."
            if report.ok
            else f"Self-check completed with {incomplete} incomplete check(s). See details."
        )

    def _on_finished(self) -> None:
        self._worker = None
        self.check_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
