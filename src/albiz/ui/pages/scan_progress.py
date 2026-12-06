"""Scan Progress page: live per-module status, cancellation, and the coverage outcome."""

from __future__ import annotations

from collections.abc import Mapping

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from albiz.application.catalog import MODULES_BY_ID
from albiz.application.orchestrator import (
    ModuleFactory,
    ModuleFinished,
    ModuleProgress,
    ModuleStarted,
    ScanOrchestrator,
)
from albiz.application.risk import assess_risk
from albiz.application.summary import VERDICT_LABELS, summarize
from albiz.domain.enums import CoverageState, SessionState
from albiz.domain.models import ModuleResult, ScanSession
from albiz.ui.i18n import t, tf
from albiz.ui.pages.dashboard import STATE_COLORS
from albiz.ui.theme import COLORS
from albiz.ui.widgets import Page
from albiz.ui.workers import TaskRunner, TaskWorker

_SEVERITY_COLORS = {
    "critical": COLORS["critical"],
    "high": COLORS["high"],
    "medium": COLORS["medium"],
    "low": COLORS["low"],
    "informational": COLORS["muted"],
}


def _module_state(result: ModuleResult) -> CoverageState:
    states = {c.state for c in result.coverage}
    if states <= {CoverageState.COMPLETED, CoverageState.NOT_APPLICABLE}:
        return CoverageState.COMPLETED
    if len(states) == 1:
        return next(iter(states))
    return CoverageState.PARTIAL


def _cell(table: QTableWidget, row: int, col: int) -> QTableWidgetItem:
    item = table.item(row, col)
    if item is None:
        item = QTableWidgetItem("")
        table.setItem(row, col, item)
    return item


def _table(headers: list[str], stretch: int) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    table.horizontalHeader().setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    return table


class ScanProgressPage(Page):
    page_id = "progress"
    scan_finished = Signal(object)  # ScanSession

    def __init__(
        self,
        runner: TaskRunner,
        registry: Mapping[str, ModuleFactory],
        parent: QWidget | None = None,
    ):
        super().__init__(t("Scan Progress"), t("No scan is running."), parent)
        self._runner = runner
        self._registry = registry
        self._worker: TaskWorker | None = None
        self._rows: dict[str, int] = {}
        self.session: ScanSession | None = None

        bar = QHBoxLayout()
        self.overall = QProgressBar()
        self.overall.setRange(0, 1000)
        self.overall.setTextVisible(False)
        self.cancel_btn = QPushButton(t("Cancel scan"))
        self.cancel_btn.setEnabled(False)
        bar.addWidget(self.overall, 1)
        bar.addWidget(self.cancel_btn)
        self.root.addLayout(bar)
        self.status = QLabel("")
        self.status.setObjectName("pageSubtitle")
        self.status.setWordWrap(True)
        self.root.addWidget(self.status)

        self.modules = _table([t("Module"), t("State"), t("Progress"), t("Detail")], 3)
        self.root.addWidget(self.modules, 2)
        self.checks = _table([t("Module"), t("Check"), t("State"), t("Reason / items")], 3)
        self.root.addWidget(self.checks, 3)
        self.findings = _table([t("Severity"), t("Confidence"), t("Finding"), t("Resource")], 2)
        self.root.addWidget(self.findings, 1)

        self.cancel_btn.clicked.connect(self.cancel)

    @property
    def running(self) -> bool:
        return self._worker is not None

    def start(self, session: ScanSession) -> None:
        if self.running:
            raise RuntimeError("a scan is already running")
        orchestrator = ScanOrchestrator(session, self._registry)  # validates authorization
        self.session = session
        self._rows.clear()
        for table in (self.modules, self.checks, self.findings):
            table.setRowCount(0)
        ids = session.profile.module_ids
        self.modules.setRowCount(len(ids))
        for row, mid in enumerate(ids):
            self._rows[mid] = row
            title = t(MODULES_BY_ID[mid].title) if mid in MODULES_BY_ID else mid
            self.modules.setItem(row, 0, QTableWidgetItem(title))
            self.modules.setItem(row, 1, QTableWidgetItem(t("pending")))
            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setTextVisible(False)
            self.modules.setCellWidget(row, 2, bar)
            self.modules.setItem(row, 3, QTableWidgetItem(""))
        self.modules.resizeColumnToContents(0)
        self.overall.setValue(0)
        self.subtitle.setText(
            t(
                "Session {id} · authorized by {who} · read-only · {state}",
                id=session.session_id[:8],
                who=session.authorized_by,
                state=t("running"),
            )
        )
        self.status.setText("")
        self.cancel_btn.setEnabled(True)

        w = self._runner.start(orchestrator)
        w.signals.progress.connect(lambda f, _m: self.overall.setValue(int(f * 1000)))
        w.signals.task_event.connect(self._on_event)
        w.signals.succeeded.connect(self._on_done)
        w.signals.failed.connect(lambda msg: self.status.setText(t("Scan failed: {msg}", msg=msg)))
        w.signals.finished.connect(self._on_finished)
        self._worker = w

    def cancel(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self.cancel_btn.setEnabled(False)
            self.status.setText(t("Cancelling… the current check finishes cleanly first."))

    # ------------------------------------------------------------ events

    def _on_event(self, event: object) -> None:
        if isinstance(event, ModuleStarted):
            self._set_module(event.module_id, t("running"), COLORS["accent"])
        elif isinstance(event, ModuleProgress):
            row = self._rows.get(event.module_id)
            if row is not None:
                bar = self.modules.cellWidget(row, 2)
                if isinstance(bar, QProgressBar):
                    bar.setValue(int(event.fraction * 100))
                _cell(self.modules, row, 3).setText(event.message)
        elif isinstance(event, ModuleFinished):
            state = _module_state(event.result)
            self._set_module(event.module_id, t(state.value), STATE_COLORS[state])
            row = self._rows[event.module_id]
            bar = self.modules.cellWidget(row, 2)
            if isinstance(bar, QProgressBar):
                ran = state not in (CoverageState.UNSUPPORTED, CoverageState.SKIPPED)
                bar.setValue(100 if ran else 0)
            n = len(event.result.findings)
            _cell(self.modules, row, 3).setText(
                t("{c} check(s), {n} finding(s)", c=len(event.result.coverage), n=n)
                if state is not CoverageState.UNSUPPORTED
                else tf(event.result.coverage[0].reason)
            )
            self._append_result(event.result)

    def _set_module(self, module_id: str, text: str, color: str) -> None:
        row = self._rows.get(module_id)
        if row is None:
            return
        item = _cell(self.modules, row, 1)
        item.setText(text)
        item.setForeground(QColor(color))

    def _append_result(self, result: ModuleResult) -> None:
        for c in result.coverage:
            row = self.checks.rowCount()
            self.checks.insertRow(row)
            detail = tf(c.reason)
            if c.items_total is not None:
                detail = (detail + " · " if detail else "") + (
                    t("{done}/{total} items", done=c.items_inspected, total=c.items_total)
                )
            st = QTableWidgetItem(t(c.state.value))
            st.setForeground(QColor(STATE_COLORS[c.state]))
            for col, item in enumerate(
                (
                    QTableWidgetItem(c.module_id),
                    QTableWidgetItem(tf(c.title)),
                    st,
                    QTableWidgetItem(detail),
                )
            ):
                self.checks.setItem(row, col, item)
        for f in result.findings:
            row = self.findings.rowCount()
            self.findings.insertRow(row)
            sev = QTableWidgetItem(t(f.severity.value))
            sev.setForeground(QColor(_SEVERITY_COLORS[f.severity.value]))
            for col, item in enumerate(
                (sev, QTableWidgetItem(t(f.confidence.value)), QTableWidgetItem(tf(f.title)),
                 QTableWidgetItem(f.affected_resource))
            ):  # fmt: skip
                self.findings.setItem(row, col, item)
        self.checks.resizeColumnsToContents()
        self.checks.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)

    def _on_done(self, session: ScanSession) -> None:
        self.session = session
        s = summarize(session)
        risk = assess_risk(session)
        run = t("Scan cancelled") if session.state is SessionState.CANCELLED else t("Scan finished")
        self.subtitle.setText(
            t(
                "Session {id} · authorized by {who} · read-only · {state}",
                id=session.session_id[:8],
                who=session.authorized_by,
                state=t(session.state.value),
            )
        )
        self.status.setText(
            t(
                "{run}. Assessment: {verdict}. {done} of {total} checks completed, "
                "{incomplete} incomplete; {n} finding(s). Weighted coverage {cov}%, relative "
                "risk {score}/100 ({conf} confidence). Incomplete checks are not treated as "
                "passed.",
                run=run,
                verdict=t(VERDICT_LABELS[s.verdict]),
                done=s.completed_checks,
                total=s.total_checks,
                incomplete=s.incomplete_checks,
                n=s.findings,
                cov=f"{risk.coverage_percent:.0f}",
                score=f"{risk.score:.0f}",
                conf=t(risk.confidence.value),
            )
        )
        self.scan_finished.emit(session)

    def _on_finished(self) -> None:
        self._worker = None
        self.cancel_btn.setEnabled(False)
