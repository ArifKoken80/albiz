"""Dashboard page.

Every card states where its value comes from. Values that ALBIZ cannot know yet
(no scan has run) are shown as "No data" — never as a green "secure" state.
"""

from __future__ import annotations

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
from albiz.application.context import AppContext
from albiz.application.coverage import assess_coverage
from albiz.application.risk import assess_risk
from albiz.application.self_check import SelfCheckReport, SelfCheckTask
from albiz.application.summary import VERDICT_LABELS, summarize
from albiz.domain.enums import AssessmentVerdict, CoverageState, ElevationType, SupportStatus
from albiz.domain.models import ScanSession
from albiz.ui.i18n import t, tf
from albiz.ui.theme import COLORS
from albiz.ui.widgets import Card, Page
from albiz.ui.workers import TaskRunner, TaskWorker
from albiz.updates.store import current_rule_label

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
    host_note: str = ""
    os_note: str = ""
    os_color: str | None = None
    last_scan: str | None = None
    assessment: str | None = None
    critical: int | None = None
    high: int | None = None
    coverage_percent: float | None = None
    rule_version: str | None = None


VERDICT_COLORS = {
    AssessmentVerdict.THREAT_DETECTED: COLORS["critical"],
    AssessmentVerdict.SUSPICIOUS_INDICATORS: COLORS["high"],
    AssessmentVerdict.SCAN_INCOMPLETE: COLORS["medium"],
    AssessmentVerdict.SCAN_ERROR: COLORS["critical"],
    AssessmentVerdict.SCANNER_UNAVAILABLE: COLORS["medium"],
    AssessmentVerdict.ENGINE_OUTDATED: COLORS["medium"],
    # NO_THREAT_DETECTED is deliberately not green: absence of findings is not proof.
}

SUPPORT_COLORS = {
    SupportStatus.SUPPORTED: None,
    SupportStatus.ENDING_SOON: COLORS["medium"],
    SupportStatus.OUT_OF_SUPPORT: COLORS["critical"],
    SupportStatus.UNKNOWN: COLORS["muted"],
}


def state_from_context(ctx: AppContext) -> DashboardState:
    h = ctx.host
    lc = ctx.compatibility.lifecycle
    role = t("Domain controller") if h.is_domain_controller else t(h.role.value).capitalize()
    privilege = {
        ElevationType.FULL: t("elevated"),
        ElevationType.LIMITED: t("admin, not elevated"),
    }.get(h.elevation, t("standard user"))
    version = " ".join(p for p in (h.display_version, t("build {n}", n=h.os_build)) if p)
    return DashboardState(
        hostname=h.hostname,
        host_note=f"{role} · {h.architecture} · {privilege}",
        os_label=h.os_name,
        os_note=f"{version} · {tf(lc.explanation)}",
        os_color=SUPPORT_COLORS[lc.status],
    )


class DashboardPage(Page):
    page_id = "dashboard"

    def __init__(self, ctx: AppContext, runner: TaskRunner, parent: QWidget | None = None):
        super().__init__(
            t("Dashboard"), t("Overview of this host and the latest assessment."), parent
        )
        self._paths = ctx.paths
        self._runner = runner
        self._worker: TaskWorker | None = None

        grid = QGridLayout()
        grid.setSpacing(12)
        self.cards = {
            "host": Card(t("Host")),
            "os": Card(t("Operating system")),
            "last_scan": Card(t("Last scan")),
            "assessment": Card(t("Overall assessment")),
            "critical": Card(t("Critical findings")),
            "high": Card(t("High-risk findings")),
            "coverage": Card(t("Scan coverage")),
            "versions": Card(t("Engine / rules")),
        }
        for i, card in enumerate(self.cards.values()):
            grid.addWidget(card, i // 4, i % 4)
        self.root.addLayout(grid)

        # --- self-check panel: exercises the background worker infrastructure
        bar = QHBoxLayout()
        self.check_btn = QPushButton(t("Run self-check"))
        self.check_btn.setObjectName("primary")
        self.cancel_btn = QPushButton(t("Cancel"))
        self.cancel_btn.setEnabled(False)
        self.progress = QProgressBar()
        self.progress.setRange(0, 1000)
        self.progress.setTextVisible(False)
        self.status = QLabel(t("Self-check not run."))
        self.status.setObjectName("pageSubtitle")
        bar.addWidget(self.check_btn)
        bar.addWidget(self.cancel_btn)
        bar.addWidget(self.progress, 1)
        self.root.addLayout(bar)
        self.root.addWidget(self.status)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels([t("Check"), t("State"), t("Detail")])
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.root.addWidget(self.table, 1)

        self.check_btn.clicked.connect(self.start_self_check)
        self.cancel_btn.clicked.connect(self.cancel_self_check)
        self.apply_state(state_from_context(ctx))

    # ---------------------------------------------------------------- state

    def apply_state(self, s: DashboardState) -> None:
        c = self.cards
        c["host"].set(s.hostname, s.host_note)
        c["os"].set(s.os_label, s.os_note, s.os_color)
        c["last_scan"].set(
            s.last_scan or t("No scan yet"), "" if s.last_scan else t("Run an assessment")
        )
        c["assessment"].set(
            s.assessment or t("Not assessed"),
            "" if s.assessment else t("No scan has been performed on this host"),
            None if s.assessment else COLORS["muted"],
        )
        c["critical"].set("—" if s.critical is None else str(s.critical), t("No data"))
        c["high"].set("—" if s.high is None else str(s.high), t("No data"))
        c["coverage"].set(
            "—" if s.coverage_percent is None else f"{s.coverage_percent:.0f}%", t("No data")
        )
        c["versions"].set(
            f"ALBIZ {__version__}",
            t("Rules: {label}", label=s.rule_version or current_rule_label()),
        )

    def apply_scan(self, session: ScanSession) -> None:
        """Show the outcome of a finished (or cancelled) scan, conservatively."""
        s = summarize(session)
        cov = assess_coverage(session)
        risk = assess_risk(session, cov)
        c = self.cards
        when = (session.finished_at or session.created_at).astimezone().strftime("%Y-%m-%d %H:%M")
        c["last_scan"].set(when, f"{t(session.profile.kind.value)} · {t(session.state.value)}")
        c["assessment"].set(
            t(VERDICT_LABELS[s.verdict]),
            t(
                "Risk {score}/100 · {conf} confidence · {n} finding(s)",
                score=f"{risk.score:.0f}",
                conf=t(risk.confidence.value),
                n=s.findings,
            ),
            VERDICT_COLORS.get(s.verdict),
        )
        c["critical"].set(str(s.critical), t("From completed checks only"))
        c["high"].set(str(s.high), t("From completed checks only"))
        c["coverage"].set(
            t("{p}% weighted", p=f"{cov.percent:.0f}"),
            t("{done} / {total} checks completed", done=s.completed_checks, total=s.total_checks)
            + (" · " + t("largest gap: {title}", title=tf(cov.gaps[0].title)) if cov.gaps else ""),
            COLORS["medium"] if cov.gaps else None,
        )

    # ----------------------------------------------------------- self-check

    def start_self_check(self) -> None:
        if self._worker is not None:
            return
        self.table.setRowCount(0)
        self.progress.setValue(0)
        self.status.setText(t("Running self-check…"))
        self.check_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        w = self._runner.start(SelfCheckTask(self._paths))
        w.signals.progress.connect(self._on_progress)
        w.signals.succeeded.connect(self._on_done)
        w.signals.failed.connect(
            lambda msg: self.status.setText(t("Self-check failed: {msg}", msg=msg))
        )
        w.signals.cancelled.connect(lambda: self.status.setText(t("Self-check cancelled.")))
        w.signals.finished.connect(self._on_finished)
        self._worker = w

    def cancel_self_check(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self.cancel_btn.setEnabled(False)
            self.status.setText(t("Cancelling…"))

    def _on_progress(self, fraction: float, message: str) -> None:
        self.progress.setValue(int(fraction * 1000))
        self.status.setText(t("Checking: {m}", m=message))

    def _on_done(self, report: SelfCheckReport) -> None:
        self.table.setRowCount(len(report.checks))
        for row, chk in enumerate(report.checks):
            state = QTableWidgetItem(t(chk.state.value))
            state.setForeground(QColor(STATE_COLORS[chk.state]))
            self.table.setItem(row, 0, QTableWidgetItem(tf(chk.title)))
            self.table.setItem(row, 1, state)
            self.table.setItem(row, 2, QTableWidgetItem(chk.detail))
        self.table.resizeColumnToContents(0)
        self.table.resizeColumnToContents(1)
        incomplete = sum(c.state is not CoverageState.COMPLETED for c in report.checks)
        self.status.setText(
            t("Self-check completed: all checks passed.")
            if report.ok
            else t("Self-check completed with {n} incomplete check(s). See details.", n=incomplete)
        )

    def _on_finished(self) -> None:
        self._worker = None
        self.check_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
