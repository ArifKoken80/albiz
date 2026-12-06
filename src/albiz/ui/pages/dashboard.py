"""Dashboard page: the result of the last scan in plain language.

Top to bottom: one verdict sentence, three counters, one card per problem
(what it is, why it matters, what to do), the areas that could not be checked,
and the technical cards behind a toggle. Values that ALBIZ cannot know yet (no
scan has run) are never shown as a green "secure" state.
"""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from albiz import __version__
from albiz.application.context import AppContext
from albiz.application.coverage import CoverageReport, assess_coverage
from albiz.application.risk import assess_risk
from albiz.application.self_check import SelfCheckReport, SelfCheckTask
from albiz.application.summary import VERDICT_LABELS, summarize
from albiz.domain.enums import (
    AssessmentVerdict,
    CoverageState,
    ElevationType,
    Severity,
    SupportStatus,
)
from albiz.domain.models import ScanSession
from albiz.ui.i18n import t, tf
from albiz.ui.results import IssueCard, StatTile, VerdictBanner, is_threat, order, verdict_for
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
    role = (
        t("Domain controller")
        if h.is_domain_controller
        else t("Server")
        if h.role.value == "server"
        else t("Workstation")
    )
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
    new_scan_requested = Signal()
    finding_requested = Signal(str)

    def __init__(self, ctx: AppContext, runner: TaskRunner, parent: QWidget | None = None):
        super().__init__(t("Dashboard"), "", parent)
        self._paths = ctx.paths
        self._runner = runner
        self._worker: TaskWorker | None = None
        self._has_scan = False
        self._host_text = ""

        scroll = QScrollArea()
        scroll.setObjectName("plainScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body = QWidget()
        body.setObjectName("page")
        self.body = QVBoxLayout(body)
        self.body.setContentsMargins(0, 0, 8, 0)
        self.body.setSpacing(14)
        scroll.setWidget(body)
        self.root.addWidget(scroll, 1)

        self.host_line = QLabel()
        self.host_line.setObjectName("pageSubtitle")
        self.host_line.setWordWrap(True)
        self.body.addWidget(self.host_line)

        self.banner = VerdictBanner()
        self.banner.action.clicked.connect(self._banner_action)
        self.body.addWidget(self.banner)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tiles = {
            "threats": StatTile(t("Threats")),
            "problems": StatTile(t("Important problems")),
            "advice": StatTile(t("Recommendations")),
            "unchecked": StatTile(t("Checks not completed")),
        }
        for tile in self.tiles.values():
            tiles.addWidget(tile)
        self.body.addLayout(tiles)

        self.issues_title = QLabel(t("What was found"))
        self.issues_title.setObjectName("sectionTitle")
        self.body.addWidget(self.issues_title)
        self.issues = QVBoxLayout()
        self.issues.setSpacing(10)
        self.body.addLayout(self.issues)

        self.gaps_title = QLabel(t("What could not be checked"))
        self.gaps_title.setObjectName("sectionTitle")
        self.gaps = QLabel()
        self.gaps.setObjectName("gapText")
        self.gaps.setWordWrap(True)
        self.gaps.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(self.gaps_title)
        self.body.addWidget(self.gaps)

        self.tech_toggle = QPushButton(t("Show technical details"))
        self.tech_toggle.setObjectName("link")
        self.tech_toggle.setCheckable(True)
        self.tech_toggle.toggled.connect(self._toggle_technical)
        self.body.addWidget(self.tech_toggle, 0, Qt.AlignmentFlag.AlignLeft)
        self.technical = QWidget()
        tech = QVBoxLayout(self.technical)
        tech.setContentsMargins(0, 0, 0, 0)
        tech.setSpacing(12)
        self.body.addWidget(self.technical)
        self.technical.setVisible(False)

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
        tech.addLayout(grid)

        # --- self-check panel: exercises the background worker infrastructure
        bar = QHBoxLayout()
        self.check_btn = QPushButton(t("Run self-check"))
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
        tech.addLayout(bar)
        tech.addWidget(self.status)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels([t("Check"), t("State"), t("Detail")])
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setMinimumHeight(200)
        tech.addWidget(self.table)
        self.body.addStretch(1)

        self.check_btn.clicked.connect(self.start_self_check)
        self.cancel_btn.clicked.connect(self.cancel_self_check)
        self.apply_state(state_from_context(ctx))

    # ---------------------------------------------------------------- state

    def apply_state(self, s: DashboardState) -> None:
        self._host_text = f"{s.hostname} · {s.os_label} · {s.host_note}"
        self.host_line.setText(self._host_text)
        if not self._has_scan:
            self.banner.show_verdict(verdict_for([], None), t("Start a scan"))
            for tile in self.tiles.values():
                tile.set(None)
            self.issues_title.setVisible(False)
            self.gaps_title.setVisible(False)
            self.gaps.setVisible(False)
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

    def apply_scan(self, session: ScanSession, restored: bool = False) -> None:
        """Show the outcome of a finished (or cancelled) scan, conservatively.

        ``restored``: the session was loaded from a saved report, so say how old it is.
        """
        s = summarize(session)
        cov = assess_coverage(session)
        risk = assess_risk(session, cov)
        self._show_results(session, cov)
        c = self.cards
        when = (session.finished_at or session.created_at).astimezone().strftime("%Y-%m-%d %H:%M")
        c["last_scan"].set(when, f"{t(session.profile.kind.value)} · {t(session.state.value)}")
        note = (
            " · " + t("Saved result from {when}; run a new scan for the current state.", when=when)
            if restored
            else ""
        )
        self.host_line.setText(self._host_text + note)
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

    # -------------------------------------------------------------- results

    def _show_results(self, session: ScanSession, cov: CoverageReport) -> None:
        self._has_scan = True
        findings = order([f for r in session.results for f in r.findings])
        v = verdict_for(findings, cov)
        self.banner.show_verdict(v, t("New scan"))
        threats = [f for f in findings if is_threat(f)]
        serious = (Severity.CRITICAL, Severity.HIGH)
        important = [f for f in findings if not is_threat(f) and f.severity in serious]
        self.tiles["threats"].set(len(threats), COLORS["critical"])
        self.tiles["problems"].set(len(important), COLORS["high"])
        self.tiles["advice"].set(len(findings) - len(threats) - len(important), COLORS["medium"])
        self.tiles["unchecked"].set(len(cov.gaps), COLORS["medium"])

        while self.issues.count():
            item = self.issues.takeAt(0)
            if item is not None and (w := item.widget()) is not None:
                w.deleteLater()
        self.issues_title.setVisible(True)
        if not findings:
            none = QLabel(t("No problems were found in the checks that completed."))
            none.setObjectName("pageSubtitle")
            self.issues.addWidget(none)
        for f in findings:
            card = IssueCard(f)
            card.details_requested.connect(self.finding_requested)
            self.issues.addWidget(card)

        self.gaps_title.setVisible(bool(cov.gaps))
        self.gaps.setVisible(bool(cov.gaps))
        if cov.gaps:
            items = "".join(
                f"<li><b>{_e(tf(g.title))}</b> — {_e(tf(g.reason) or t(g.state.value))}</li>"
                for g in cov.gaps
            )
            advice = (
                t("Run ALBIZ as administrator to complete these checks.")
                if _not_elevated(session)
                else ""
            )
            lead = t("ALBIZ could not look at these areas. That does not mean they are safe.")
            self.gaps.setText(f"<p>{_e(lead)}</p><ul>{items}</ul><p>{_e(advice)}</p>")

    def _banner_action(self) -> None:
        self.new_scan_requested.emit()

    def _toggle_technical(self, on: bool) -> None:
        self.technical.setVisible(on)
        self.tech_toggle.setText(t("Hide technical details") if on else t("Show technical details"))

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


def _e(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _not_elevated(session: ScanSession) -> bool:
    return session.host.elevation is not ElevationType.FULL
