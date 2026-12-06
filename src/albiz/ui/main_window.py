"""Main window: sidebar navigation + stacked pages."""

from __future__ import annotations

from collections.abc import Mapping

from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from albiz import PRODUCT_NAME, TAGLINE, __version__
from albiz.application.context import AppContext
from albiz.application.orchestrator import ModuleFactory
from albiz.application.registry import default_module_registry
from albiz.domain.enums import PrivilegeLevel
from albiz.domain.models import ScanSession
from albiz.remediation.engine import RemediationEngine, is_elevated
from albiz.remediation.ops import SystemOps, WindowsSystemOps
from albiz.reporting.writer import load_latest_session
from albiz.ui.i18n import t
from albiz.ui.logo import app_icon, mark_pixmap
from albiz.ui.ornament import OrnamentSidebar
from albiz.ui.pages.dashboard import DashboardPage
from albiz.ui.pages.findings import FindingsPage
from albiz.ui.pages.new_scan import NewScanPage
from albiz.ui.pages.placeholder import PlaceholderPage
from albiz.ui.pages.remediation import RemediationPage
from albiz.ui.pages.reports import ReportsPage
from albiz.ui.pages.risk import RiskPage
from albiz.ui.pages.scan_progress import ScanProgressPage
from albiz.ui.pages.settings_page import SettingsPage
from albiz.ui.pages.updates import UpdatesPage
from albiz.ui.widgets import Page
from albiz.ui.workers import TaskRunner
from albiz.updates.store import RuleStore

# (page_id, nav label, purpose, planned phase)
PLANNED_PAGES: tuple[tuple[str, str, str, int], ...] = ()


class MainWindow(QMainWindow):
    def __init__(
        self,
        ctx: AppContext,
        runner: TaskRunner,
        registry: Mapping[str, ModuleFactory] | None = None,
        auto_report: bool = True,
        remediation_ops: SystemOps | None = None,
    ) -> None:
        super().__init__()
        self.runner = runner
        self._rights = (
            t("Elevated")
            if ctx.host.privilege is PrivilegeLevel.ADMINISTRATOR
            else t("Not elevated")
        )
        self.setWindowTitle(f"{PRODUCT_NAME} — " + t("Portable Endpoint Security"))
        self.auto_report = auto_report
        self.setWindowIcon(app_icon())
        self.resize(1280, 800)
        self.setMinimumSize(1000, 640)

        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.stack = QStackedWidget()
        self.pages: dict[str, Page] = {}

        layout.addWidget(self._build_sidebar())
        layout.addWidget(self.stack, 1)
        self.setCentralWidget(central)

        self.dashboard = DashboardPage(ctx, runner)
        self.new_scan = NewScanPage(ctx)
        self.progress = ScanProgressPage(
            runner, default_module_registry(ctx.settings) if registry is None else registry
        )
        self.add_page(t("Dashboard"), self.dashboard)
        self.add_page(t("New Scan"), self.new_scan)
        self.findings = FindingsPage()
        self.risk = RiskPage()
        self.reports = ReportsPage(ctx.report_dir)
        self.remediation = RemediationPage(
            RemediationEngine(
                remediation_ops or WindowsSystemOps(),
                ctx.paths.remediation,
                is_elevated(ctx.host),
            )
        )
        self.add_page(t("Scan Progress"), self.progress)
        self.add_page(t("Security Findings"), self.findings)
        self.add_page(t("Risk Overview"), self.risk)
        self.add_page(t("Reports & History"), self.reports)
        self.add_page(t("Remediation Center"), self.remediation)
        self.updates = UpdatesPage(
            RuleStore(ctx.paths.rules),
            ctx.settings.updates.endpoint if ctx.settings.updates.enabled else "",
            ctx.settings.updates.freshness_warning_days,
        )
        self.add_page(t("Update Center"), self.updates)
        for page_id, label, purpose, phase in PLANNED_PAGES:
            self.add_page(label, PlaceholderPage(page_id, label, purpose, phase))
        self.add_page(t("Settings"), SettingsPage(ctx))
        self.add_page(t("About ALBIZ"), _about_page())

        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav.setCurrentRow(0)
        self.new_scan.session_authorized.connect(self.start_scan)
        self.progress.scan_finished.connect(self._on_scan_finished)
        self.dashboard.new_scan_requested.connect(lambda: self.show_page("new_scan"))
        self.dashboard.finding_requested.connect(self._open_finding)
        self._set_status(t("No scan active"))
        self._restore_last_scan(ctx)

    def _restore_last_scan(self, ctx: AppContext) -> None:
        """Show the newest saved result again, so a restart does not hide it."""
        session = load_latest_session(ctx.report_dir)
        if session is None or session.host.hostname != ctx.host.hostname:
            return  # a report copied from another computer must not look like this one's
        self.dashboard.apply_scan(session, restored=True)
        self.findings.apply_scan(session)
        self.risk.apply_scan(session)
        self.remediation.apply_scan(session)
        self._set_status(t("Showing the last saved scan {id}", id=session.session_id[:8]))

    def _open_finding(self, finding_id: str) -> None:
        self.findings.select(finding_id)
        self.show_page("findings")

    def _set_status(self, text: str) -> None:
        self.statusBar().showMessage(
            f"{PRODUCT_NAME} {__version__} · " + t("Read-only") + f" · {self._rights} · {text}"
        )

    def start_scan(self, session: ScanSession) -> None:
        if self.progress.running:
            self.new_scan.result.setText(t("A scan is already running; wait for it or cancel it."))
            return
        self.progress.start(session)
        self.show_page("progress")
        self._set_status(t("Scan {id} running", id=session.session_id[:8]))

    def _on_scan_finished(self, session: ScanSession) -> None:
        self.dashboard.apply_scan(session)
        self.findings.apply_scan(session)
        self.risk.apply_scan(session)
        self.remediation.apply_scan(session)
        # the report goes to the ALBIZ media (never the host); failure is shown, not fatal
        bundle = self.reports.save(session) if self.auto_report else None
        saved = " · " + t("report {name}", name=bundle.folder.name) if bundle else ""
        self._set_status(
            t("Last scan {id}: {state}", id=session.session_id[:8], state=t(session.state.value))
            + saved
        )
        self.show_page("dashboard")  # the result, in plain language, comes first

    def _build_sidebar(self) -> QWidget:
        side = OrnamentSidebar()
        side.setFixedWidth(236)
        v = QVBoxLayout(side)
        v.setContentsMargins(14, 22, 14, 70)
        v.setSpacing(6)
        logo = QLabel()
        logo.setPixmap(mark_pixmap(48))
        brand = QLabel(PRODUCT_NAME)
        brand.setObjectName("brand")
        tag = QLabel(t(TAGLINE))
        tag.setObjectName("tagline")
        head = QHBoxLayout()
        head.addWidget(logo)
        titles = QVBoxLayout()
        titles.setSpacing(0)
        titles.addWidget(brand)
        titles.addWidget(tag)
        head.addSpacing(4)
        head.addLayout(titles, 1)
        v.addLayout(head)
        v.addSpacing(22)
        v.addWidget(self.nav, 1)
        return side

    def add_page(self, label: str, page: Page) -> None:
        self.pages[page.page_id] = page
        self.stack.addWidget(page)
        item = QListWidgetItem(label)
        item.setData(Qt.ItemDataRole.UserRole, page.page_id)
        self.nav.addItem(item)

    def show_page(self, page_id: str) -> None:
        for row in range(self.nav.count()):
            if self.nav.item(row).data(Qt.ItemDataRole.UserRole) == page_id:
                self.nav.setCurrentRow(row)
                return
        raise KeyError(page_id)

    def closeEvent(self, event: QCloseEvent) -> None:
        # Cancel running work cooperatively before closing; never kill threads.
        self.runner.shutdown(timeout_ms=5000)
        super().closeEvent(event)


def _about_page() -> Page:
    page = Page(
        t("About ALBIZ"),
        f"{PRODUCT_NAME} {__version__} — "
        + t(
            "Portable Endpoint Security & Threat Assessment Platform.\nDefensive use only, "
            "on systems you are authorized to assess. ALBIZ never claims a host is "
            "completely clean; results always state their coverage and confidence.\n"
            "Status: preview release, not production-ready."
        ),
    )
    page.page_id = "about"
    page.root.addStretch(1)
    return page
