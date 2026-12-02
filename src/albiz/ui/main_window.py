"""Main window: sidebar navigation + stacked pages."""

from __future__ import annotations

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
from albiz.domain.enums import PrivilegeLevel
from albiz.ui.logo import app_icon, shield_pixmap
from albiz.ui.pages.dashboard import DashboardPage
from albiz.ui.pages.new_scan import NewScanPage
from albiz.ui.pages.placeholder import PlaceholderPage
from albiz.ui.pages.settings_page import SettingsPage
from albiz.ui.widgets import Page
from albiz.ui.workers import TaskRunner

# (page_id, nav label, purpose, planned phase)
PLANNED_PAGES: tuple[tuple[str, str, str, int], ...] = (
    ("progress", "Scan Progress", "Live module progress with cancellation.", 4),
    ("findings", "Security Findings", "All findings with severity and confidence.", 9),
    ("finding_details", "Finding Details", "Evidence, explanation and provenance.", 9),
    ("risk", "Risk Overview", "Explainable risk score and contributing factors.", 9),
    ("remediation", "Remediation Center", "Review and approve corrective actions.", 11),
    ("history", "Scan History", "Previous assessments on this media.", 10),
    ("reports", "Reports", "JSON, HTML and PDF reports with integrity hashes.", 10),
    ("updates", "Update Center", "Signed rule and intelligence packages.", 12),
)


class MainWindow(QMainWindow):
    def __init__(self, ctx: AppContext, runner: TaskRunner) -> None:
        super().__init__()
        self.runner = runner
        self.setWindowTitle(f"{PRODUCT_NAME} — Portable Endpoint Security")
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

        self.add_page("Dashboard", DashboardPage(ctx, runner))
        self.add_page("New Scan", NewScanPage(ctx))
        for page_id, label, purpose, phase in PLANNED_PAGES:
            self.add_page(label, PlaceholderPage(page_id, label, purpose, phase))
        self.add_page("Settings", SettingsPage(ctx))
        self.add_page("About ALBIZ", _about_page())

        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav.setCurrentRow(0)
        rights = (
            "Elevated" if ctx.host.privilege is PrivilegeLevel.ADMINISTRATOR else "Not elevated"
        )
        self.statusBar().showMessage(
            f"{PRODUCT_NAME} {__version__} · Read-only · {rights} · No scan active"
        )

    def _build_sidebar(self) -> QWidget:
        side = QWidget()
        side.setObjectName("sidebar")
        side.setFixedWidth(230)
        v = QVBoxLayout(side)
        v.setContentsMargins(14, 20, 14, 14)
        v.setSpacing(6)
        logo = QLabel()
        logo.setPixmap(shield_pixmap(44))
        brand = QLabel(PRODUCT_NAME)
        brand.setObjectName("brand")
        tag = QLabel(TAGLINE)
        tag.setObjectName("tagline")
        head = QHBoxLayout()
        head.addWidget(logo)
        titles = QVBoxLayout()
        titles.setSpacing(0)
        titles.addWidget(brand)
        titles.addWidget(tag)
        head.addLayout(titles, 1)
        v.addLayout(head)
        v.addSpacing(16)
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
        "About ALBIZ",
        f"{PRODUCT_NAME} {__version__} — Portable Endpoint Security & Threat Assessment "
        "Platform.\nDefensive use only, on systems you are authorized to assess. "
        "ALBIZ never claims a host is completely clean; results always state their "
        "coverage and confidence.\nStatus: early development — not production-ready.",
    )
    page.page_id = "about"
    page.root.addStretch(1)
    return page
