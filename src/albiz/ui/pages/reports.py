"""Reports & History page: saved assessments on this ALBIZ media."""

from __future__ import annotations

import logging
from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from albiz.domain.models import ScanSession
from albiz.reporting.compare import compare, load_report, render_text
from albiz.reporting.history import HistoryEntry, ScanHistory
from albiz.reporting.writer import ReportBundle, verify_bundle, write_bundle
from albiz.ui.i18n import t
from albiz.ui.theme import COLORS
from albiz.ui.widgets import Page

log = logging.getLogger("albiz.ui.reports")


class ReportsPage(Page):
    page_id = "reports"

    def __init__(self, reports_dir: Path, parent: QWidget | None = None):
        super().__init__(
            t("Reports & History"),
            t(
                "Reports are saved on the ALBIZ media in {dir}. Each has JSON, HTML and PDF "
                "versions and a SHA256SUMS integrity file.",
                dir=reports_dir,
            ),
            parent,
        )
        self.reports_dir = reports_dir
        self.history = ScanHistory(reports_dir)
        bar = QHBoxLayout()
        self.open_html = QPushButton(t("Open HTML report"))
        self.open_folder = QPushButton(t("Open folder"))
        self.verify = QPushButton(t("Verify integrity"))
        self.compare_btn = QPushButton(t("Compare selected"))
        self.compare_btn.setToolTip(t("Select two reports (Ctrl+click) to see what changed."))
        self.refresh_btn = QPushButton(t("Rebuild index"))
        for b in (
            self.open_html,
            self.open_folder,
            self.verify,
            self.compare_btn,
            self.refresh_btn,
        ):
            bar.addWidget(b)
        bar.addStretch(1)
        self.root.addLayout(bar)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.root.addWidget(self.status)
        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(
            [
                t("Date"),
                t("Host"),
                t("Profile"),
                t("State"),
                t("Verdict"),
                t("Risk"),
                t("Coverage"),
                t("Findings"),
            ]
        )
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.root.addWidget(self.table, 1)
        self.comparison = QPlainTextEdit()
        self.comparison.setReadOnly(True)
        self.comparison.setStyleSheet('font-family: "Cascadia Mono", Consolas, monospace;')
        self.comparison.setVisible(False)
        self.root.addWidget(self.comparison, 1)
        self._entries: list[HistoryEntry] = []
        self.open_html.clicked.connect(lambda: self._open("report.html"))
        self.open_folder.clicked.connect(lambda: self._open(""))
        self.verify.clicked.connect(self.verify_selected)
        self.refresh_btn.clicked.connect(self.rebuild)
        self.compare_btn.clicked.connect(self.compare_selected)
        self.refresh()

    # ------------------------------------------------------------- data

    def save(self, session: ScanSession) -> ReportBundle | None:
        try:
            bundle = write_bundle(session, self.reports_dir)
            self.history.record(bundle.data, bundle.folder)
        except OSError as exc:
            log.warning("report not saved: %s", exc)
            self._say(
                t("Report could not be saved (is the media read-only?): {e}", e=exc), bad=True
            )
            return None
        note = f" ({'; '.join(bundle.notes)})" if bundle.notes else ""
        self._say(t("Report saved: {name}", name=bundle.folder.name) + note)
        self.refresh()
        return bundle

    def refresh(self) -> None:
        try:
            self._entries = self.history.list()
        except Exception as exc:  # corrupted index: rebuildable, never fatal
            log.warning("history unavailable: %s", exc)
            self._entries = []
        self.table.setRowCount(len(self._entries))
        for row, h in enumerate(self._entries):
            for col, text in enumerate(
                (
                    h.created_at[:19].replace("T", " "),
                    h.hostname,
                    t(h.profile),
                    t(h.state),
                    t(h.verdict),
                    f"{h.risk_score:.0f}",
                    f"{h.coverage:.0f}%",
                    str(h.findings),
                )
            ):
                self.table.setItem(row, col, QTableWidgetItem(text))
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        if self._entries:
            self.table.selectRow(0)

    def rebuild(self) -> None:
        if self.history.path.is_file():
            self.history.path.unlink()
        n = self.history.rebuild()
        self._say(t("Index rebuilt from {n} report folder(s).", n=n))
        self.refresh()

    def selected_folder(self) -> Path | None:
        rows = {i.row() for i in self.table.selectedItems()}
        if not rows:
            return None
        return self.reports_dir / self._entries[min(rows)].report_dir

    def selected_folders(self) -> list[Path]:
        rows = sorted({i.row() for i in self.table.selectedItems()})
        return [self.reports_dir / self._entries[r].report_dir for r in rows]

    def compare_selected(self) -> str | None:
        folders = self.selected_folders()
        if len(folders) != 2:
            self._say(t("Select exactly two reports to compare (Ctrl+click)."), bad=True)
            return None
        try:
            text = render_text(compare(load_report(folders[0]), load_report(folders[1])))
        except (OSError, ValueError, KeyError) as exc:
            self._say(t("Cannot compare: {e}", e=exc), bad=True)
            return None
        self.comparison.setPlainText(text)
        self.comparison.setVisible(True)
        self._say(t("Comparison below. 'Not re-checked' findings are not evidence of a fix."))
        return text

    def verify_selected(self) -> dict[str, str] | None:
        folder = self.selected_folder()
        if folder is None:
            self._say(t("Select a report first."), bad=True)
            return None
        try:
            result = verify_bundle(folder)
        except FileNotFoundError as exc:
            self._say(str(exc), bad=True)
            return None
        bad = {n: s for n, s in result.items() if s != "ok"}
        if bad:
            self._say(
                t("Integrity FAILED:") + " " + ", ".join(f"{n} {t(s)}" for n, s in bad.items()),
                bad=True,
            )
        else:
            self._say(
                t(
                    "Integrity OK: {n} file(s) match SHA256SUMS. (Hashes detect changes but "
                    "are not a signature.)",
                    n=len(result),
                )
            )
        return result

    def _open(self, name: str) -> None:
        folder = self.selected_folder()
        if folder is None:
            self._say(t("Select a report first."), bad=True)
            return
        target = folder / name if name else folder
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))

    def _say(self, text: str, bad: bool = False) -> None:
        self.status.setText(text)
        pal = self.status.palette()
        pal.setColor(
            self.status.foregroundRole(), QColor(COLORS["critical"] if bad else COLORS["text"])
        )
        self.status.setPalette(pal)
