"""Security Findings page: every finding of the last scan, with its details.

Details are rendered as escaped rich text in a QTextBrowser (no scripts, links
are not followed), because finding content can contain attacker-chosen strings.
"""

from __future__ import annotations

import json
from html import escape

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QWidget,
)

from albiz.domain.enums import Severity
from albiz.domain.models import Evidence, Finding, ScanSession
from albiz.ui.i18n import t, tf
from albiz.ui.theme import COLORS
from albiz.ui.widgets import Page

SEV_COLOR = {
    Severity.CRITICAL: COLORS["critical"],
    Severity.HIGH: COLORS["high"],
    Severity.MEDIUM: COLORS["medium"],
    Severity.LOW: COLORS["low"],
    Severity.INFORMATIONAL: COLORS["muted"],
}
ORDER = list(Severity)


def finding_html(f: Finding, module_id: str, evidence: list[Evidence]) -> str:
    def e(v: object) -> str:
        return escape("" if v is None else str(v))

    parts = [
        f"<h3>{e(tf(f.title))}</h3>",
        f"<p><b>{e(t(f.severity.value))}</b> {e(t('severity'))} · "
        f"<b>{e(t(f.confidence.value))}</b> {e(t('confidence'))}"
        f" · {e(t(f.kind.value))} · {e(f.category)} · {e(t('module'))} {e(module_id)}</p>",
        f"<p><b>{e(t('Resource:'))}</b> {e(f.affected_resource)}</p>",
        f"<p>{e(tf(f.description))}</p>",
        f"<p><b>{e(t('Why it matters:'))}</b> {e(tf(f.explanation))}</p>",
        f"<p><b>{e(t('Recommended action:'))}</b> {e(tf(f.recommended_action))}</p>",
        f"<p><b>{e(t('First seen:'))}</b> {e(f.first_seen.isoformat())} · "
        f"<b>{e(t('Status:'))}</b> {e(t(f.status.value))}</p>",
        f"<h4>{e(t('Evidence'))}</h4>",
    ]
    if not evidence:
        parts.append(f"<p>{e(t('No evidence attached.'))}</p>")
    for ev in evidence:
        data = json.dumps(ev.data, indent=1, ensure_ascii=False)[:3000]
        parts.append(
            f"<p><b>{e(ev.source)}</b> — {e(ev.description)}"
            f"{'<br>SHA-256 ' + e(ev.sha256) if ev.sha256 else ''}</p>"
            f"<pre>{e(data)}</pre>"
        )
    return "".join(parts)


class FindingsPage(Page):
    page_id = "findings"

    def __init__(self, parent: QWidget | None = None):
        super().__init__(
            t("Security Findings"),
            t(
                "Findings of the last scan. Severity and confidence are separate: a "
                "high-severity finding can still be uncertain."
            ),
            parent,
        )
        bar = QHBoxLayout()
        bar.addWidget(QLabel(t("Minimum severity")))
        self.filter = QComboBox()
        for s in ORDER[::-1]:
            self.filter.addItem(t(s.value), s)
        self.filter.setCurrentIndex(0)  # informational = show all
        self.filter.currentIndexChanged.connect(self._fill)
        bar.addWidget(self.filter)
        bar.addStretch(1)
        self.count = QLabel(t("No scan yet."))
        bar.addWidget(self.count)
        self.root.addLayout(bar)

        split = QSplitter(Qt.Orientation.Vertical)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            [t("Severity"), t("Confidence"), t("Kind"), t("Finding"), t("Resource")]
        )
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._show_selected)
        self.details = QTextBrowser()
        self.details.setOpenLinks(False)
        self.details.setOpenExternalLinks(False)
        self.details.setPlaceholderText(t("Select a finding to see its evidence and explanation."))
        split.addWidget(self.table)
        split.addWidget(self.details)
        split.setSizes([300, 300])
        self.root.addWidget(split, 1)
        self._rows: list[tuple[Finding, str, list[Evidence]]] = []
        self._all: list[tuple[Finding, str, list[Evidence]]] = []

    def apply_scan(self, session: ScanSession) -> None:
        ev = {e.evidence_id: e for r in session.results for e in r.evidence}
        self._all = sorted(
            (
                (f, r.module_id, [ev[i] for i in f.evidence_ids if i in ev])
                for r in session.results
                for f in r.findings
            ),
            key=lambda row: (ORDER.index(row[0].severity), row[0].category),
        )
        self._fill()

    def select(self, finding_id: str) -> None:
        """Show every finding and select the one with this id."""
        self.filter.setCurrentIndex(self.filter.findData(Severity.INFORMATIONAL))
        self._fill()
        for row, (f, _mid, _ev) in enumerate(self._rows):
            if f.finding_id == finding_id:
                self.table.selectRow(row)
                return

    def _fill(self) -> None:
        minimum = self.filter.currentData() or Severity.INFORMATIONAL
        limit = ORDER.index(minimum)
        self._rows = [row for row in self._all if ORDER.index(row[0].severity) <= limit]
        self.table.setRowCount(len(self._rows))
        for row, (f, _mid, _ev) in enumerate(self._rows):
            sev = QTableWidgetItem(t(f.severity.value))
            sev.setForeground(QColor(SEV_COLOR[f.severity]))
            for col, item in enumerate(
                (
                    sev,
                    QTableWidgetItem(t(f.confidence.value)),
                    QTableWidgetItem(t(f.kind.value)),
                    QTableWidgetItem(tf(f.title)),
                    QTableWidgetItem(f.affected_resource),
                )
            ):
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.count.setText(
            t("{shown} of {total} finding(s) shown", shown=len(self._rows), total=len(self._all))
        )
        self.details.clear()
        if self._rows:
            self.table.selectRow(0)

    def _show_selected(self) -> None:
        rows = {i.row() for i in self.table.selectedItems()}
        if rows:
            f, mid, ev = self._rows[min(rows)]
            self.details.setHtml(finding_html(f, mid, ev))
