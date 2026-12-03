"""Risk Overview page: score, factors and coverage gaps of the last scan."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QGridLayout,
    QHeaderView,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from albiz.application.coverage import assess_coverage
from albiz.application.risk import assess_risk
from albiz.application.summary import VERDICT_LABELS
from albiz.domain.models import ScanSession
from albiz.ui.theme import COLORS
from albiz.ui.widgets import Card, Page


def _table(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    return t


class RiskPage(Page):
    page_id = "risk"

    def __init__(self, parent: QWidget | None = None):
        super().__init__(
            "Risk Overview",
            "Relative risk (0-100) of the last scan, how it was calculated and "
            "what could not be checked. It is not a probability of infection.",
            parent,
        )
        grid = QGridLayout()
        self.score = Card("Relative risk", "—", "No scan yet")
        self.confidence = Card("Confidence", "—", "Follows weighted coverage")
        self.coverage = Card("Weighted coverage", "—", "")
        for i, c in enumerate((self.score, self.confidence, self.coverage)):
            grid.addWidget(c, 0, i)
        self.root.addLayout(grid)
        self.explanation = QLabel("")
        self.explanation.setWordWrap(True)
        self.root.addWidget(self.explanation)
        self.root.addWidget(QLabel("Contributing factors"))
        self.factors = _table(["Factor", "Contribution", "Findings", "Explanation"])
        self.root.addWidget(self.factors, 1)
        self.root.addWidget(QLabel("Coverage gaps (largest first)"))
        self.gaps = _table(["Module", "Check", "State", "Lost", "Reason"])
        self.root.addWidget(self.gaps, 1)

    def apply_scan(self, session: ScanSession) -> None:
        cov = assess_coverage(session)
        risk = assess_risk(session, cov)
        color = (
            COLORS["critical"]
            if risk.score >= 70
            else COLORS["high"]
            if risk.score >= 40
            else COLORS["medium"]
            if risk.score >= 15
            else None
        )
        self.score.set(f"{risk.score:.0f} / 100", VERDICT_LABELS[risk.verdict], color)
        self.confidence.set(risk.confidence.value, "Follows weighted coverage")
        self.coverage.set(
            f"{cov.percent:.0f}%",
            f"{len(cov.gaps)} incomplete check(s)",
            COLORS["medium"] if cov.gaps else None,
        )
        self.explanation.setText(risk.explanation)
        self.factors.setRowCount(len(risk.factors))
        for row, f in enumerate(risk.factors):
            for col, text in enumerate(
                (f.name, f"+{f.contribution:.1f}", str(len(f.finding_ids)), f.explanation)
            ):
                self.factors.setItem(row, col, QTableWidgetItem(text))
        self.gaps.setRowCount(len(cov.gaps))
        for row, g in enumerate(cov.gaps):
            module, _, _ = g.check_id.partition(".")
            for col, text in enumerate(
                (module, g.title, g.state.value, f"{g.lost_weight:.1f}%", g.reason)
            ):
                self.gaps.setItem(row, col, QTableWidgetItem(text))
        for t, stretch in ((self.factors, 3), (self.gaps, 4)):
            t.resizeColumnsToContents()
            t.horizontalHeader().setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
