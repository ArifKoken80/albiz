"""Remediation Center: preview, explicitly approve, apply and roll back fixes."""

from __future__ import annotations

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from albiz.domain.models import ApprovalRecord, ScanSession
from albiz.remediation.engine import Plan, RemediationEngine, RemediationError
from albiz.ui.i18n import t
from albiz.ui.theme import COLORS
from albiz.ui.widgets import Page


def _table(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    t.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    return t


class RemediationPage(Page):
    page_id = "remediation"

    def __init__(
        self, engine: RemediationEngine, confirm: bool = True, parent: QWidget | None = None
    ):
        super().__init__(
            t("Remediation Center"),
            t(
                "Fixes ALBIZ can apply for findings of the last scan. Nothing changes until you "
                "review the exact changes and approve one action. A backup is taken first and "
                "every action can be rolled back."
            ),
            parent,
        )
        self.engine = engine
        self._confirm = confirm  # extra dialog; disabled in tests
        self._plans: list[Plan] = []
        if not engine.elevated:
            note = QLabel(
                t(
                    "ALBIZ is not running as administrator: fixes can be previewed but not "
                    "applied or rolled back."
                )
            )
            note.setWordWrap(True)
            self.root.addWidget(note)

        split = QSplitter()
        self.table = _table([t("Fix"), t("Changes"), t("State")])
        self.preview = QPlainTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setPlaceholderText(t("Run a scan, then select a proposed fix."))
        split.addWidget(self.table)
        split.addWidget(self.preview)
        split.setSizes([350, 450])
        self.root.addWidget(split, 2)

        bar = QHBoxLayout()
        self.operator = QLineEdit()
        self.operator.setPlaceholderText(t("Your name (recorded in the audit log)"))
        self.reviewed = QCheckBox(t("I reviewed the exact changes and consequences"))
        self.apply_btn = QPushButton(t("Apply selected fix"))
        self.apply_btn.setEnabled(False)
        for w in (self.operator, self.reviewed, self.apply_btn):
            bar.addWidget(w)
        self.root.addLayout(bar)

        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.root.addWidget(self.status)

        self.root.addWidget(QLabel(t("Applied actions (backups on this ALBIZ media)")))
        self.done = _table([t("Fix"), t("Operator"), t("Action id"), t("Rolled back")])
        self.root.addWidget(self.done, 1)
        self.rollback_btn = QPushButton(t("Roll back selected action"))
        self.root.addWidget(self.rollback_btn)

        self.table.itemSelectionChanged.connect(self._show)
        self.operator.textChanged.connect(self._update_button)
        self.reviewed.toggled.connect(self._update_button)
        self.apply_btn.clicked.connect(self.apply_selected)
        self.rollback_btn.clicked.connect(self.rollback_selected)
        self.rollback_btn.setEnabled(engine.elevated)
        self.refresh_history()

    # -------------------------------------------------------------- state

    def apply_scan(self, session: ScanSession) -> None:
        try:
            self._plans = self.engine.propose(session)
        except Exception as exc:
            self._plans = []
            self._say(t("Could not read the current settings: {e}", e=exc), bad=True)
        self.table.setRowCount(len(self._plans))
        for row, p in enumerate(self._plans):
            state = t(p.action.state.value) if p.needed else t("already set")
            for col, text in enumerate((p.fix.title, str(len(p.changes)), state)):
                self.table.setItem(row, col, QTableWidgetItem(text))
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        if not self._plans:
            self.preview.setPlainText(t("No fix in the ALBIZ catalogue applies to this scan."))
        else:
            self.table.selectRow(0)

    def selected_plan(self) -> Plan | None:
        rows = {i.row() for i in self.table.selectedItems()}
        return self._plans[min(rows)] if rows else None

    def _show(self) -> None:
        p = self.selected_plan()
        self.reviewed.setChecked(False)  # approval is per action
        self.preview.setPlainText(p.preview() if p else "")
        self._update_button()

    def _update_button(self) -> None:
        p = self.selected_plan()
        self.apply_btn.setEnabled(
            self.engine.elevated
            and p is not None
            and p.needed
            and p.action.state.value == "proposed"
            and self.reviewed.isChecked()
            and bool(self.operator.text().strip())
        )

    # ------------------------------------------------------------ actions

    def apply_selected(self) -> None:
        p = self.selected_plan()
        if p is None or not self.apply_btn.isEnabled():
            return
        if self._confirm:
            answer = QMessageBox.question(
                self, t("Apply fix?"), p.preview() + "\n\n" + t("Apply this change now?")
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        approval = ApprovalRecord(
            action_id=p.action.action_id, operator=self.operator.text().strip(), approved=True
        )
        try:
            action = self.engine.execute(p, approval)
            msg = f"{p.fix.title}: {t(action.state.value)}."
            if p.fix.reboot_required:
                msg += " " + t("Restart the computer for it to take effect.")
            self._say(msg)
        except RemediationError as exc:
            self._say(str(exc), bad=True)
        row = self._plans.index(p)
        self.table.setItem(row, 2, QTableWidgetItem(t(p.action.state.value)))
        self.reviewed.setChecked(False)
        self._update_button()
        self.refresh_history()

    def refresh_history(self) -> None:
        self._history = self.engine.history()
        self.done.setRowCount(len(self._history))
        for row, h in enumerate(self._history):
            cells = (
                h["title"],
                h["operator"],
                h["action_id"],
                t("yes") if h["rolled_back"] else "",
            )
            for col, text in enumerate(cells):
                self.done.setItem(row, col, QTableWidgetItem(str(text)))
        self.done.resizeColumnsToContents()

    def rollback_selected(self) -> None:
        rows = {i.row() for i in self.done.selectedItems()}
        operator = self.operator.text().strip()
        if not rows or not operator:
            self._say(t("Select an applied action and enter your name first."), bad=True)
            return
        h = self._history[min(rows)]
        if self._confirm:
            answer = QMessageBox.question(
                self, t("Roll back?"), t("Restore the previous values for:") + f"\n{h['title']}?"
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        try:
            restored = self.engine.rollback(h["action_id"], operator)
            self._say(t("Rolled back:") + " " + "; ".join(restored))
        except RemediationError as exc:
            self._say(str(exc), bad=True)
        self.refresh_history()

    def _say(self, text: str, bad: bool = False) -> None:
        self.status.setText(text)
        pal = self.status.palette()
        pal.setColor(
            self.status.foregroundRole(), QColor(COLORS["critical"] if bad else COLORS["text"])
        )
        self.status.setPalette(pal)
