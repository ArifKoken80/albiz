"""Reusable building blocks for pages."""

from __future__ import annotations

from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout, QWidget

from albiz.ui.ornament import OrnamentRule


class Card(QFrame):
    """Metric card: small caps label, value, and an honest note about its source."""

    def __init__(self, label: str, value: str = "—", note: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("card")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(4)
        self.label = QLabel(label.upper())
        self.label.setObjectName("cardLabel")
        self.value = QLabel(value)
        self.value.setObjectName("cardValue")
        self.value.setWordWrap(True)
        self.note = QLabel(note)
        self.note.setObjectName("cardNote")
        self.note.setWordWrap(True)
        for w in (self.label, self.value, self.note):
            lay.addWidget(w)

    def set(self, value: str, note: str | None = None, color: str | None = None) -> None:
        self.value.setText(value)
        self.value.setStyleSheet(f"color: {color};" if color else "")
        if note is not None:
            self.note.setText(note)


class Page(QWidget):
    """Base page with title and subtitle."""

    page_id = "page"

    def __init__(self, title: str, subtitle: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("page")
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(28, 24, 28, 24)
        self.root.setSpacing(16)
        t = QLabel(title)
        t.setObjectName("pageTitle")
        self.root.addWidget(t)
        self.rule = OrnamentRule()
        self.root.addWidget(self.rule)
        self.root.addSpacing(-10)
        self.subtitle = QLabel(subtitle)
        self.subtitle.setObjectName("pageSubtitle")
        self.subtitle.setWordWrap(True)
        self.subtitle.setVisible(bool(subtitle))
        self.root.addWidget(self.subtitle)
