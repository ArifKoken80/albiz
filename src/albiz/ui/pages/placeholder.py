"""Honest placeholder for pages whose functionality is not built yet."""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

from albiz.ui.widgets import Card, Page


class PlaceholderPage(Page):
    def __init__(
        self, page_id: str, title: str, purpose: str, phase: int, parent: QWidget | None = None
    ):
        super().__init__(title, purpose, parent)
        self.page_id = page_id
        self.root.addWidget(
            Card("Status", "Not implemented yet", f"Planned for Phase {phase}. No data is shown.")
        )
        self.root.addStretch(1)
