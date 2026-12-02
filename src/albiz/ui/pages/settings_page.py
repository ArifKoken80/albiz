"""Settings page (read-only view in Phase 3).

Settings are edited in config/albiz.toml and validated at startup, so an
invalid value can never be applied silently. An editor arrives later.
"""

from __future__ import annotations

from PySide6.QtWidgets import QFormLayout, QLabel, QWidget

from albiz.application.context import AppContext
from albiz.ui.widgets import Card, Page


class SettingsPage(Page):
    page_id = "settings"

    def __init__(self, ctx: AppContext, parent: QWidget | None = None):
        super().__init__(
            "Settings",
            "Effective configuration. Edit config/albiz.toml on the ALBIZ media and restart; "
            "invalid values are rejected at startup.",
            parent,
        )
        exists = ctx.config_file.exists()
        self.root.addWidget(
            Card(
                "Configuration file",
                str(ctx.config_file),
                "loaded" if exists else "not present: safe defaults are in use",
            )
        )
        s = ctx.settings
        form = QFormLayout()
        rows: list[tuple[str, str]] = [
            ("Report destination", str(ctx.report_dir)),
            ("Media writable", "yes" if ctx.paths.is_writable() else "no"),
            ("Max workers", str(s.scan.max_workers)),
            ("CPU limit", f"{s.scan.cpu_limit_percent}%"),
            ("Max file size", f"{s.scan.max_file_size_mb} MB"),
            (
                "Archive depth / total",
                f"{s.scan.max_archive_depth} / {s.scan.max_archive_total_mb} MB",
            ),
            ("Process timeout", f"{s.scan.process_timeout_s} s"),
            ("Event log window", f"{s.scan.event_log_days} days"),
            ("Mask usernames in reports", "yes" if s.reports.mask_usernames else "no"),
            ("Report formats", ", ".join(s.reports.formats)),
            ("Online updates", "enabled" if s.updates.enabled else "disabled"),
            ("Update endpoint", s.updates.endpoint or "not configured"),
            ("Log level", s.log_level),
            ("Lifecycle data reviewed", ctx.lifecycle_table.reviewed_at.isoformat()),
        ]
        self.values: dict[str, str] = {}
        for label, value in rows:
            lbl = QLabel(value)
            lbl.setWordWrap(True)
            form.addRow(label, lbl)
            self.values[label] = value
        self.root.addLayout(form)
        self.root.addStretch(1)
