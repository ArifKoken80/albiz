"""Settings page: effective configuration and the interface language.

Other settings are edited in config/albiz.toml and validated at startup, so an
invalid value can never be applied silently. The language selector writes only
``[ui] language`` to that file and validates the result.
"""

from __future__ import annotations

from PySide6.QtWidgets import QComboBox, QFormLayout, QHBoxLayout, QLabel, QWidget

from albiz.application.context import AppContext
from albiz.infra.config import set_ui_language
from albiz.infra.errors import ConfigError
from albiz.ui.i18n import LANGUAGES, t
from albiz.ui.theme import COLORS
from albiz.ui.widgets import Card, Page


class SettingsPage(Page):
    page_id = "settings"

    def __init__(self, ctx: AppContext, parent: QWidget | None = None):
        super().__init__(
            t("Settings"),
            t(
                "Effective configuration. Edit config/albiz.toml on the ALBIZ media and "
                "restart; invalid values are rejected at startup."
            ),
            parent,
        )
        self.ctx = ctx
        exists = ctx.config_file.exists()
        self.root.addWidget(
            Card(
                t("Configuration file"),
                str(ctx.config_file),
                t("loaded") if exists else t("not present: safe defaults are in use"),
            )
        )

        lang_row = QHBoxLayout()
        lang_row.addWidget(QLabel(t("Interface language")))
        self.language = QComboBox()
        self.language.addItem(t("Automatic (Windows display language)"), "auto")
        for code, name in LANGUAGES.items():
            self.language.addItem(name, code)
        self.language.setCurrentIndex(self.language.findData(ctx.settings.ui.language))
        lang_row.addWidget(self.language)
        lang_row.addStretch(1)
        self.root.addLayout(lang_row)
        self.lang_status = QLabel("")
        self.lang_status.setWordWrap(True)
        self.root.addWidget(self.lang_status)
        self.language.currentIndexChanged.connect(self._language_changed)

        s = ctx.settings
        yes, no = t("yes"), t("no")
        form = QFormLayout()
        # (stable English key for tests and scripts, translated label, value)
        rows: list[tuple[str, str, str]] = [
            ("Report destination", t("Report destination"), str(ctx.report_dir)),
            ("Media writable", t("Media writable"), yes if ctx.paths.is_writable() else no),
            ("Max workers", t("Max workers"), str(s.scan.max_workers)),
            ("Max file size", t("Max file size"), f"{s.scan.max_file_size_mb} MB"),
            (
                "Event log window",
                t("Event log window"),
                t("{n} days", n=s.scan.event_log_days),
            ),
            (
                "Online updates",
                t("Online updates"),
                t("enabled") if s.updates.enabled else t("disabled"),
            ),
            ("Update endpoint", t("Update endpoint"), s.updates.endpoint or t("not configured")),
            ("Log level", t("Log level"), s.log_level),
            (
                "Lifecycle data reviewed",
                t("Lifecycle data reviewed"),
                ctx.lifecycle_table.reviewed_at.isoformat(),
            ),
        ]
        self.values: dict[str, str] = {}
        for key, label, value in rows:
            lbl = QLabel(value)
            lbl.setWordWrap(True)
            form.addRow(label, lbl)
            self.values[key] = value
        self.root.addLayout(form)
        self.root.addStretch(1)

    def _language_changed(self) -> None:
        code = str(self.language.currentData())
        try:
            set_ui_language(self.ctx.config_file, code)
        except (ConfigError, OSError) as exc:
            self.lang_status.setText(t("Could not save the language: {e}", e=exc))
            self.lang_status.setStyleSheet(f"color: {COLORS['critical']};")
            return
        self.lang_status.setStyleSheet("")
        self.lang_status.setText(t("Saved. Restart ALBIZ to use the new language."))
