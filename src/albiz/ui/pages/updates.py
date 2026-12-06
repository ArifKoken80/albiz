"""Update Center: active rule set, signed package import and optional online check."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QWidget,
)

from albiz.domain.models import utc_now
from albiz.ui.i18n import t
from albiz.ui.theme import COLORS
from albiz.ui.widgets import Card, Page
from albiz.updates.online import fetch_latest
from albiz.updates.package import PackageError
from albiz.updates.store import RuleStore


class UpdatesPage(Page):
    page_id = "updates"

    def __init__(
        self,
        store: RuleStore,
        endpoint: str = "",
        freshness_days: int = 14,
        parent: QWidget | None = None,
    ):
        super().__init__(
            t("Update Center"),
            t(
                "Rule packages are accepted only when signed by a key built into ALBIZ. They "
                "add to the bundled rules and are verified again every time they are loaded."
            ),
            parent,
        )
        self.store = store
        self.endpoint = endpoint
        self.freshness_days = freshness_days
        grid = QGridLayout()
        self.active = Card(t("Active rules"), "-", "")
        self.package = Card(t("Signed package"), "-", "")
        self.keys = Card(t("Trusted keys"), "-", t("Bundled in this ALBIZ build"))
        for i, c in enumerate((self.active, self.package, self.keys)):
            grid.addWidget(c, 0, i)
        self.root.addLayout(grid)

        bar = QHBoxLayout()
        self.import_btn = QPushButton(t("Import package file..."))
        self.online_btn = QPushButton(t("Check online"))
        self.online_btn.setEnabled(bool(endpoint))
        self.online_btn.setToolTip(
            endpoint or t("No update endpoint configured (updates.endpoint in albiz.toml).")
        )
        bar.addWidget(self.import_btn)
        bar.addWidget(self.online_btn)
        bar.addStretch(1)
        self.root.addLayout(bar)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.root.addWidget(self.status)
        self.root.addWidget(QLabel(t("Update log")))
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.root.addWidget(self.log, 1)

        self.import_btn.clicked.connect(self._choose_file)
        self.online_btn.clicked.connect(self.check_online)
        self.refresh()

    def refresh(self) -> None:
        active = self.store.load()
        self.active.set(
            (active.rule_set.rule_files and t("{n} rule file(s)", n=active.rule_set.rule_files))
            or "-",
            active.label,
        )
        if active.package:
            m = active.package.manifest
            color = None
            note = t("created {d}", d=f"{m.created_at:%Y-%m-%d}")
            if m.expires_at:
                note += ", " + t("expires {d}", d=f"{m.expires_at:%Y-%m-%d}")
                if m.expires_at - utc_now() < timedelta(days=3):
                    color = COLORS["medium"]
            if utc_now() - m.created_at > timedelta(days=self.freshness_days):
                note += " " + t("(older than {n} days)", n=self.freshness_days)
                color = COLORS["medium"]
            self.package.set(f"v{m.version}", note, color)
        elif active.problem:
            self.package.set(t("Rejected"), active.problem, COLORS["critical"])
        else:
            self.package.set(t("None"), t("Only bundled rules are in use."))
        try:
            n = len(self.store.anchors)
            self.keys.set(str(n), ", ".join(k[:8] for k in self.store.anchors))
        except Exception as exc:
            self.keys.set(t("Error"), str(exc), COLORS["critical"])
        logf = self.store.dir / "updates.log"
        self.log.setPlainText(logf.read_text(encoding="utf-8") if logf.is_file() else "")

    def _choose_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, t("Import ALBIZ rule package"), "", t("ALBIZ package (*.zip)")
        )
        if path:
            self.import_file(Path(path))

    def import_file(self, path: Path) -> bool:
        try:
            return self._install(path.read_bytes(), f"file:{path.name}")
        except OSError as exc:
            self._say(t("Could not read {name}: {e}", name=path.name, e=exc), bad=True)
            return False

    def check_online(self) -> bool:
        try:
            data = fetch_latest(self.endpoint)
        except (OSError, PackageError) as exc:
            self._say(t("Online check failed: {e}", e=exc), bad=True)
            return False
        return self._install(data, "online")

    def _install(self, data: bytes, source: str) -> bool:
        try:
            pkg = self.store.install(data, source)
        except PackageError as exc:
            self._say(t("Package rejected: {e}", e=exc), bad=True)
            self.refresh()
            return False
        self._say(t("Installed {label}. New scans use it.", label=pkg.label))
        self.refresh()
        return True

    def _say(self, text: str, bad: bool = False) -> None:
        self.status.setText(text)
        pal = self.status.palette()
        pal.setColor(
            self.status.foregroundRole(), QColor(COLORS["critical"] if bad else COLORS["text"])
        )
        self.status.setPalette(pal)
