"""New Scan wizard: plan, explain permissions and impact, then require explicit authorization.

Workflow step 2 (User Authorization). Nothing is executed here; authorizing
produces an immutable ``ScanSession`` that the orchestrator (Phase 4+) will run.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QRadioButton,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from albiz import __version__
from albiz.application.catalog import MODULES, MODULES_BY_ID, AdminNeed, Impact, profile_modules
from albiz.application.context import AppContext
from albiz.domain.enums import PrivilegeLevel, ScanMode, ScanProfileKind, TargetRole
from albiz.domain.models import ScanProfile, ScanSession
from albiz.ui.i18n import t, tf
from albiz.ui.theme import COLORS
from albiz.ui.widgets import Card, Page

IMPACT_COLORS = {
    Impact.LOW: COLORS["ok"],
    Impact.MEDIUM: COLORS["medium"],
    Impact.HIGH: COLORS["high"],
}
_COL_USE, _COL_MODULE, _COL_STATUS, _COL_ADMIN, _COL_IMPACT, _COL_ACCESS = range(6)


class NewScanPage(Page):
    page_id = "new_scan"
    session_authorized = Signal(object)  # ScanSession

    def __init__(self, ctx: AppContext, parent: QWidget | None = None):
        super().__init__(
            t("New Scan"),
            t("Choose what to assess. Review the plan, then confirm you are authorized."),
            parent,
        )
        self.ctx = ctx
        self.session: ScanSession | None = None
        host = ctx.host
        self.is_server = host.role is TargetRole.SERVER

        target = Card(
            t("Target"),
            f"{host.hostname} — {host.os_name}",
            f"{t(host.role.value)} · {t('build {n}', n=host.os_build)} · "
            f"{tf(ctx.compatibility.lifecycle.explanation)}",
        )
        self.root.addWidget(target)

        form = QFormLayout()
        self.profile_box = QComboBox()
        self.profile_box.addItem(t("Quick assessment"), ScanProfileKind.QUICK)
        self.profile_box.addItem(t("Full assessment"), ScanProfileKind.FULL)
        self.profile_box.addItem(t("Custom assessment"), ScanProfileKind.CUSTOM)
        form.addRow(t("Profile"), self.profile_box)

        role_label = t("Server (low-impact, read-only)") if self.is_server else t("Workstation")
        form.addRow(
            t("Target profile"), QLabel(t("{role} — detected automatically", role=role_label))
        )

        mode_row = QHBoxLayout()
        self.read_only = QRadioButton(t("Read-only"))
        self.read_only.setChecked(True)
        self.assisted = QRadioButton(t("Assisted remediation"))
        self.assisted.setEnabled(False)
        self.assisted.setToolTip(
            t("Scans are always read-only. Review and approve fixes in the Remediation Center.")
        )
        group = QButtonGroup(self)
        group.addButton(self.read_only)
        group.addButton(self.assisted)
        mode_row.addWidget(self.read_only)
        mode_row.addWidget(self.assisted)
        mode_row.addStretch(1)
        form.addRow(t("Mode"), mode_row)
        warn = (
            " " + t("Not recommended on production servers during business hours.")
            if self.is_server
            else ""
        )
        self.defender_scan = QCheckBox(
            t("Also run a Microsoft Defender quick scan (several minutes, uses CPU).") + warn
        )
        form.addRow(t("Defender scan"), self.defender_scan)
        self.scan_paths = QLineEdit()
        self.scan_paths.setPlaceholderText(
            t("Optional extra folders for malware analysis, separated by ';'")
        )
        self.scan_paths.setToolTip(
            t("Malware analysis always checks Temp, Downloads, Startup and Public folders.")
        )
        form.addRow(t("Extra folders"), self.scan_paths)
        self.root.addLayout(form)

        self.table = QTableWidget(len(MODULES), 6)
        self.table.setHorizontalHeaderLabels(
            [
                t("Use"),
                t("Module"),
                t("Status"),
                t("Administrator"),
                t("Impact"),
                t("Access with current rights"),
            ]
        )
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(
            _COL_ACCESS, QHeaderView.ResizeMode.Stretch
        )
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.root.addWidget(self.table, 1)

        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.summary.setObjectName("pageSubtitle")
        self.root.addWidget(self.summary)

        auth = QHBoxLayout()
        self.operator = QLineEdit()
        self.operator.setPlaceholderText(t("Operator name"))
        self.operator.setMaximumWidth(220)
        self.confirm = QCheckBox(t("I confirm I am authorized to assess this computer."))
        self.authorize_btn = QPushButton(t("Authorize scan"))
        self.authorize_btn.setObjectName("primary")
        self.authorize_btn.setEnabled(False)
        auth.addWidget(self.operator)
        auth.addWidget(self.confirm, 1)
        auth.addWidget(self.authorize_btn)
        self.root.addLayout(auth)
        self.result = QLabel("")
        self.result.setWordWrap(True)
        self.root.addWidget(self.result)

        self.profile_box.currentIndexChanged.connect(self._rebuild_plan)
        self.defender_scan.toggled.connect(lambda _on: self._update_summary())
        self.table.itemChanged.connect(self._on_item_changed)
        self.operator.textChanged.connect(self._update_authorize_enabled)
        self.confirm.toggled.connect(self._update_authorize_enabled)
        self.authorize_btn.clicked.connect(self.authorize)
        self._rebuild_plan()

    # ------------------------------------------------------------------ plan

    @property
    def profile_kind(self) -> ScanProfileKind:
        return ScanProfileKind(self.profile_box.currentData())

    def selected_modules(self) -> tuple[str, ...]:
        out = []
        for row in range(self.table.rowCount()):
            item = self.table.item(row, _COL_USE)
            if item is not None and item.checkState() is Qt.CheckState.Checked:
                out.append(str(item.data(Qt.ItemDataRole.UserRole)))
        return tuple(out)

    def _rebuild_plan(self) -> None:
        host = self.ctx.host
        chosen = set(profile_modules(self.profile_kind, host.role))
        custom = self.profile_kind is ScanProfileKind.CUSTOM
        access = {m.spec.module_id: m for m in self.ctx.compatibility.modules}
        self.table.blockSignals(True)
        for row, spec in enumerate(MODULES):
            applicable = host.role in spec.roles
            use = QTableWidgetItem()
            use.setData(Qt.ItemDataRole.UserRole, spec.module_id)
            flags = Qt.ItemFlag.ItemIsEnabled
            if custom and applicable:
                flags |= Qt.ItemFlag.ItemIsUserCheckable
            use.setFlags(flags)
            on = applicable and spec.module_id in chosen
            use.setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)
            self.table.setItem(row, _COL_USE, use)
            self.table.setItem(row, _COL_MODULE, QTableWidgetItem(t(spec.title)))
            status = t("available") if spec.implemented else t("planned · Phase {n}", n=spec.phase)
            if not applicable:
                status = t("not applicable")
            st = QTableWidgetItem(status)
            st.setForeground(QColor(COLORS["text"] if spec.implemented else COLORS["muted"]))
            self.table.setItem(row, _COL_STATUS, st)
            self.table.setItem(row, _COL_ADMIN, QTableWidgetItem(t(spec.admin.value)))
            imp = QTableWidgetItem(t(spec.impact.value))
            imp.setForeground(QColor(IMPACT_COLORS[spec.impact]))
            self.table.setItem(row, _COL_IMPACT, imp)
            a = access.get(spec.module_id)
            text = (
                "—" if a is None else (t("Limited: {r}", r=t(a.reason)) if a.limited else t("Full"))
            )
            acc = QTableWidgetItem(text)
            if a is not None and a.limited:
                acc.setForeground(QColor(COLORS["medium"]))
            self.table.setItem(row, _COL_ACCESS, acc)
        self.table.blockSignals(False)
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(
            _COL_ACCESS, QHeaderView.ResizeMode.Stretch
        )
        self._sync_defender_option()
        self._update_summary()

    def _on_item_changed(self, _item: QTableWidgetItem) -> None:
        self._sync_defender_option()
        self._update_summary()
        self._update_authorize_enabled()

    def _sync_defender_option(self) -> None:
        available = "defender_health" in self.selected_modules()
        self.defender_scan.setEnabled(available)
        if not available:
            self.defender_scan.setChecked(False)

    def _update_summary(self) -> None:
        ids = self.selected_modules()
        specs = [MODULES_BY_ID[i] for i in ids]
        elevated = self.ctx.host.privilege is PrivilegeLevel.ADMINISTRATOR
        needs_admin = [s.title for s in specs if s.admin is not AdminNeed.NONE]
        worst = max((s.impact for s in specs), key=list(Impact).index, default=Impact.LOW)
        if self.defender_scan.isChecked():
            worst = Impact.HIGH
        not_ready = sum(not s.implemented for s in specs)
        lines = [
            t("Scope: {n} module(s). Mode: read-only — the host will not be modified.", n=len(ids)),
            t("Expected performance impact: {impact}", impact=t(worst.value))
            + (" " + t("(server profile: one worker, low priority).") if self.is_server else "."),
            (
                t("Administrator rights: running elevated.")
                if elevated
                else t("Administrator rights: {n} module(s) will be limited.", n=len(needs_admin))
                + " "
                + t(self.ctx.compatibility.elevation_advice)
            ),
            t(
                "Remediation: never during a scan; fixes are proposed afterwards in the "
                "Remediation Center and applied only with your approval."
            ),
        ]
        if self.defender_scan.isChecked():
            lines.append(
                t(
                    "Defender quick scan: requested. It runs through Defender's own command-line "
                    "tool and can be cancelled; ALBIZ never changes Defender settings."
                )
            )
        if not_ready:
            lines.append(
                t(
                    "Note: {n} selected module(s) are not implemented yet and will be "
                    "recorded as unsupported, not as passed.",
                    n=not_ready,
                )
            )
        self.summary.setText("\n".join(lines))

    def _update_authorize_enabled(self) -> None:
        ok = (
            bool(self.operator.text().strip())
            and self.confirm.isChecked()
            and bool(self.selected_modules())
        )
        self.authorize_btn.setEnabled(ok)

    # ------------------------------------------------------------ authorize

    def build_profile(self) -> ScanProfile:
        return ScanProfile(
            kind=self.profile_kind,
            role=self.ctx.host.role,
            mode=ScanMode.READ_ONLY,
            module_ids=self.selected_modules(),
            max_workers=1 if self.is_server else self.ctx.settings.scan.max_workers,
            low_impact=self.is_server,
            defender_quick_scan=self.defender_scan.isChecked(),
            scan_paths=self.extra_paths(),
        )

    def extra_paths(self) -> tuple[str, ...]:
        return tuple(p.strip() for p in self.scan_paths.text().split(";") if p.strip())

    def authorize(self) -> None:
        if not self.authorize_btn.isEnabled():
            return
        session = ScanSession(
            host=self.ctx.host, profile=self.build_profile(), albiz_version=__version__
        ).authorize(self.operator.text())
        self.session = session
        self.result.setText(
            t(
                "Session {id} authorized by {who}. The scan is starting; follow it on "
                "the Scan Progress page.",
                id=session.session_id[:8],
                who=session.authorized_by,
            )
        )
        self.confirm.setChecked(False)  # every new scan needs a fresh confirmation
        self.session_authorized.emit(session)
