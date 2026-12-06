"""Plain-language result widgets: verdict banner, counters and issue cards.

The aim is that someone who is not a security specialist can answer three
questions at a glance: is something wrong, how serious is it, and what should I
do. Wording stays honest: no finding never means "clean".
"""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from albiz.application.coverage import CoverageReport
from albiz.domain.enums import FindingKind, Severity
from albiz.domain.models import Finding
from albiz.ui.i18n import t, tf
from albiz.ui.theme import COLORS

SEVERITY_COLORS = {
    Severity.CRITICAL: COLORS["critical"],
    Severity.HIGH: COLORS["high"],
    Severity.MEDIUM: COLORS["medium"],
    Severity.LOW: COLORS["low"],
    Severity.INFORMATIONAL: COLORS["muted"],
}

# Capitalised labels written out (str.capitalize is wrong for Turkish i/İ).
SEVERITY_LABELS = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFORMATIONAL: "Info",
}

KIND_LABELS = {
    FindingKind.DETECTION: "Threat",
    FindingKind.SUSPICIOUS_INDICATOR: "Suspicious sign",
    FindingKind.MISCONFIGURATION: "Security setting",
    FindingKind.VULNERABILITY: "Vulnerability",
    FindingKind.INFORMATIONAL: "Information",
}

IMPORTANT = (Severity.CRITICAL, Severity.HIGH)


def is_threat(f: Finding) -> bool:
    return f.kind in (FindingKind.DETECTION, FindingKind.SUSPICIOUS_INDICATOR) and (
        f.severity in IMPORTANT or f.kind is FindingKind.DETECTION
    )


def order(findings: list[Finding]) -> list[Finding]:
    """Threats first, then by severity."""
    return sorted(findings, key=lambda f: (not is_threat(f), -f.severity.rank, f.title))


@dataclass(frozen=True)
class Verdict:
    headline: str
    detail: str
    color: str
    symbol: str


def verdict_for(findings: list[Finding], coverage: CoverageReport | None) -> Verdict:
    """The one sentence the user should read first."""
    if coverage is None:
        return Verdict(
            t("No scan yet"),
            t("Start a scan to see whether this computer has security problems."),
            COLORS["accent"],
            "?",
        )
    threats = [f for f in findings if is_threat(f)]
    important = [f for f in findings if not is_threat(f) and f.severity in IMPORTANT]
    other = [f for f in findings if not is_threat(f) and f.severity not in IMPORTANT]
    gaps = len(coverage.gaps)
    gap_note = (
        " " + t("{n} check(s) could not be completed, so those areas remain unknown.", n=gaps)
        if gaps
        else ""
    )
    if threats:
        return Verdict(
            t("{n} threat(s) found", n=len(threats)),
            t("Deal with these first. Each card below says what was found and what to do.")
            + gap_note,
            COLORS["critical"],
            "!",
        )
    if important:
        return Verdict(
            t("{n} important security problem(s) found", n=len(important)),
            t("No threat was detected, but these weaknesses should be fixed soon.") + gap_note,
            COLORS["high"],
            "!",
        )
    if other:
        return Verdict(
            t("No serious problem found"),
            t("{n} recommendation(s) can make this computer safer.", n=len(other)) + gap_note,
            COLORS["medium"] if gaps else COLORS["ok"],
            "i",
        )
    return Verdict(
        t("No problem found in the checked areas"),
        t("This is not a guarantee that the computer is clean.") + gap_note,
        COLORS["medium"] if gaps else COLORS["ok"],
        "✓",
    )


def _paint_symbol(lbl: QLabel, symbol: str, color: str, size: int) -> None:
    lbl.setText(symbol)
    lbl.setFixedSize(size, size)
    lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lbl.setStyleSheet(
        f"background: {color}; color: #ffffff; border-radius: {size // 2}px;"
        f" font-size: {size // 2 - 2}px; font-weight: 700;"
    )


class VerdictBanner(QFrame):
    """Big first-read statement of the outcome."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("verdict")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(18)
        self.icon = QLabel()
        lay.addWidget(self.icon, 0, Qt.AlignmentFlag.AlignVCenter)
        text = QVBoxLayout()
        text.setSpacing(4)
        self.headline = QLabel()
        self.headline.setObjectName("verdictHeadline")
        self.headline.setWordWrap(True)
        self.detail = QLabel()
        self.detail.setObjectName("verdictDetail")
        self.detail.setWordWrap(True)
        text.addWidget(self.headline)
        text.addWidget(self.detail)
        lay.addLayout(text, 1)
        self.action = QPushButton()
        self.action.setObjectName("primary")
        self.action.setCursor(Qt.CursorShape.PointingHandCursor)
        lay.addWidget(self.action, 0, Qt.AlignmentFlag.AlignVCenter)

    def show_verdict(self, v: Verdict, action: str) -> None:
        _paint_symbol(self.icon, v.symbol, v.color, 52)
        self.headline.setText(v.headline)
        self.headline.setStyleSheet(f"color: {v.color};")
        self.detail.setText(v.detail)
        self.setStyleSheet(f"QFrame#verdict {{ border-left: 6px solid {v.color}; }}")
        self.action.setText(action)


class StatTile(QFrame):
    """A large number with a plain label."""

    def __init__(self, label: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("card")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(2)
        self.value = QLabel("—")
        self.value.setObjectName("statValue")
        self.label = QLabel(label)
        self.label.setObjectName("statLabel")
        self.label.setWordWrap(True)
        lay.addWidget(self.value)
        lay.addWidget(self.label)

    def set(self, n: int | None, color: str | None = None) -> None:
        self.value.setText("—" if n is None else str(n))
        self.value.setStyleSheet(f"color: {color};" if color and n else "")


class IssueCard(QFrame):
    """One finding explained: what it is, why it matters, what to do."""

    details_requested = Signal(str)

    def __init__(self, f: Finding, parent: QWidget | None = None):
        super().__init__(parent)
        self.finding_id = f.finding_id
        color = SEVERITY_COLORS[f.severity]
        self.setObjectName("issue")
        self.setStyleSheet(f"QFrame#issue {{ border-left: 5px solid {color}; }}")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(8)
        for text, fg, bg in (
            (t(SEVERITY_LABELS[f.severity]), "#ffffff", color),
            (t(KIND_LABELS.get(f.kind, "Information")), COLORS["text"], COLORS["panel_alt"]),
        ):
            pill = QLabel(text)
            pill.setStyleSheet(
                f"background: {bg}; color: {fg}; border-radius: 9px; padding: 2px 10px;"
                " font-size: 8pt; font-weight: 600;"
            )
            top.addWidget(pill)
        top.addStretch(1)
        more = QPushButton(t("Details"))
        more.setObjectName("link")
        more.setCursor(Qt.CursorShape.PointingHandCursor)
        more.clicked.connect(lambda: self.details_requested.emit(self.finding_id))
        top.addWidget(more)
        lay.addLayout(top)

        title = QLabel(tf(f.title))
        title.setObjectName("issueTitle")
        title.setWordWrap(True)
        lay.addWidget(title)

        description, explanation = tf(f.description), tf(f.explanation)
        rows = [("", description)]
        if explanation and explanation != description:
            rows.append((t("Why it matters:"), explanation))
        rows.append((t("What to do:"), tf(f.recommended_action)))
        for head, body in rows:
            if not body:
                continue
            lbl = QLabel(f"<b>{_e(head)}</b> {_e(body)}" if head else _e(body))
            lbl.setWordWrap(True)
            lbl.setTextFormat(Qt.TextFormat.RichText)
            lbl.setObjectName("issueText")
            lay.addWidget(lbl)
        if f.affected_resource:
            res = QLabel(t("Affected: {r}", r=f.affected_resource))
            res.setObjectName("issueMeta")
            res.setWordWrap(True)
            res.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            lay.addWidget(res)


def _e(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
