"""ALBIZ visual identity: pearl white, ink navy, antique gold (tezhip)."""

from __future__ import annotations

from types import MappingProxyType

from albiz.ui import brand

COLORS = MappingProxyType(
    {
        "bg": "#f4f0e8",  # pearl
        "panel": "#fffdf9",  # ivory card
        "panel_alt": "#efe9de",
        "border": "#e0d6c4",
        "text": "#1b2433",  # ink
        "muted": "#6e6a62",
        "accent": brand.INK,  # primary actions, selection
        "accent_dim": "#3a5170",
        "gold": brand.GOLD,  # ornament only, never meaning
        "gold_light": brand.GOLD_LIGHT,
        "sidebar": brand.INK,
        "sidebar_text": "#e9e2d3",
        "sidebar_muted": "#a9b2c0",
        # severity colours darkened for contrast on pearl (>= 4.5:1 on #fffdf9)
        "critical": "#a8261d",
        "high": "#b0480f",
        "medium": "#8a5a00",
        "low": "#2c639a",
        "ok": "#2b7150",
    }
)

STYLESHEET = """
* {{ font-family: "Segoe UI", "Inter", sans-serif; font-size: 10pt; color: {text}; }}
QMainWindow, QWidget#page, QStackedWidget {{ background: {bg}; }}
QWidget#sidebar {{ background: transparent; }}
QWidget#sidebar QLabel {{ color: {sidebar_text}; background: transparent; }}
QLabel#brand {{
    font-family: "Segoe UI Semibold", "Segoe UI"; font-size: 17pt; letter-spacing: 6px;
    color: {sidebar_text};
}}
QLabel#tagline {{ color: {gold_light}; font-size: 7.5pt; letter-spacing: 2px; }}
QListWidget#nav {{ background: transparent; border: none; outline: none; }}
QListWidget#nav::item {{
    padding: 9px 14px; margin: 1px 0; border-radius: 6px; color: {sidebar_muted};
    border-left: 3px solid transparent;
}}
QListWidget#nav::item:hover {{ background: rgba(255, 255, 255, 0.06); color: {sidebar_text}; }}
QListWidget#nav::item:selected {{
    background: rgba(216, 191, 138, 0.16); color: #ffffff; border-left: 3px solid {gold};
}}
QLabel#pageTitle {{
    font-family: "Segoe UI Semibold", "Segoe UI"; font-size: 17pt; color: {text};
}}
QLabel#pageSubtitle {{ color: {muted}; }}
QFrame#card {{ background: {panel}; border: 1px solid {border}; border-radius: 10px; }}
QLabel#cardLabel {{ color: {gold}; font-size: 7.5pt; font-weight: 600; letter-spacing: 2px; }}
QLabel#cardValue {{ font-size: 13pt; font-weight: 600; }}
QLabel#cardNote {{ color: {muted}; font-size: 8pt; }}
QPushButton {{
    background: {panel}; border: 1px solid {border}; border-radius: 6px; padding: 7px 16px;
}}
QPushButton:hover {{ border-color: {gold}; background: #fffaf0; }}
QPushButton:pressed {{ background: {panel_alt}; }}
QPushButton:disabled {{ color: #a8a296; border-color: {panel_alt}; }}
QPushButton#primary {{
    background: {accent}; border: 1px solid {accent}; color: #ffffff; font-weight: 600;
}}
QPushButton#primary:hover {{ background: {accent_dim}; border-color: {gold}; }}
QPushButton#primary:disabled {{ background: {panel_alt}; border-color: {border}; color: #a8a296; }}
QLineEdit, QComboBox, QPlainTextEdit, QTextEdit, QSpinBox {{
    background: {panel}; border: 1px solid {border}; border-radius: 6px;
    padding: 6px 10px; selection-background-color: {gold_light}; selection-color: {text};
}}
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {{ border-color: {gold}; }}
QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox QAbstractItemView {{
    background: {panel}; border: 1px solid {border};
    selection-background-color: {panel_alt}; selection-color: {text}; outline: none;
}}
QCheckBox::indicator, QRadioButton::indicator, QTableWidget::indicator {{
    width: 14px; height: 14px; border: 1px solid #b9ae9a; background: {panel};
}}
QCheckBox::indicator, QTableWidget::indicator {{ border-radius: 3px; }}
QRadioButton::indicator {{ border-radius: 7px; }}
QCheckBox::indicator:checked, QRadioButton::indicator:checked,
QTableWidget::indicator:checked {{ background: {accent}; border-color: {accent}; }}
QRadioButton:disabled, QCheckBox:disabled {{ color: {muted}; }}
QProgressBar {{
    background: {panel_alt}; border: 1px solid {border}; border-radius: 4px; height: 8px;
    text-align: center;
}}
QProgressBar::chunk {{
    border-radius: 4px;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {accent}, stop:1 {gold});
}}
QScrollBar:vertical, QScrollBar:horizontal {{ background: transparent; border: none; margin: 0; }}
QScrollBar:vertical {{ width: 10px; }}
QScrollBar:horizontal {{ height: 10px; }}
QScrollBar::handle {{
    background: {border}; border-radius: 4px; min-height: 24px; min-width: 24px;
}}
QScrollBar::handle:hover {{ background: {gold_light}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: none; }}
QStatusBar {{ background: {panel}; color: {muted}; border-top: 1px solid {border}; }}
QTableWidget, QListWidget, QTreeWidget {{
    background: {panel}; alternate-background-color: #faf6ee; gridline-color: {panel_alt};
    border: 1px solid {border}; border-radius: 8px;
    selection-background-color: #efe4cd; selection-color: {text};
}}
QHeaderView::section {{
    background: {panel_alt}; color: {muted}; border: none;
    border-bottom: 1px solid {border}; padding: 6px; font-weight: 600;
}}
QToolTip {{ background: {text}; color: {panel}; border: 1px solid {gold}; padding: 4px; }}
QMessageBox, QDialog {{ background: {bg}; }}
QScrollArea#plainScroll {{ background: transparent; border: none; }}
QFrame#verdict {{
    background: {panel}; border: 1px solid {border}; border-radius: 12px;
}}
QLabel#verdictHeadline {{
    font-family: "Segoe UI Semibold", "Segoe UI"; font-size: 18pt;
}}
QLabel#verdictDetail {{ color: {text}; font-size: 10.5pt; }}
QLabel#statValue {{ font-family: "Segoe UI Semibold", "Segoe UI"; font-size: 22pt; }}
QLabel#statLabel {{ color: {muted}; font-size: 9pt; }}
QLabel#sectionTitle {{
    font-family: "Segoe UI Semibold", "Segoe UI"; font-size: 12.5pt; margin-top: 8px;
}}
QFrame#issue {{ background: {panel}; border: 1px solid {border}; border-radius: 10px; }}
QLabel#issueTitle {{ font-family: "Segoe UI Semibold", "Segoe UI"; font-size: 12pt; }}
QLabel#issueText {{ font-size: 10pt; }}
QLabel#issueMeta, QLabel#gapText {{ color: {muted}; font-size: 9pt; }}
QLabel#gapText {{ color: {text}; font-size: 10pt; }}
QPushButton#link {{
    background: transparent; border: none; color: {accent_dim}; padding: 2px 4px;
    text-decoration: underline;
}}
QPushButton#link:hover {{ color: {gold}; background: transparent; }}
""".format(**COLORS)


def apply_palette(app: object) -> None:
    """Pearl palette for everything the stylesheet does not reach (dialogs, menus)."""
    from PySide6.QtGui import QColor, QPalette
    from PySide6.QtWidgets import QApplication

    if not isinstance(app, QApplication):
        raise TypeError("apply_palette needs a QApplication")
    pal = QPalette()
    role = QPalette.ColorRole
    for r, key in (
        (role.Window, "bg"),
        (role.Base, "panel"),
        (role.AlternateBase, "panel_alt"),
        (role.Button, "panel"),
        (role.Text, "text"),
        (role.WindowText, "text"),
        (role.ButtonText, "text"),
        (role.ToolTipBase, "text"),
        (role.ToolTipText, "panel"),
        (role.Highlight, "gold_light"),
        (role.HighlightedText, "text"),
        (role.PlaceholderText, "muted"),
    ):
        pal.setColor(r, QColor(COLORS[key]))
    app.setPalette(pal)
