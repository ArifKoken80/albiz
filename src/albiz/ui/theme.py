"""ALBIZ visual identity: graphite, deep navy, restrained cyan."""

from __future__ import annotations

from types import MappingProxyType

COLORS = MappingProxyType(
    {
        "bg": "#14171c",  # graphite
        "panel": "#1b2130",  # deep navy panel
        "panel_alt": "#222a3b",
        "border": "#2c3548",
        "text": "#e8ecf2",
        "muted": "#8e98a9",
        "accent": "#3ec7d8",  # restrained cyan
        "accent_dim": "#22707a",
        "critical": "#e5534b",
        "high": "#e0823d",
        "medium": "#d4b23f",
        "low": "#6ea8d8",
        "ok": "#4fb382",
    }
)

STYLESHEET = """
* {{ font-family: "Segoe UI", "Inter", sans-serif; font-size: 10pt; color: {text}; }}
QMainWindow, QWidget#page {{ background: {bg}; }}
QWidget#sidebar {{ background: {panel}; border-right: 1px solid {border}; }}
QLabel#brand {{ font-size: 18pt; font-weight: 600; letter-spacing: 4px; }}
QLabel#tagline {{ color: {muted}; font-size: 8pt; letter-spacing: 1px; }}
QListWidget#nav {{ background: transparent; border: none; outline: none; }}
QListWidget#nav::item {{ padding: 9px 14px; border-radius: 6px; color: {muted}; }}
QListWidget#nav::item:hover {{ background: {panel_alt}; color: {text}; }}
QListWidget#nav::item:selected {{
    background: {panel_alt}; color: {text}; border-left: 3px solid {accent};
}}
QLabel#pageTitle {{ font-size: 16pt; font-weight: 600; }}
QLabel#pageSubtitle {{ color: {muted}; }}
QFrame#card {{ background: {panel}; border: 1px solid {border}; border-radius: 10px; }}
QLabel#cardLabel {{ color: {muted}; font-size: 8pt; letter-spacing: 1px; }}
QLabel#cardValue {{ font-size: 13pt; font-weight: 600; }}
QLabel#cardNote {{ color: {muted}; font-size: 8pt; }}
QPushButton {{
    background: {panel_alt}; border: 1px solid {border}; border-radius: 6px; padding: 7px 16px;
}}
QPushButton:hover {{ border-color: {accent_dim}; }}
QPushButton:disabled {{ color: {muted}; }}
QPushButton#primary {{ background: {accent_dim}; border-color: {accent}; }}
QPushButton#primary:disabled {{ background: {panel_alt}; border-color: {border}; color: {muted}; }}
QLineEdit, QComboBox {{
    background: {panel_alt}; border: 1px solid {border}; border-radius: 6px;
    padding: 6px 10px; selection-background-color: {accent_dim};
}}
QLineEdit:focus, QComboBox:focus {{ border-color: {accent}; }}
QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox QAbstractItemView {{
    background: {panel_alt}; border: 1px solid {border};
    selection-background-color: {accent_dim}; outline: none;
}}
QCheckBox::indicator, QRadioButton::indicator, QTableWidget::indicator {{
    width: 14px; height: 14px; border: 1px solid {muted}; background: {panel_alt};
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
QProgressBar::chunk {{ background: {accent}; border-radius: 4px; }}
QScrollBar:vertical, QScrollBar:horizontal {{ background: {panel}; border: none; margin: 0; }}
QScrollBar:vertical {{ width: 10px; }}
QScrollBar:horizontal {{ height: 10px; }}
QScrollBar::handle {{
    background: {border}; border-radius: 4px; min-height: 24px; min-width: 24px;
}}
QScrollBar::handle:hover {{ background: {accent_dim}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: none; }}
QStatusBar {{ background: {panel}; color: {muted}; border-top: 1px solid {border}; }}
QTableWidget {{ background: {panel}; gridline-color: {border}; border: 1px solid {border}; }}
QHeaderView::section {{
    background: {panel_alt}; color: {muted}; border: none; padding: 6px;
}}
""".format(**COLORS)
