"""User-interface language (English, Turkish).

The English text is the key: ``t("Run self-check")`` returns the Turkish
translation when Turkish is active and the English text otherwise, so a missing
translation never breaks the interface. ``tests/unit/test_i18n.py`` checks that
every literal passed to ``t`` in the UI has a Turkish entry.

Placeholders use ``str.format`` names: ``t("{n} finding(s)", n=3)``.

Scope: the application interface. Finding texts written by the assessment
modules, and report content, are English in this version.
"""

from __future__ import annotations

import ctypes
import logging
import sys

log = logging.getLogger("albiz.ui.i18n")

LANGUAGES = {"en": "English", "tr": "Türkçe"}
_lang = "en"


def detect_system_language() -> str:
    """'tr' when the Windows display language is Turkish, else 'en'."""
    if sys.platform != "win32":
        return "en"
    try:
        lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
    except (AttributeError, OSError):
        return "en"
    return "tr" if (lang_id & 0x3FF) == 0x1F else "en"  # LANG_TURKISH primary id


def resolve(setting: str) -> str:
    return detect_system_language() if setting == "auto" else setting


def set_language(code: str) -> None:
    global _lang
    _lang = code if code in LANGUAGES else "en"


def language() -> str:
    return _lang


def t(text: str, **values: object) -> str:
    out = text
    if _lang == "tr":
        from albiz.ui.locale_tr import TR

        out = TR.get(text, text)
    if values:
        try:
            return out.format(**values)
        except (KeyError, IndexError, ValueError):
            log.warning("bad placeholders in translation of %r", text)
            return text.format(**values)
    return out
