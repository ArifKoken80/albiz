"""Logging with secret redaction.

Logs go to <app_root>/logs on the USB, never to the host. A filter scrubs
token/password-like values before any handler sees them.
"""

from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

# Each pattern keeps group 1 (the key) and replaces the value.
_REDACT_PATTERNS = [
    re.compile(r"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key)\b\s*[:=]\s*)\S+"),
    re.compile(r"(?i)(authorization:\s*)\S+(?:\s+\S+)?"),
]


def redact(text: str) -> str:
    for pattern in _REDACT_PATTERNS:
        text = pattern.sub(r"\1[REDACTED]", text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        return True


def configure_logging(log_dir: Path | None, level: str = "INFO") -> logging.Logger:
    logger = logging.getLogger("albiz")
    logger.setLevel(level)
    logger.handlers.clear()
    logger.propagate = False
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")

    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)
        handlers.append(
            RotatingFileHandler(
                log_dir / "albiz.log", maxBytes=5_000_000, backupCount=3, encoding="utf-8"
            )
        )
    for h in handlers:
        h.setFormatter(fmt)
        h.addFilter(RedactingFilter())
        logger.addHandler(h)
    return logger
