"""Portable path layout and path-safety helpers.

ALBIZ runs from a USB stick, so every runtime path is derived from the
application root, never from the host user's profile or %TEMP%.
"""

from __future__ import annotations

import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from albiz.infra.errors import UnsafePathError

RUNTIME_DIRS = (
    "rules",
    "intelligence",
    "config",
    "reports",
    "logs",
    "cache",
    "manifests",
    "baselines",
    "remediation",
)


def detect_app_root() -> Path:
    """Directory containing ALBIZ.exe (frozen) or the repository root (dev)."""
    override = os.environ.get("ALBIZ_ROOT")
    if override:
        return Path(override).resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class AppPaths:
    root: Path

    def __getattr__(self, name: str) -> Path:
        if name in RUNTIME_DIRS:
            return self.root / name
        raise AttributeError(name)

    def ensure_runtime_dirs(self) -> None:
        for d in ("reports", "logs", "cache"):
            (self.root / d).mkdir(parents=True, exist_ok=True)

    def is_writable(self) -> bool:
        """Probe real writability (read-only USB, write-protect switch, ACLs)."""
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=self.root, prefix=".albiz_probe_", delete=True):
                pass
        except OSError:
            return False
        return True


def safe_join(base: Path, *parts: str) -> Path:
    """Join untrusted relative parts under ``base``; reject traversal and absolute parts."""
    base_resolved = base.resolve()
    for part in parts:
        if not part or Path(part).is_absolute() or Path(part).drive:
            raise UnsafePathError(f"absolute or empty path component: {part!r}")
    candidate = base_resolved.joinpath(*parts).resolve()
    if not candidate.is_relative_to(base_resolved):
        raise UnsafePathError(f"path escapes base directory: {candidate}")
    return candidate
