"""Bounded, read-only file enumeration for content scanning.

Rules:
* Symlinks, junctions and other reparse points are never followed.
* Cloud placeholders (OneDrive "files on demand") and offline files are
  skipped: opening them would make Windows download the file.
* Depth, file count, per-file size and total size are capped; everything that
  was skipped is counted so coverage can say exactly what was not inspected.
* Files are only enumerated here; nothing is opened or executed.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x40000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000
_CLOUD_MASK = (
    FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)


@dataclass(frozen=True)
class WalkLimits:
    max_depth: int = 8
    max_files: int = 20000
    max_file_bytes: int = 100 * 1024 * 1024
    max_total_bytes: int = 4096 * 1024 * 1024


@dataclass(frozen=True)
class WalkedFile:
    path: Path
    size: int


@dataclass
class WalkStats:
    roots_missing: list[str] = field(default_factory=list)
    files_seen: int = 0  # every regular file encountered
    files_yielded: int = 0
    dirs_denied: int = 0
    too_large: int = 0
    cloud_placeholders: int = 0
    reparse_points: int = 0
    depth_limited: int = 0
    excluded: int = 0
    limit_reached: bool = False

    @property
    def files_skipped(self) -> int:
        return self.files_seen - self.files_yielded


def _attrs(st: os.stat_result) -> int:
    return getattr(st, "st_file_attributes", 0)


def walk(
    roots: list[Path],
    limits: WalkLimits,
    stats: WalkStats,
    exclude: Callable[[Path], bool] = lambda p: False,
) -> Iterator[WalkedFile]:
    total = 0
    seen_dirs: set[str] = set()
    stack: list[tuple[Path, int]] = []
    for root in roots:
        if not root.is_dir() and not root.is_file():
            stats.roots_missing.append(str(root))
        else:
            stack.append((root, 0))
    stack.reverse()

    while stack:
        current, depth = stack.pop()
        if current.is_file():
            entries: list[os.DirEntry[str]] | None = None
            candidates: list[tuple[Path, os.stat_result | None]] = [(current, None)]
        else:
            key = os.path.normcase(str(current))
            if key in seen_dirs:
                continue
            seen_dirs.add(key)
            try:
                with os.scandir(current) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except (PermissionError, OSError):
                stats.dirs_denied += 1
                continue
            candidates = []
            for entry in entries:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    stats.dirs_denied += 1
                    continue
                candidates.append((Path(entry.path), st))
        subdirs: list[Path] = []
        for path, maybe_st in candidates:
            if maybe_st is not None:
                st = maybe_st
            else:
                try:
                    st = path.lstat()
                except OSError:
                    continue
            if exclude(path):
                stats.excluded += 1
                continue
            attrs = _attrs(st)
            if stat.S_ISLNK(st.st_mode) or attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                stats.reparse_points += 1
                continue
            if stat.S_ISDIR(st.st_mode):
                if depth + 1 > limits.max_depth:
                    stats.depth_limited += 1
                else:
                    subdirs.append(path)
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            stats.files_seen += 1
            if stats.limit_reached:
                continue
            if attrs & _CLOUD_MASK:
                stats.cloud_placeholders += 1
                continue
            if st.st_size > limits.max_file_bytes:
                stats.too_large += 1
                continue
            if (
                stats.files_yielded >= limits.max_files
                or total + st.st_size > limits.max_total_bytes
            ):
                stats.limit_reached = True
                continue
            total += st.st_size
            stats.files_yielded += 1
            yield WalkedFile(path, st.st_size)
        for d in reversed(subdirs):
            stack.append((d, depth + 1))
