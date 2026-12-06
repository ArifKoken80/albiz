"""Integrity of the ALBIZ program files on the portable media.

The build writes ``PROGRAM.SHA256SUMS`` next to ALBIZ.exe, listing every program
file. ``verify_install`` recomputes the hashes. This catches corrupted copies and
naive tampering (a swapped DLL or rule file). It is not a signature: someone who
can rewrite the stick can rewrite the list too. Authenticode signing of the
executables needs a code-signing certificate and is documented as a gap.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

PROGRAM_SUMS = "PROGRAM.SHA256SUMS"
# Folders created at runtime; never part of the program.
RUNTIME = {
    "reports",
    "logs",
    "cache",
    "config",
    "rules",
    "intelligence",
    "manifests",
    "baselines",
    "remediation",
}


def program_files(root: Path) -> list[str]:
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if not p.is_file() or rel.parts[0] in RUNTIME or rel.as_posix() == PROGRAM_SUMS:
            continue
        out.append(rel.as_posix())
    return out


def _sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(root: Path) -> int:
    files = program_files(root)
    (root / PROGRAM_SUMS).write_text(
        "".join(f"{_sha(root / f)}  {f}\n" for f in files), encoding="utf-8"
    )
    return len(files)


def verify_install(root: Path) -> dict[str, str]:
    """file -> ok | modified | missing | unlisted | invalid name. Raises if no manifest."""
    sums = root / PROGRAM_SUMS
    if not sums.is_file():
        raise FileNotFoundError(f"{PROGRAM_SUMS} not found (running from source?)")
    result: dict[str, str] = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        parts = name.split("/")
        if not name or name.startswith("/") or ":" in name or "\\" in name or ".." in parts:
            result[name] = "invalid name"
            continue
        p = root / name
        result[name] = "missing" if not p.is_file() else ("ok" if _sha(p) == digest else "modified")
    for f in program_files(root):
        result.setdefault(f, "unlisted")
    return result
