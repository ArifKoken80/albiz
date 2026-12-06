"""Write a report bundle to the ALBIZ media and verify it later.

Bundle layout: reports/<UTC timestamp>_<session8>/
    report.json   source of truth
    report.html   self-contained, no scripts
    report.pdf    rendered from the HTML (needs Qt GUI; skipped with a note if unavailable)
    session.json  the full scan session, so the GUI can show the last result again
    SHA256SUMS    "<sha256>  <file>" lines (sha256sum format)

The hashes detect accidental or naive modification. They are not a signature:
someone who edits a report can also recompute SHA256SUMS. Reports are not signed:
that would need a private key on the portable media, which ALBIZ never carries.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from albiz.domain.models import ScanSession, utc_now
from albiz.reporting.html import render_html
from albiz.reporting.model import build_report

log = logging.getLogger("albiz.reporting")
SUMS = "SHA256SUMS"
SESSION = "session.json"
FILES = ("report.json", "report.html", "report.pdf", SESSION)


@dataclass
class ReportBundle:
    folder: Path
    files: dict[str, str] = field(default_factory=dict)  # name -> sha256
    notes: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_bundle(session: ScanSession, reports_dir: Path, pdf: bool = True) -> ReportBundle:
    data = build_report(session)
    stamp = (session.finished_at or utc_now()).strftime("%Y%m%d-%H%M%S")
    folder = reports_dir / f"{stamp}_{session.session_id[:8]}"
    folder.mkdir(parents=True, exist_ok=False)
    bundle = ReportBundle(folder, data=data)

    (folder / "report.json").write_text(
        json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8"
    )
    (folder / SESSION).write_text(session.model_dump_json(), encoding="utf-8")
    html = render_html(data)
    (folder / "report.html").write_text(html, encoding="utf-8")
    if pdf:
        try:
            from albiz.reporting.pdf import html_to_pdf

            html_to_pdf(render_html(data, for_pdf=True), folder / "report.pdf")
        except Exception as exc:  # Qt GUI missing or rendering failed: keep JSON/HTML
            log.warning("PDF report not created: %s", exc)
            bundle.notes.append(f"PDF not created: {type(exc).__name__}: {exc}")

    for name in FILES:
        p = folder / name
        if p.is_file():
            bundle.files[name] = _sha(p)
    (folder / SUMS).write_text(
        "".join(f"{h}  {n}\n" for n, h in bundle.files.items()), encoding="utf-8"
    )
    return bundle


def verify_bundle(folder: Path) -> dict[str, str]:
    """Return file -> 'ok' | 'modified' | 'missing' | 'unlisted'."""
    sums = folder / SUMS
    if not sums.is_file():
        raise FileNotFoundError(f"{SUMS} not found in {folder}")
    result: dict[str, str] = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        # ":" also rejects drive-relative names ("C:x"), which pathlib joins outside folder
        if not name or "/" in name or "\\" in name or ":" in name or name.startswith("."):
            result[name] = "invalid name"
            continue
        p = folder / name
        result[name] = "missing" if not p.is_file() else ("ok" if _sha(p) == digest else "modified")
    for p in folder.iterdir():
        if p.name != SUMS and p.name not in result:
            result[p.name] = "unlisted"
    return result


def load_latest_session(reports_dir: Path) -> ScanSession | None:
    """The newest saved session whose checksum still matches, or None.

    Folder names start with a UTC timestamp, so name order is time order. A
    session that was edited, truncated or written by an incompatible version is
    skipped rather than shown.
    """
    if not reports_dir.is_dir():
        return None
    for folder in sorted((p for p in reports_dir.iterdir() if p.is_dir()), reverse=True):
        if not (folder / SESSION).is_file():
            continue
        try:
            if verify_bundle(folder).get(SESSION) != "ok":
                log.warning("saved session in %s fails its checksum; skipped", folder.name)
                continue
            return ScanSession.model_validate_json((folder / SESSION).read_bytes())
        except (OSError, ValueError) as exc:
            log.warning("saved session in %s not loaded: %s", folder.name, exc)
    return None
