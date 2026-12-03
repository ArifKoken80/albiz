"""Scan history index (SQLite, stdlib ``sqlite3``).

The report folders are the source of truth; ``history.db`` is only an index that
can always be rebuilt from them (``rebuild``). An ORM is not needed for one table.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DB_NAME = "history.db"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    session_id   TEXT PRIMARY KEY,
    created_at   TEXT NOT NULL,
    finished_at  TEXT,
    hostname     TEXT NOT NULL,
    os_name      TEXT NOT NULL,
    profile      TEXT NOT NULL,
    state        TEXT NOT NULL,
    verdict      TEXT NOT NULL,
    risk_score   REAL NOT NULL,
    confidence   TEXT NOT NULL,
    coverage     REAL NOT NULL,
    findings     INTEGER NOT NULL,
    report_dir   TEXT NOT NULL
)
"""


@dataclass(frozen=True)
class HistoryEntry:
    session_id: str
    created_at: str
    finished_at: str | None
    hostname: str
    os_name: str
    profile: str
    state: str
    verdict: str
    risk_score: float
    confidence: str
    coverage: float
    findings: int
    report_dir: str


class ScanHistory:
    def __init__(self, reports_dir: Path) -> None:
        self.reports_dir = reports_dir
        self.path = reports_dir / DB_NAME

    def _connect(self) -> sqlite3.Connection:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(self.path)
        con.execute(_SCHEMA)
        return con

    def record(self, report: dict[str, Any], folder: Path) -> None:
        s, a, h = report["session"], report["assessment"], report["host"]
        row = (
            s["session_id"],
            s["created_at"],
            s["finished_at"],
            h["hostname"],
            h["os_name"],
            s["profile"],
            s["state"],
            a["verdict_label"],
            a["risk_score"],
            a["confidence"],
            report["coverage"]["percent"],
            a["counts"]["findings"],
            folder.name,
        )
        with self._connect() as con:
            con.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", row)
        con.close()

    def list(self, limit: int = 200) -> list[HistoryEntry]:
        if not self.path.is_file():
            self.rebuild()
        with self._connect() as con:
            rows = con.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        con.close()
        return [HistoryEntry(*r) for r in rows]

    def rebuild(self) -> int:
        """Re-index every report.json under the reports folder. Returns the count."""
        n = 0
        if not self.reports_dir.is_dir():
            return 0
        for rj in sorted(self.reports_dir.glob("*/report.json")):
            try:
                self.record(json.loads(rj.read_text(encoding="utf-8")), rj.parent)
                n += 1
            except (OSError, ValueError, KeyError):
                continue
        return n
