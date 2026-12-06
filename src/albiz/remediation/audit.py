"""Append-only remediation audit log with a SHA-256 hash chain.

Each JSON line carries the hash of the previous line, so deleting, reordering or
editing an entry breaks the chain. Like SHA256SUMS this detects tampering by
someone who does not rewrite the whole file; it is not a signature.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from albiz.domain.models import utc_now

GENESIS = "0" * 64


def _digest(record: dict[str, Any]) -> str:
    body = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: Path) -> None:
        self.path = path

    def _last_hash(self) -> str:
        if not self.path.is_file():
            return GENESIS
        last = GENESIS
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                last = json.loads(line)["hash"]
        return str(last)

    def append(self, event: str, action_id: str, operator: str, **details: Any) -> None:
        record: dict[str, Any] = {
            "ts": utc_now().isoformat(),
            "event": event,
            "action_id": action_id,
            "operator": operator,
            "details": details,
            "prev": self._last_hash(),
        }
        record["hash"] = _digest(record)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [json.loads(x) for x in lines if x.strip()]

    def verify(self) -> tuple[bool, int, str]:
        """Return (ok, entries checked, message)."""
        prev = GENESIS
        n = 0
        if not self.path.is_file():
            return True, 0, "no audit log yet"
        for i, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                stored = rec.pop("hash")
            except (ValueError, KeyError):
                return False, n, f"line {i}: unreadable"
            if rec.get("prev") != prev:
                return False, n, f"line {i}: chain broken (entry missing or reordered)"
            if _digest(rec) != stored:
                return False, n, f"line {i}: entry modified"
            prev = stored
            n += 1
        return True, n, f"{n} entries, chain intact"
