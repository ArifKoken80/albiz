"""Remediation engine: propose -> preview -> approve -> backup -> apply -> verify.

Safety rules enforced here (not in the UI):
- nothing runs without an ApprovalRecord for exactly that action, by a named operator;
- the process must be elevated; nothing is attempted otherwise;
- the current state is re-read before applying; if it differs from the previewed
  state, the action is refused (the operator approved something else);
- a backup of every previous value is written and fsynced before the first change;
- after applying, every value is read back; any mismatch rolls the whole action back;
- rollback refuses to overwrite a value someone else changed since.
Every step is written to the hash-chained audit log.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from albiz.domain.enums import ElevationType, FindingStatus, PrivilegeLevel, RemediationState
from albiz.domain.models import ApprovalRecord, HostInfo, RemediationAction, ScanSession
from albiz.remediation.audit import AuditLog
from albiz.remediation.catalog import CATALOG, Fix
from albiz.remediation.ops import SystemOps

log = logging.getLogger("albiz.remediation")


def is_elevated(host: HostInfo) -> bool:
    """Elevated token, or an administrator with UAC disabled."""
    if host.elevation is ElevationType.FULL:
        return True
    return host.privilege is PrivilegeLevel.ADMINISTRATOR and host.elevation is (
        ElevationType.DEFAULT
    )


class RemediationError(Exception):
    pass


@dataclass(frozen=True)
class Change:
    kind: str  # "dword" | "service"
    key: str  # registry key, or service name
    name: str  # value name, or "state"
    before: int | str | None  # None: value absent / service missing
    after: int | str | None

    def describe(self) -> str:
        if self.kind == "service":
            return f"Service {self.key}: {self.before} -> {self.after}"
        b = "(not set)" if self.before is None else self.before
        return f"HKLM\\{self.key}\\{self.name}: {b} -> {self.after}"


@dataclass
class Plan:
    action: RemediationAction
    fix: Fix
    changes: list[Change] = field(default_factory=list)

    @property
    def needed(self) -> bool:
        return bool(self.changes)

    def preview(self) -> str:
        lines = [self.fix.title, "", self.fix.description, "", "Exact changes:"]
        lines += [f"  - {c.describe()}" for c in self.changes] or ["  (none: already set)"]
        lines += ["", "Consequences:", f"  {self.fix.consequences}"]
        if self.fix.reboot_required:
            lines.append("  A restart is required for the change to take effect.")
        lines += ["", "Reversible: yes (a backup is taken first and Rollback restores it)."]
        return "\n".join(lines)


class RemediationEngine:
    def __init__(self, ops: SystemOps, store: Path, elevated: bool) -> None:
        self.ops = ops
        self.store = store
        self.elevated = elevated
        self.audit = AuditLog(store / "audit.jsonl")
        self.backups = store / "backups"

    # ------------------------------------------------------------ planning

    def _current(self, fix: Fix) -> list[Change]:
        # Service first, registry second: undo runs in reverse, so the start type is
        # restored before the service is started again.
        changes = []
        if fix.stop_service and self.ops.service_running(fix.stop_service):
            changes.append(Change("service", fix.stop_service, "state", "running", "stopped"))
        for t in fix.dwords:
            cur = self.ops.get_dword(t.key, t.name)
            if cur != t.value:
                changes.append(Change("dword", t.key, t.name, cur, t.value))
        return changes

    def propose(self, session: ScanSession) -> list[Plan]:
        plans: dict[str, Plan] = {}
        for r in session.results:
            for f in r.findings:
                fix = CATALOG.get(f.category)
                if fix is None or f.category in plans or f.status is not FindingStatus.OPEN:
                    continue
                action = RemediationAction(
                    finding_id=f.finding_id,
                    title=fix.title,
                    description=fix.description,
                    affected_resources=(f.affected_resource,),
                    consequences=fix.consequences,
                    reversible=True,
                    backup_available=True,
                )
                plans[f.category] = Plan(action, fix, self._current(fix))
        return list(plans.values())

    # ----------------------------------------------------------- execution

    def execute(self, plan: Plan, approval: ApprovalRecord) -> RemediationAction:
        aid = plan.action.action_id
        if approval.action_id != aid:
            raise RemediationError("approval belongs to a different action")
        op = approval.operator
        if not approval.approved:
            self.audit.append("rejected", aid, op, category=plan.fix.category)
            plan.action = plan.action.model_copy(update={"state": RemediationState.REJECTED})
            return plan.action
        if not self.elevated:
            raise RemediationError("ALBIZ must run as administrator to apply changes")
        if self._current(plan.fix) != plan.changes:
            self.audit.append("refused_state_changed", aid, op, category=plan.fix.category)
            raise RemediationError(
                "The system changed since the preview. Run a new scan and review again."
            )
        if not plan.changes:
            raise RemediationError("Nothing to change: the setting is already as recommended.")

        self.audit.append(
            "approved",
            aid,
            op,
            category=plan.fix.category,
            changes=[c.describe() for c in plan.changes],
        )
        self._write_backup(plan, op)
        self.audit.append("backup_written", aid, op, file=f"backups/{aid}.json")

        applied: list[Change] = []
        try:
            for c in plan.changes:
                self._apply(c, forward=True)
                applied.append(c)
        except Exception as exc:
            self._undo(applied)
            self.audit.append("failed_rolled_back", aid, op, error=f"{type(exc).__name__}: {exc}")
            plan.action = plan.action.model_copy(update={"state": RemediationState.FAILED})
            raise RemediationError(f"Change failed and was undone: {exc}") from exc
        self.audit.append("executed", aid, op)

        mismatches = [c.describe() for c in plan.changes if self._read(c) != c.after]
        if mismatches:
            self._undo(applied)
            self.audit.append("verify_failed_rolled_back", aid, op, mismatches=mismatches)
            plan.action = plan.action.model_copy(update={"state": RemediationState.FAILED})
            raise RemediationError(
                "Verification failed; the change was undone: " + "; ".join(mismatches)
            )
        self.audit.append("verified", aid, op, reboot_required=plan.fix.reboot_required)
        plan.action = plan.action.model_copy(update={"state": RemediationState.VERIFIED})
        return plan.action

    def rollback(self, action_id: str, operator: str) -> list[str]:
        if not self.elevated:
            raise RemediationError("ALBIZ must run as administrator to roll back")
        data = self.load_backup(action_id)
        if data.get("rolled_back"):
            raise RemediationError("This action was already rolled back.")
        changes = self._validated_changes(data)
        drift = [c.describe() for c in changes if self._read(c) != c.after]
        if drift:
            self.audit.append("rollback_refused_drift", action_id, operator, drift=drift)
            raise RemediationError(
                "Not rolled back: these values were changed since by "
                "something else: " + "; ".join(drift)
            )
        self._undo(changes)
        bad = [c.describe() for c in changes if self._read(c) != c.before]
        data["rolled_back"] = True
        self._backup_path(action_id).write_text(json.dumps(data, indent=1), encoding="utf-8")
        self.audit.append("rolled_back", action_id, operator, unverified=bad)
        if bad:
            raise RemediationError(
                "Rolled back, but these could not be confirmed: " + "; ".join(bad)
            )
        return [c.describe() for c in changes]

    # ------------------------------------------------------------- backups

    def _backup_path(self, action_id: str) -> Path:
        if not action_id.replace("-", "").isalnum():
            raise RemediationError("invalid action id")
        return self.backups / f"{action_id}.json"

    def _write_backup(self, plan: Plan, operator: str) -> None:
        self.backups.mkdir(parents=True, exist_ok=True)
        data = {
            "action_id": plan.action.action_id,
            "category": plan.fix.category,
            "title": plan.fix.title,
            "operator": operator,
            "changes": [c.__dict__ for c in plan.changes],
            "rolled_back": False,
        }
        with self._backup_path(plan.action.action_id).open("x", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=1))
            fh.flush()
            os.fsync(fh.fileno())

    def load_backup(self, action_id: str) -> dict[str, Any]:
        p = self._backup_path(action_id)
        if not p.is_file():
            raise RemediationError(f"No backup for action {action_id}")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RemediationError(f"Backup for {action_id} cannot be read: {exc}") from exc
        if not isinstance(data, dict):
            raise RemediationError(f"Backup for {action_id} is malformed")
        return data

    @staticmethod
    def _validated_changes(data: dict[str, Any]) -> list[Change]:
        """Rebuild the changes of a backup, accepting only what its catalogue fix can make.

        The backup lives on writable media. Rollback runs elevated, so a tampered
        backup must not be able to write an arbitrary registry value or touch an
        arbitrary service: every change must be one the named fix produces, with the
        fix's own target value as ``after`` and a plausible ``before``.
        """
        fix = CATALOG.get(str(data.get("category")))
        raw = data.get("changes")
        if fix is None or not isinstance(raw, list) or not raw:
            raise RemediationError("Backup is not from a known fix; refusing to roll back.")
        targets = {(t.key, t.name): t.value for t in fix.dwords}
        out: list[Change] = []
        for item in raw:
            if not isinstance(item, dict) or set(item) != {
                "kind",
                "key",
                "name",
                "before",
                "after",
            }:
                raise RemediationError("Backup entry is malformed; refusing to roll back.")
            c = Change(**item)
            if c.kind == "dword":
                ok = (
                    (c.key, c.name) in targets
                    and c.after == targets[(c.key, c.name)]
                    and type(c.after) is int
                    and (c.before is None or type(c.before) is int)
                    and c.before != c.after
                    and (c.before is None or 0 <= c.before <= 0xFFFFFFFF)
                )
            elif c.kind == "service":
                ok = (
                    fix.stop_service is not None
                    and c.key == fix.stop_service
                    and c.name == "state"
                    and (c.before, c.after) == ("running", "stopped")
                )
            else:
                ok = False
            if not ok:
                raise RemediationError(
                    rf"Backup entry {c.kind} {c.key}\{c.name} is not a change that fix "
                    f"{fix.category} makes; the backup was altered. Refusing to roll back."
                )
            out.append(c)
        if len({(c.kind, c.key, c.name) for c in out}) != len(out):
            raise RemediationError("Backup lists a change twice; refusing to roll back.")
        return out

    def history(self) -> list[dict[str, Any]]:
        if not self.backups.is_dir():
            return []
        out = []
        for p in sorted(self.backups.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
            try:
                out.append(json.loads(p.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
        return out

    # ---------------------------------------------------------- primitives

    def _read(self, c: Change) -> int | str | None:
        if c.kind == "service":
            running = self.ops.service_running(c.key)
            return None if running is None else ("running" if running else "stopped")
        return self.ops.get_dword(c.key, c.name)

    def _apply(self, c: Change, forward: bool) -> None:
        value = c.after if forward else c.before
        if c.kind == "service":
            if value == "stopped":
                self.ops.stop_service(c.key)
            elif value == "running":
                self.ops.start_service(c.key)
        elif value is None:
            self.ops.delete_value(c.key, c.name)
        else:
            self.ops.set_dword(c.key, c.name, int(value))

    def _undo(self, changes: list[Change]) -> None:
        # reverse order: e.g. restore the Start type before starting the service
        for c in reversed(changes):
            try:
                self._apply(c, forward=False)
            except Exception as exc:  # best effort; callers re-read and report the rest
                log.warning("undo of %s failed: %s", c.describe(), exc)
