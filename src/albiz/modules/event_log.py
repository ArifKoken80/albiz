"""MODULE 9 - Event log audit. Read-only; logs are queried, never cleared or changed.

Looks back ``event_log_days`` days for a small set of high-signal events.
The Security log needs administrator rights; without them that check is
reported as permission denied, not as "no events".
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from albiz.domain.enums import Confidence, FindingKind, Severity
from albiz.domain.models import ModuleResult
from albiz.domain.ports import ScanContext
from albiz.modules.base import Check, ResultBuilder
from albiz.modules.common import is_staging_path, run_steps

MODULE_ID = "event_log"
MAX_EVENTS = 2000
FAILED_LOGON_THRESHOLD = 20
ADMINS_SID = "S-1-5-32-544"

SECURITY_IDS = (1102, 4625, 4720, 4732)
SYSTEM_IDS = (104, 7045)
DEFENDER_LOG = "Microsoft-Windows-Windows Defender/Operational"
DEFENDER_IDS = (5001, 5010, 5012)  # real-time protection / scanning disabled


@dataclass(frozen=True)
class EventRecord:
    event_id: int
    time: datetime | None
    data: dict[str, str] = field(default_factory=dict)


@dataclass
class EventQueryResult:
    events: list[EventRecord]
    truncated: bool = False


class EventLogProvider(Protocol):
    def query(
        self, log: str, event_ids: tuple[int, ...], days: int, max_events: int
    ) -> EventQueryResult: ...


class EventLogModule:
    module_id = MODULE_ID
    title = "Event log audit"
    requires_admin = True

    def __init__(self, provider: EventLogProvider, days: int = 7) -> None:
        self._p = provider
        self._days = days

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder(MODULE_ID)
        return run_steps(
            b,
            ctx,
            MODULE_ID,
            [
                ("security_log", "Security log (logons, accounts, log clearing)", self._security),
                ("system_log", "System log (new services, log clearing)", self._system),
                ("defender_log", "Defender operational log", self._defender),
            ],
            "Event log audit complete",
        )

    def _query(self, chk: Check, log: str, ids: tuple[int, ...]) -> list[EventRecord]:
        res = self._p.query(log, ids, self._days, MAX_EVENTS)
        if res.truncated:
            chk.counted(
                MAX_EVENTS + 1,
                MAX_EVENTS,
                f"more than {MAX_EVENTS} matching events; only the newest were read",
            )
        return res.events

    def _summary(self, b: ResultBuilder, log: str, events: list[EventRecord]) -> None:
        counts = Counter(e.event_id for e in events)
        b.add_evidence(
            f"eventlog:{log}",
            f"{len(events)} matching events in {self._days} days",
            {"counts": {str(k): v for k, v in sorted(counts.items())}, "days": self._days},
        )

    def _cleared(self, b: ResultBuilder, log: str, events: list[EventRecord], eid: int) -> None:
        hits = [e for e in events if e.event_id == eid]
        if not hits:
            return
        ev = b.add_evidence(
            f"eventlog:{log}",
            f"{len(hits)} log-cleared events",
            {
                "times": [str(e.time) for e in hits[:20]],
                "by": sorted({e.data.get("SubjectUserName", "") for e in hits}),
            },
        )
        b.add_finding(
            title=f"The {log} event log was cleared",
            description=f"Event {eid} (log cleared) occurred {len(hits)} time(s) in the last "
            f"{self._days} days.",
            category="eventlog_cleared",
            kind=FindingKind.SUSPICIOUS_INDICATOR,
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            affected_resource=log,
            evidence=[ev],
            explanation="Attackers clear logs to hide their tracks. Administrators sometimes "
            "clear logs legitimately; check who did it and when.",
            recommended_action="Confirm the clearing was authorized; if not, treat the host "
            "as potentially compromised.",
        )

    def _security(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        events = self._query(chk, "Security", SECURITY_IDS)
        self._summary(b, "Security", events)
        self._cleared(b, "Security", events, 1102)
        failed = [e for e in events if e.event_id == 4625]
        if len(failed) >= FAILED_LOGON_THRESHOLD:
            targets = Counter(e.data.get("TargetUserName", "?") for e in failed).most_common(5)
            sources = Counter(e.data.get("IpAddress", "-") for e in failed).most_common(5)
            ev = b.add_evidence(
                "eventlog:Security",
                f"{len(failed)} failed logons",
                {"top_accounts": targets, "top_sources": sources},
            )
            b.add_finding(
                title=f"{len(failed)} failed logon attempts",
                description=f"{len(failed)} failed logons (event 4625) in {self._days} days; "
                f"most targeted: {', '.join(t for t, _ in targets)}.",
                category="eventlog_failed_logons",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_resource="Logon",
                evidence=[ev],
                explanation=f"{FAILED_LOGON_THRESHOLD}+ failures can indicate password guessing, "
                "or simply a stale saved password somewhere.",
                recommended_action="Check the source addresses and accounts; enable account "
                "lockout and restrict remote logon.",
            )
        created = [e for e in events if e.event_id == 4720]
        added = [e for e in events if e.event_id == 4732 and e.data.get("TargetSid") == ADMINS_SID]
        for e in added:
            ev = b.add_evidence(
                "eventlog:Security",
                "member added to Administrators",
                {
                    "time": str(e.time),
                    "member": e.data.get("MemberSid"),
                    "by": e.data.get("SubjectUserName"),
                },
            )
            b.add_finding(
                title="An account was added to the local Administrators group",
                description=f"Event 4732 at {e.time}: {e.data.get('MemberSid')} added by "
                f"{e.data.get('SubjectUserName')}.",
                category="eventlog_admin_added",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                affected_resource="Administrators",
                evidence=[ev],
                explanation="Granting administrator rights is a normal admin task and also a "
                "common attacker step after initial access.",
                recommended_action="Confirm the change was planned.",
            )
        if created:
            ev = b.add_evidence(
                "eventlog:Security",
                f"{len(created)} accounts created",
                {"accounts": [e.data.get("TargetUserName") for e in created[:50]]},
            )
            b.add_finding(
                title=f"{len(created)} local account(s) created recently",
                description="New accounts (event 4720): "
                + ", ".join(str(e.data.get("TargetUserName")) for e in created[:10])
                + ".",
                category="eventlog_account_created",
                kind=FindingKind.INFORMATIONAL,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                affected_resource="Accounts",
                evidence=[ev],
                explanation="Listed for review; new accounts are expected after setup.",
                recommended_action="Confirm each account is known.",
            )

    def _system(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        events = self._query(chk, "System", SYSTEM_IDS)
        self._summary(b, "System", events)
        self._cleared(b, "System", events, 104)
        for e in (x for x in events if x.event_id == 7045):
            path = e.data.get("ImagePath", "")
            staging = is_staging_path(path)
            ev = b.add_evidence(
                "eventlog:System",
                f"service installed: {e.data.get('ServiceName')}",
                {
                    "time": str(e.time),
                    "service": e.data.get("ServiceName"),
                    "image_path": path[:512],
                    "account": e.data.get("AccountName"),
                },
            )
            b.add_finding(
                title=f"New service installed: {e.data.get('ServiceName', '?')}",
                description=f"Event 7045 at {e.time}: service image {path[:200]}.",
                category="eventlog_service_installed",
                kind=FindingKind.SUSPICIOUS_INDICATOR if staging else FindingKind.INFORMATIONAL,
                severity=Severity.HIGH if staging else Severity.INFORMATIONAL,
                confidence=Confidence.MEDIUM if staging else Confidence.HIGH,
                affected_resource=e.data.get("ServiceName", "service"),
                evidence=[ev],
                explanation="Services run with high privileges at every boot. A service from a "
                "temporary or download folder is a classic persistence/lateral-movement sign."
                if staging
                else "Listed for review; software updates install services too.",
                recommended_action="Verify the service and its binary.",
            )

    def _defender(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        events = self._query(chk, DEFENDER_LOG, DEFENDER_IDS)
        self._summary(b, DEFENDER_LOG, events)
        if events:
            ev = b.add_evidence(
                f"eventlog:{DEFENDER_LOG}",
                "protection turned off",
                {"times": [f"{e.event_id}@{e.time}" for e in events[:20]]},
            )
            b.add_finding(
                title="Defender protection was turned off recently",
                description=f"{len(events)} event(s) 5001/5010/5012 (real-time protection or "
                f"scanning disabled) in {self._days} days.",
                category="eventlog_defender_disabled",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_resource="Microsoft Defender",
                evidence=[ev],
                explanation="Malware often disables antivirus first. Users also switch it off "
                "temporarily; the Defender health module shows the current state.",
                recommended_action="Find out who disabled protection and why.",
            )
