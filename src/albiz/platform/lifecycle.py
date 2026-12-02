"""Operating-system lifecycle evaluation.

Lifecycle dates are data, not code: they change, and an outdated table must not
silently declare an OS "supported". If no entry matches, the status is UNKNOWN,
never SUPPORTED.

Servicing channel is derived from the edition, because the same build serves
several products with different end dates (e.g. build 26100 is Windows 11 24H2,
Enterprise LTSC 2024 and Windows Server 2025).
"""

from __future__ import annotations

import json
from datetime import date, timedelta
from importlib import resources
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from albiz.domain.enums import SupportStatus, TargetRole
from albiz.domain.models import HostInfo

Channel = Literal["consumer", "enterprise", "ltsc", "iot_ltsc", "any"]

# Windows 11 servicing: Home/Pro family 24 months, Enterprise/Education 36 months.
_ENTERPRISE_EDITIONS = {
    "enterprise",
    "enterprisen",
    "education",
    "educationn",
    "iotenterprise",
    "enterpriseg",
}
_LTSC_EDITIONS = {"enterprises", "enterprisesn"}
_IOT_LTSC_EDITIONS = {"iotenterprises", "iotenterprisesk"}


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class LifecycleEntry(_Model):
    id: str
    product: str
    role: TargetRole
    build: int
    channel: Channel
    end: date
    note: str = ""


class LifecycleTable(_Model):
    schema_: int = Field(alias="schema")
    reviewed_at: date
    source: str
    ending_soon_days: int = Field(ge=1, le=730)
    entries: tuple[LifecycleEntry, ...]


class LifecycleResult(_Model):
    status: SupportStatus
    product: str
    end: date | None
    days_remaining: int | None
    explanation: str
    table_reviewed_at: date


def load_bundled_table() -> LifecycleTable:
    text = resources.files("albiz.data").joinpath("lifecycle.json").read_text(encoding="utf-8")
    return LifecycleTable.model_validate(json.loads(text))


def edition_channel(edition: str) -> Channel:
    e = edition.lower()
    if e in _IOT_LTSC_EDITIONS:
        return "iot_ltsc"
    if e in _LTSC_EDITIONS:
        return "ltsc"
    if e in _ENTERPRISE_EDITIONS:
        return "enterprise"
    return "consumer"


def _base_build(host: HostInfo) -> int | None:
    try:
        return int(host.os_build.split(".")[0])
    except ValueError:
        return None


def evaluate(host: HostInfo, table: LifecycleTable, today: date) -> LifecycleResult:
    build = _base_build(host)
    channel = edition_channel(host.edition)
    candidates = [e for e in table.entries if e.role is host.role and e.build == build]
    match = next((e for e in candidates if e.channel == channel), None)
    if match is None and channel != "consumer":
        # e.g. an LTSC edition on a build without an LTSC release: fall back carefully
        match = next((e for e in candidates if e.channel == "enterprise"), None)
    if match is None:
        match = next((e for e in candidates if e.channel in ("any", "consumer")), None)

    if match is None:
        return LifecycleResult(
            status=SupportStatus.UNKNOWN,
            product=host.os_name,
            end=None,
            days_remaining=None,
            explanation=(
                f"No lifecycle record for build {host.os_build} "
                f"({host.edition or 'unknown edition'}). Support status could not be determined."
            ),
            table_reviewed_at=table.reviewed_at,
        )

    remaining = (match.end - today).days
    if remaining < 0:
        status = SupportStatus.OUT_OF_SUPPORT
        text = f"{match.product} reached end of support on {match.end.isoformat()}."
    elif remaining <= table.ending_soon_days:
        status = SupportStatus.ENDING_SOON
        text = f"{match.product} support ends on {match.end.isoformat()} ({remaining} days)."
    else:
        status = SupportStatus.SUPPORTED
        text = f"{match.product} is supported until {match.end.isoformat()}."
    if match.note:
        text += f" {match.note}"
    if today - table.reviewed_at > timedelta(days=365):
        text += " Warning: lifecycle data is over a year old."
    return LifecycleResult(
        status=status,
        product=match.product,
        end=match.end,
        days_remaining=remaining,
        explanation=text,
        table_reviewed_at=table.reviewed_at,
    )
