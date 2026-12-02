"""Helpers shared by the endpoint audit modules.

* ``run_steps`` runs a module's checks in order with progress, cancellation and
  "skipped" coverage for whatever did not run.
* Path and command-line classification is deliberately simple and explainable:
  every indicator has a name that appears in the finding.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Sequence

from albiz.domain.enums import CoverageState
from albiz.domain.models import ModuleResult
from albiz.domain.ports import ScanContext
from albiz.infra.errors import ScanCancelledError
from albiz.infra.logging_setup import redact
from albiz.modules.base import Check, ResultBuilder

Step = tuple[str, str, Callable[[ResultBuilder, Check, ScanContext], None]]

MAX_CMDLINE = 512


def run_steps(
    b: ResultBuilder, ctx: ScanContext, module_id: str, steps: Sequence[Step], done: str
) -> ModuleResult:
    for i, (cid, title, fn) in enumerate(steps):
        if ctx.cancel.cancelled:
            _skip(b, steps[i:])
            break
        ctx.progress.report(module_id, i / len(steps), title)
        try:
            with b.check(cid, title) as chk:
                fn(b, chk, ctx)
        except ScanCancelledError:
            _skip(b, steps[i + 1 :])
            break
    ctx.progress.report(module_id, 1.0, done)
    return b.build()


def _skip(b: ResultBuilder, rest: Sequence[Step]) -> None:
    for cid, title, _ in rest:
        with b.check(cid, title) as chk:
            chk.set(CoverageState.SKIPPED, "cancelled by operator")


# ------------------------------------------------------------------ paths

# User-writable folders where legitimate software rarely runs from.
_STAGING = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
    "\\programdata\\temp\\",
    "\\perflogs\\",
)


def norm(path: str) -> str:
    return os.path.normcase(os.path.expandvars(path.strip().strip('"'))).replace("/", "\\")


def is_staging_path(path: str | None) -> bool:
    if not path:
        return False
    p = norm(path)
    return any(part in p for part in _STAGING)


def system_root() -> str:
    return norm(os.environ.get("SYSTEMROOT", r"C:\Windows"))


def is_windows_dir(path: str | None) -> bool:
    return bool(path) and norm(path or "").startswith(system_root() + "\\")


_EXE_RE = re.compile(r'^\s*"([^"]+)"|^\s*(\S+?\.(?:exe|com|bat|cmd|scr|pif))\b', re.IGNORECASE)
_EXE_SPACES_RE = re.compile(r"^\s*(.+?\.(?:exe|com|bat|cmd|scr))(?:\s|$)", re.IGNORECASE)


def exe_from_command(command: str) -> str:
    """Best-effort executable path from a command line (quoted or unquoted)."""
    m = _EXE_RE.match(command)
    if m:
        return m.group(1) or m.group(2)
    m = _EXE_SPACES_RE.match(command)
    if m:
        return m.group(1)
    return command.split(" ", 1)[0] if command else ""


def is_unquoted_with_spaces(command: str) -> bool:
    """Classic unquoted service path: unquoted, a space before the .exe part."""
    c = command.strip()
    if not c or c.startswith('"'):
        return False
    m = _EXE_SPACES_RE.match(c)
    return bool(m and " " in m.group(1))


# ----------------------------------------------------------- command lines

_INDICATORS: list[tuple[str, re.Pattern[str]]] = [
    (
        "PowerShell encoded command",
        re.compile(
            r"(powershell|pwsh)\S*\s.*\s-(e|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{20,}",
            re.I,
        ),
    ),
    (
        "PowerShell download-and-execute",
        re.compile(
            r"(iex|invoke-expression).*(downloadstring|invoke-webrequest|net\.webclient|iwr\s)|"
            r"(downloadstring|net\.webclient).*(iex|invoke-expression)",
            re.I,
        ),
    ),
    (
        "PowerShell hidden window",
        re.compile(r"(powershell|pwsh)\S*\s.*-w(indowstyle)?\s+hid", re.I),
    ),
    (
        "MSHTA running remote or inline script",
        re.compile(r"mshta(\.exe)?\S*\s+.*(https?:|javascript:|vbscript:)", re.I),
    ),
    ("RUNDLL32 running script", re.compile(r"rundll32(\.exe)?\S*\s+.*javascript:", re.I)),
    ("REGSVR32 remote scriptlet", re.compile(r"regsvr32(\.exe)?\S*\s+.*/i:\s*https?:", re.I)),
    (
        "CERTUTIL download or decode",
        re.compile(r"certutil(\.exe)?\S*\s+.*-(urlcache|decode|decodehex)\b", re.I),
    ),
    ("BITSADMIN transfer", re.compile(r"bitsadmin(\.exe)?\S*\s+.*/transfer", re.I)),
]


def cmdline_indicators(command: str | None) -> list[str]:
    if not command:
        return []
    return [name for name, rx in _INDICATORS if rx.search(command)]


def safe_cmdline(command: str | None) -> str | None:
    """Command lines can contain secrets: redact and truncate before storing as evidence."""
    if command is None:
        return None
    return redact(command)[:MAX_CMDLINE]


# ---------------------------------------------------------- masquerading

SYSTEM_PROCESS_NAMES = {
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "dllhost.exe",
    "conhost.exe",
    "runtimebroker.exe",
    "lsaiso.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "sihost.exe",
    "explorer.exe",
    "ctfmon.exe",
    "searchindexer.exe",
}


def _distance_one(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b, strict=True)) == 1
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1 :] == short for i in range(len(long_)))


def lookalike_of(name: str) -> str | None:
    """'svch0st.exe' -> 'svchost.exe'. Exact system names return None."""
    n = name.lower()
    if n in SYSTEM_PROCESS_NAMES:
        return None
    for s in SYSTEM_PROCESS_NAMES:
        if _distance_one(n, s):
            return s
    return None
