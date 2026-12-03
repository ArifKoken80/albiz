"""Windows providers for the endpoint audit modules. Every call is read-only."""

from __future__ import annotations

import logging
import os
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import psutil

from albiz.infra.errors import ComponentUnavailableError, PermissionDeniedError
from albiz.infra.process import SafeProcessRunner
from albiz.modules.account_audit import GroupMember, LocalUser
from albiz.modules.event_log import EventQueryResult, EventRecord
from albiz.modules.inventory import Partial, SoftwareInfo
from albiz.modules.network_audit import Connection, ConnectionSnapshot, FirewallProfile
from albiz.modules.process_audit import ProcessInfo, ProcessSnapshot
from albiz.modules.security_config import VolumeProtection
from albiz.modules.server_profile import Share
from albiz.modules.startup_audit import AutostartEntry, Collected
from albiz.modules.vulnerability import Hotfix
from albiz.platform.windows import wmi

log = logging.getLogger("albiz.platform.windows.endpoint")

CIMV2 = r"root\cimv2"


# ---------------------------------------------------------------- registry


def _hive(name: str) -> Any:
    import winreg

    return {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[name]


def read_values(key: str, hive: str = "HKLM") -> dict[str, object] | None:
    """All values of a key (64-bit view). None if missing; PermissionError if denied."""
    import winreg

    try:
        k = winreg.OpenKey(_hive(hive), key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except FileNotFoundError:
        return None
    out: dict[str, object] = {}
    with k:
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(k, i)
            except OSError:
                break
            out[name] = value
            i += 1
    return out


def subkeys(key: str, hive: str = "HKLM") -> list[str]:
    import winreg

    try:
        k = winreg.OpenKey(_hive(hive), key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except FileNotFoundError:
        return []
    out = []
    with k:
        i = 0
        while True:
            try:
                out.append(winreg.EnumKey(k, i))
            except OSError:
                return out
            i += 1


@contextmanager
def _com() -> Iterator[Any]:
    import pythoncom
    import win32com.client

    pythoncom.CoInitialize()
    try:
        yield win32com.client
    finally:
        import gc

        gc.collect()
        pythoncom.CoUninitialize()


# --------------------------------------------------------------- processes


class WindowsProcessProvider:
    def snapshot(self, cancel: Callable[[], None]) -> ProcessSnapshot:
        snap = ProcessSnapshot()
        for p in psutil.process_iter(["pid", "ppid", "name"]):
            cancel()
            info = p.info
            exe = cmd = user = None
            denied = False
            try:
                exe = p.exe() or None
                cmd = " ".join(p.cmdline()) or None
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                denied = True
            except psutil.NoSuchProcess:
                continue
            with suppress(psutil.Error, OSError):
                user = p.username()
            snap.denied += denied
            snap.processes.append(
                ProcessInfo(info["pid"], info.get("ppid"), info.get("name") or "?", exe, cmd, user)
            )
        return snap


# ----------------------------------------------------------------- startup

RUN_KEYS = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
]
APPROVED = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
IFEO = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"


def _disabled_names(sub: str) -> set[str]:
    """Entries the user switched off in Task Manager (StartupApproved, odd first byte)."""
    out: set[str] = set()
    for hive in ("HKLM", "HKCU"):
        try:
            vals = read_values(f"{APPROVED}\\{sub}", hive) or {}
        except OSError:
            continue
        for name, v in vals.items():
            if isinstance(v, bytes) and v and v[0] & 1:
                out.add(name.lower())
    return out


class WindowsStartupProvider:
    def run_keys(self) -> Collected[AutostartEntry]:
        col: Collected[AutostartEntry] = Collected()
        off = _disabled_names("Run") | _disabled_names("Run32")
        for hive, key in RUN_KEYS:
            try:
                vals = read_values(key, hive)
            except PermissionError:
                col.denied += 1
                continue
            for name, cmd in (vals or {}).items():
                if name and isinstance(cmd, str):
                    col.items.append(
                        AutostartEntry(
                            "registry", f"{hive}\\{key}", name, cmd, enabled=name.lower() not in off
                        )
                    )
        return col

    def startup_folders(self) -> Collected[AutostartEntry]:
        col: Collected[AutostartEntry] = Collected()
        folders = [
            Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
            Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
            / r"Microsoft\Windows\Start Menu\Programs\StartUp",
        ]
        off = _disabled_names("StartupFolder")
        with _com() as client:
            shell = client.Dispatch("WScript.Shell")
            for folder in folders:
                if not folder.is_dir():
                    continue
                for f in sorted(folder.iterdir()):
                    if f.name.lower() == "desktop.ini" or not f.is_file():
                        continue
                    cmd = str(f)
                    if f.suffix.lower() == ".lnk":
                        try:
                            sc = shell.CreateShortcut(str(f))  # reads the .lnk, runs nothing
                            cmd = f'"{sc.TargetPath}" {sc.Arguments}'.strip()
                        except Exception:
                            col.denied += 1
                            continue
                    col.items.append(
                        AutostartEntry(
                            "startup_folder",
                            str(folder),
                            f.name,
                            cmd,
                            enabled=f.name.lower() not in off,
                        )
                    )
            shell = None
        return col

    def scheduled_tasks(self, cancel: Callable[[], None]) -> Collected[AutostartEntry]:
        col: Collected[AutostartEntry] = Collected()
        with _com() as client:
            svc = client.Dispatch("Schedule.Service")
            svc.Connect()

            def walk(folder: Any) -> None:
                cancel()
                for task in folder.GetTasks(1):  # 1 = include hidden tasks
                    try:
                        enabled = bool(task.Enabled)
                        for action in task.Definition.Actions:
                            if action.Type == 0:  # TASK_ACTION_EXEC
                                cmd = f'"{action.Path}" {action.Arguments or ""}'.strip()
                                col.items.append(
                                    AutostartEntry(
                                        "scheduled_task",
                                        str(task.Path),
                                        str(task.Name),
                                        cmd,
                                        enabled=enabled,
                                    )
                                )
                    except Exception:
                        col.denied += 1
                for sub in folder.GetFolders(0):
                    try:
                        walk(sub)
                    except Exception:
                        col.denied += 1

            walk(svc.GetFolder("\\"))
            svc = None
        return col

    def services(self, cancel: Callable[[], None]) -> Collected[AutostartEntry]:
        col: Collected[AutostartEntry] = Collected()
        for s in psutil.win_service_iter():
            cancel()
            try:
                d = s.as_dict()
            except (psutil.Error, OSError):
                col.denied += 1
                continue
            col.items.append(
                AutostartEntry(
                    "service",
                    d["name"],
                    d["name"],
                    d.get("binpath") or "",
                    auto_start=d.get("start_type") == "automatic",
                )
            )
        return col

    def winlogon(self) -> dict[str, str]:
        v = read_values(WINLOGON) or {}
        return {k: str(v[k]) for k in ("Shell", "Userinit") if k in v}

    def ifeo_debuggers(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for image in subkeys(IFEO):
            try:
                dbg = (read_values(f"{IFEO}\\{image}") or {}).get("Debugger")
            except PermissionError:
                continue
            if isinstance(dbg, str) and dbg.strip():
                out[image] = dbg
        return out

    def exists(self, path: str) -> bool:
        return Path(path).exists()


# ----------------------------------------------------------------- network


class WindowsNetworkProvider:
    def firewall_profiles(self) -> list[FirewallProfile]:
        rows = wmi.query(
            r"root\StandardCimv2",
            "SELECT Name,Enabled,DefaultInboundAction FROM MSFT_NetFirewallProfile",
        )
        return [
            FirewallProfile(
                str(r["Name"]), bool(r["Enabled"]), int(str(r.get("DefaultInboundAction") or 0))
            )
            for r in rows
        ]

    def connections(self) -> ConnectionSnapshot:
        snap = ConnectionSnapshot()
        procs: dict[int, tuple[str | None, str | None]] = {}
        for c in psutil.net_connections("inet"):
            pid = c.pid
            if pid is not None and pid not in procs:
                name = exe = None
                try:
                    p = psutil.Process(pid)
                    name = p.name()
                    exe = p.exe() or None
                except (psutil.Error, OSError):
                    pass
                procs[pid] = (name, exe)
            name, exe = procs.get(pid, (None, None)) if pid is not None else (None, None)
            if name is None:
                snap.unattributed += 1
            snap.connections.append(
                Connection(
                    c.laddr.ip if c.laddr else "",
                    c.laddr.port if c.laddr else 0,
                    c.raddr.ip if c.raddr else None,
                    c.raddr.port if c.raddr else None,
                    c.status,
                    pid,
                    name,
                    exe,
                )
            )
        return snap


# ---------------------------------------------------------------- accounts


class WindowsAccountProvider:
    def local_users(self) -> list[LocalUser]:
        rows = wmi.query(
            CIMV2,
            "SELECT Name,SID,Disabled,PasswordRequired,PasswordExpires,Lockout "
            "FROM Win32_UserAccount WHERE LocalAccount=True",
        )
        return [
            LocalUser(
                str(r["Name"]),
                str(r["SID"]),
                bool(r["Disabled"]),
                bool(r["PasswordRequired"]),
                bool(r["PasswordExpires"]),
                bool(r.get("Lockout")),
            )
            for r in rows
        ]

    def administrators(self) -> list[GroupMember]:
        groups = wmi.query(
            CIMV2,
            "SELECT Name,Domain FROM Win32_Group WHERE LocalAccount=True AND SID='S-1-5-32-544'",
        )
        if not groups:
            raise ComponentUnavailableError("local Administrators group not found")
        g = groups[0]
        name = str(g["Name"]).replace("'", "\\'")
        dom = str(g["Domain"]).replace("'", "\\'")
        rows = wmi.query(
            CIMV2,
            f"ASSOCIATORS OF {{Win32_Group.Domain='{dom}',Name='{name}'}} "
            "WHERE AssocClass=Win32_GroupUser Role=GroupComponent",
        )
        return [
            GroupMember(str(r.get("Domain") or ""), str(r.get("Name") or ""), "GroupType" in r)
            for r in rows
        ]


# ------------------------------------------------------------------ config


class WindowsConfigProvider:
    def read_values(self, key: str) -> dict[str, object] | None:
        return read_values(key)

    def system_volume_protection(self) -> VolumeProtection | None:
        drive = os.environ.get("SYSTEMDRIVE", "C:")
        rows = wmi.query(
            r"root\CIMV2\Security\MicrosoftVolumeEncryption",
            "SELECT DriveLetter,ProtectionStatus FROM Win32_EncryptableVolume",
        )
        for r in rows:
            if str(r.get("DriveLetter") or "").upper() == drive.upper():
                return VolumeProtection(drive, r.get("ProtectionStatus") == 1)
        return None


# --------------------------------------------------------------- event log

_EV_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
ERROR_ACCESS_DENIED = 5
ERROR_EVT_CHANNEL_NOT_FOUND = 15007


def parse_events(xml_text: str) -> list[EventRecord]:
    """Parse ``wevtutil qe /f:xml /e:Events`` output (local, read-only data)."""
    root = ET.fromstring(xml_text)  # noqa: S314 - output of the OS tool, no external entities
    out: list[EventRecord] = []
    for e in root.iter(f"{_EV_NS}Event"):
        eid_el = e.find(f"{_EV_NS}System/{_EV_NS}EventID")
        tc = e.find(f"{_EV_NS}System/{_EV_NS}TimeCreated")
        when = None
        if tc is not None and tc.get("SystemTime"):
            try:
                when = datetime.fromisoformat(str(tc.get("SystemTime")).replace("Z", "+00:00"))
            except ValueError:
                when = None
        data = {
            d.get("Name") or f"_{i}": (d.text or "") for i, d in enumerate(e.iter(f"{_EV_NS}Data"))
        }
        if eid_el is not None and eid_el.text:
            out.append(EventRecord(int(eid_el.text), when, data))
    return out


class WindowsEventLogProvider:
    def __init__(self, runner: SafeProcessRunner | None = None) -> None:
        self._runner = runner or SafeProcessRunner()

    def query(
        self, log: str, event_ids: tuple[int, ...], days: int, max_events: int
    ) -> EventQueryResult:
        ids = " or ".join(f"EventID={i}" for i in event_ids)
        ms = days * 86_400_000
        xpath = f"*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
        res = self._runner.run(
            "wevtutil",
            ["qe", log, f"/q:{xpath}", f"/c:{max_events + 1}", "/rd:true", "/f:xml", "/e:Events"],
            timeout=120,
        )
        if res.returncode == ERROR_ACCESS_DENIED:
            raise PermissionDeniedError(f"the {log} log requires administrator rights")
        if res.returncode == ERROR_EVT_CHANNEL_NOT_FOUND:
            raise ComponentUnavailableError(f"event log {log} does not exist")
        if res.returncode != 0:
            raise ComponentUnavailableError(f"wevtutil failed for {log} (exit {res.returncode})")
        events = parse_events(res.stdout or "<Events/>")
        return EventQueryResult(events[:max_events], truncated=len(events) > max_events)


# ----------------------------------------------------------- vulnerability

REBOOT_KEYS = {
    "Windows Update": r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update"
    r"\RebootRequired",
    "Component servicing": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"
    r"\RebootPending",
}


def parse_qfe_date(value: object) -> date | None:
    """Win32_QuickFixEngineering.InstalledOn: 'M/D/YYYY' or a hex FILETIME on some systems."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    try:
        if "/" in v:
            m, d, y = (int(x) for x in v.split("/"))
            return date(y, m, d)
        ft = int(v, 16)
        return (datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=ft // 10)).date()
    except ValueError:
        return None


class WindowsVulnerabilityProvider:
    def hotfixes(self) -> list[Hotfix]:
        rows = wmi.query(CIMV2, "SELECT HotFixID,InstalledOn FROM Win32_QuickFixEngineering")
        return [Hotfix(str(r.get("HotFixID") or ""), parse_qfe_date(r.get("InstalledOn")))
                for r in rows]  # fmt: skip

    def reboot_pending(self) -> list[str]:
        out = []
        for label, key in REBOOT_KEYS.items():
            try:
                if subkeys(key) or read_values(key) is not None:
                    out.append(label)
            except PermissionError:
                continue
        return out

    def installed_software(self, cancel: Callable[[], None]) -> Partial[SoftwareInfo]:
        from albiz.platform.windows.inventory import WindowsInventoryProvider

        return WindowsInventoryProvider().installed_software(cancel)


# ------------------------------------------------------------------ server


class WindowsServerProvider:
    def features(self) -> list[str]:
        rows = wmi.query(CIMV2, "SELECT Name FROM Win32_ServerFeature")
        return [str(r.get("Name") or "") for r in rows]

    def shares(self) -> list[Share]:
        rows = wmi.query(CIMV2, "SELECT Name,Path,Type FROM Win32_Share")
        return [Share(str(r.get("Name") or ""), str(r.get("Path") or "")) for r in rows]

    def service_state(self, name: str) -> tuple[str, str] | None:
        try:
            d = psutil.win_service_get(name).as_dict()
        except psutil.NoSuchProcess:
            return None
        return str(d.get("status") or "unknown"), str(d.get("start_type") or "unknown")

    def read_values(self, key: str) -> dict[str, object] | None:
        return read_values(key)
