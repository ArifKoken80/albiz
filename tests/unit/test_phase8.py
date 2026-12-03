"""Phase 8: vulnerability, file integrity, server profile. Synthetic data only."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import pytest
from tests.fakes import SCENARIOS

from albiz.application.orchestrator import ScanOrchestrator
from albiz.application.tasks import TaskContext
from albiz.domain.enums import (
    Confidence,
    CoverageState,
    FindingKind,
    ScanProfileKind,
    Severity,
    SupportStatus,
)
from albiz.domain.models import ModuleResult, ScanProfile, ScanSession
from albiz.modules.file_integrity import CRITICAL, FileIntegrityModule, parse_hosts
from albiz.modules.inventory import Partial, SoftwareInfo
from albiz.modules.server_profile import K_LSA, K_NTDS, K_SMB_SERVER, ServerProfileModule, Share
from albiz.modules.vulnerability import Hotfix, VulnerabilityModule, load_eol_list
from albiz.platform.lifecycle import LifecycleResult
from albiz.platform.windows.adapter import WindowsPlatformAdapter
from albiz.platform.windows.signatures import SignatureInfo

TODAY = date(2026, 12, 3)


def run(module: object, scenario: str = "win11_25h2_pro_limited_admin") -> ModuleResult:
    reg, nat = SCENARIOS[scenario]
    h = WindowsPlatformAdapter(reg, nat).host_info()
    mid = module.module_id  # type: ignore[attr-defined]
    profile = ScanProfile(
        kind=ScanProfileKind.CUSTOM,
        role=h.role,
        module_ids=(mid,),
        max_workers=1,
        low_impact=True,
    )
    s = ScanSession(host=h, profile=profile, albiz_version="t").authorize("tester")
    return ScanOrchestrator(s, {mid: lambda: module}).run(TaskContext()).results[0]  # type: ignore[arg-type,return-value]


def states(r: ModuleResult) -> dict[str, CoverageState]:
    return {c.check_id.split(".", 1)[1]: c.state for c in r.coverage}


def cats(r: ModuleResult) -> list[str]:
    return sorted(f.category for f in r.findings)


# ----------------------------------------------------------- vulnerability


@dataclass
class FakeVuln:
    fixes: list[Hotfix] = field(default_factory=lambda: [Hotfix("KB1", date(2026, 11, 20))])
    reboot: list[str] = field(default_factory=list)
    software: list[SoftwareInfo] = field(default_factory=list)

    def hotfixes(self) -> list[Hotfix]:
        return self.fixes

    def reboot_pending(self) -> list[str]:
        return self.reboot

    def installed_software(self, cancel: Callable[[], None]) -> Partial[SoftwareInfo]:
        return Partial(self.software, len(self.software), 0)


def lc(status: SupportStatus, days: int | None = None) -> Callable[[object], LifecycleResult]:
    res = LifecycleResult(
        status=status,
        product="Windows Test",
        end=date(2027, 1, 1),
        days_remaining=days,
        explanation="synthetic",
        table_reviewed_at=TODAY,
    )
    return lambda _ctx: res


def sw(name: str, version: str = "1.0") -> SoftwareInfo:
    return SoftwareInfo(name, version, "Vendor", "", "machine-64")


class TestVulnerability:
    def mod(self, fake: FakeVuln, status: SupportStatus = SupportStatus.SUPPORTED) -> object:
        return VulnerabilityModule(fake, lc(status, 20), today=lambda: TODAY)  # type: ignore[arg-type]

    def test_up_to_date_host(self) -> None:
        r = run(self.mod(FakeVuln(software=[sw("Mozilla Firefox"), sw("Python 3.12.10")])))
        assert not r.findings
        assert set(states(r).values()) == {CoverageState.COMPLETED}

    def test_eol_os_and_stale_updates(self) -> None:
        fake = FakeVuln(
            fixes=[Hotfix("KB1", date(2026, 8, 1)), Hotfix("KB2", None)], reboot=["Windows Update"]
        )
        r = run(self.mod(fake, SupportStatus.OUT_OF_SUPPORT))
        assert cats(r) == ["vuln_os_eol", "vuln_reboot_pending", "vuln_updates_stale"]
        eol = next(f for f in r.findings if f.category == "vuln_os_eol")
        assert eol.severity is Severity.CRITICAL and eol.kind is FindingKind.VULNERABILITY
        stale = next(f for f in r.findings if f.category == "vuln_updates_stale")
        assert stale.severity is Severity.HIGH and stale.confidence is Confidence.MEDIUM

    def test_unknown_lifecycle_is_partial(self) -> None:
        r = run(self.mod(FakeVuln(), SupportStatus.UNKNOWN))
        assert states(r)["os_support"] is CoverageState.PARTIAL and not r.findings

    def test_no_dates_is_partial(self) -> None:
        r = run(self.mod(FakeVuln(fixes=[Hotfix("KB1", None)])))
        assert states(r)["update_recency"] is CoverageState.PARTIAL

    def test_eol_software(self) -> None:
        soft = [
            sw("Adobe Flash Player 32 NPAPI"),
            sw("Python 2.7.18"),
            sw("Java 8 Update 401"),
            sw("Microsoft Office Professional Plus 2016"),
            sw("Microsoft Office LTSC 2024"),
        ]
        r = run(self.mod(FakeVuln(software=soft)))
        found = sorted(f.title for f in r.findings)
        assert found == [
            "Unsupported software installed: Adobe Flash Player",
            "Unsupported software installed: Microsoft Office 2016",
            "Unsupported software installed: Python 2",
        ]
        flash = next(f for f in r.findings if "Flash" in f.title)
        assert flash.severity is Severity.CRITICAL

    def test_eol_list_is_valid(self) -> None:
        reviewed, entries = load_eol_list()
        assert reviewed <= TODAY and len(entries) >= 10
        assert len({e.id for e in entries}) == len(entries)


# ---------------------------------------------------------- file integrity


@dataclass
class FakeVerifier:
    bad: dict[str, str] = field(default_factory=dict)

    def verify(self, paths: list[Path]) -> dict[str, object]:
        return {
            str(p): SignatureInfo(str(p), self.bad.get(p.name, "Valid"), "Catalog", None)
            for p in paths
        }


def fake_windows(root: Path) -> Path:
    """Synthetic Windows tree. The hosts file stays benign (see test_hosts_file)."""
    for rel in CRITICAL:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(f"synthetic {p.name}".encode())
    (root / r"System32\drivers\etc\hosts").write_text("# default\n")
    return root


def fi(root: Path, base: Path, verifier: FakeVerifier | None = None) -> FileIntegrityModule:
    return FileIntegrityModule(root, verifier or FakeVerifier(), base)


class TestFileIntegrity:
    def test_first_scan_creates_baseline_then_compares(self, tmp_path: Path) -> None:
        root, base = fake_windows(tmp_path / "Windows"), tmp_path / "baselines"
        r = run(fi(root, base))
        assert not r.findings
        assert states(r)["baseline"] is CoverageState.PARTIAL  # nothing to compare yet
        (saved,) = base.iterdir()
        assert json.loads(saved.read_text())["files"]
        r2 = run(fi(root, base))
        assert set(states(r2).values()) == {CoverageState.COMPLETED} and not r2.findings

    def test_change_is_reported_and_baseline_kept(self, tmp_path: Path) -> None:
        root, base = fake_windows(tmp_path / "Windows"), tmp_path / "baselines"
        run(fi(root, base))
        (root / r"System32\lsass.exe").write_bytes(b"tampered")
        for _ in range(2):  # stays reported: the baseline is not silently updated
            r = run(fi(root, base))
            assert cats(r) == ["integrity_baseline_changed"]

    def test_invalid_signature_and_sticky_keys(self, tmp_path: Path) -> None:
        root = fake_windows(tmp_path / "Windows")
        (root / r"System32\sethc.exe").write_bytes((root / r"System32\cmd.exe").read_bytes())
        r = run(fi(root, tmp_path / "b", FakeVerifier({"winlogon.exe": "HashMismatch"})))
        assert cats(r) == ["integrity_accessibility_backdoor", "integrity_signature"]
        bd = next(f for f in r.findings if f.category == "integrity_accessibility_backdoor")
        assert bd.severity is Severity.CRITICAL and "cmd.exe" in bd.title

    def test_hosts_file(self, tmp_path: Path) -> None:
        hosts = (
            "127.0.0.1 localhost\n0.0.0.0 telemetry.example.invalid\n"
            "0.0.0.0 update.microsoft.com\n203.0.113.5 www.virustotal.com # x\n"
        )
        # Not written at a ...\drivers\etc\hosts path: Defender would (rightly) flag it.
        fixture = tmp_path / "hosts-fixture.txt"
        fixture.write_text(hosts)
        root = fake_windows(tmp_path / "Windows")
        r = run(FileIntegrityModule(root, FakeVerifier(), tmp_path / "b", hosts_file=fixture))
        assert cats(r) == ["integrity_hosts_block", "integrity_hosts_redirect"]
        assert len(parse_hosts(hosts)) == 4

    def test_no_storage_and_no_verifier(self, tmp_path: Path) -> None:
        root = fake_windows(tmp_path / "Windows")
        r = run(FileIntegrityModule(root, None, None))
        st = states(r)
        assert st["signatures"] is CoverageState.UNSUPPORTED
        assert st["baseline"] is CoverageState.UNSUPPORTED


# ---------------------------------------------------------- server profile


@dataclass
class FakeServer:
    feats: list[str] = field(default_factory=lambda: ["Active Directory Domain Services"])
    share_list: list[Share] = field(
        default_factory=lambda: [Share("ADMIN$", r"C:\Windows"), Share("SYSVOL", r"C:\S")]
    )
    spooler: tuple[str, str] | None = ("stopped", "disabled")
    keys: dict[str, dict[str, object]] = field(
        default_factory=lambda: {
            K_SMB_SERVER: {"RequireSecuritySignature": 1},
            K_LSA: {"LmCompatibilityLevel": 5},
            K_NTDS: {"LDAPServerIntegrity": 2},
        }
    )

    def features(self) -> list[str]:
        return self.feats

    def shares(self) -> list[Share]:
        return self.share_list

    def service_state(self, name: str) -> tuple[str, str] | None:
        return self.spooler

    def read_values(self, key: str) -> dict[str, object] | None:
        return self.keys.get(key)


class TestServerProfile:
    def test_hardened_dc(self) -> None:
        r = run(ServerProfileModule(FakeServer()), "server_2022_dc")
        assert not r.findings
        assert set(states(r).values()) == {CoverageState.COMPLETED}

    def test_weak_dc(self) -> None:
        fs = FakeServer(
            spooler=("running", "automatic"),
            keys={K_LSA: {"LmCompatibilityLevel": 1}},
            share_list=[Share("Public", r"D:\Public")],
        )
        r = run(ServerProfileModule(fs), "server_2022_dc")
        assert cats(r) == [
            "server_ldap_signing",
            "server_ntlm",
            "server_print_spooler",
            "server_shares",
            "server_smb_signing",
        ]
        sp = next(f for f in r.findings if f.category == "server_print_spooler")
        assert sp.severity is Severity.HIGH and "domain controller" in sp.title

    def test_member_print_server_spooler_ok(self) -> None:
        fs = FakeServer(feats=["Print and Document Services"], spooler=("running", "automatic"))
        r = run(ServerProfileModule(fs), "server_2016")
        assert "server_print_spooler" not in cats(r)
        assert states(r)["ldap_signing"] is CoverageState.NOT_APPLICABLE


# ---------------------------------------------------------- real providers


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
class TestRealProviders:
    def test_qfe_and_reboot(self) -> None:
        from albiz.platform.windows.endpoint import WindowsVulnerabilityProvider, parse_qfe_date

        assert parse_qfe_date("11/2/2026") == date(2026, 11, 2)
        assert parse_qfe_date("01dc4d3e3b7a6c00") is not None
        assert parse_qfe_date("") is None
        p = WindowsVulnerabilityProvider()
        assert isinstance(p.hotfixes(), list) and isinstance(p.reboot_pending(), list)

    def test_server_provider_on_server(self) -> None:
        """CI runs on Windows Server 2025: this exercises the real server path there."""
        from albiz.platform.windows.endpoint import WindowsServerProvider

        p = WindowsServerProvider()
        shares = p.shares()
        assert any(s.name.upper() == "IPC$" for s in shares)
        assert p.service_state("NoSuchServiceAlbiz") is None
