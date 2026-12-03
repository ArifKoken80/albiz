from datetime import date

import pytest
from tests.fakes import SCENARIOS, FakeRegistry

from albiz.application.catalog import MODULES, profile_modules
from albiz.application.compatibility import AlbizSupport, assess
from albiz.domain.enums import (
    ElevationType,
    PrivilegeLevel,
    ScanProfileKind,
    SupportStatus,
    TargetRole,
)
from albiz.domain.models import HostInfo
from albiz.platform.lifecycle import edition_channel, evaluate, load_bundled_table
from albiz.platform.windows.adapter import WindowsPlatformAdapter, derive_os_name

TODAY = date(2026, 12, 2)
TABLE = load_bundled_table()


def host(name: str) -> HostInfo:
    reg, native = SCENARIOS[name]
    return WindowsPlatformAdapter(reg, native).host_info()


class TestAdapter:
    def test_windows11_name_corrected_from_registry_lie(self) -> None:
        h = host("win11_25h2_pro_limited_admin")
        assert h.os_name == "Windows 11 Pro"
        assert h.os_build == "26200.7000"
        assert h.display_version == "25H2"
        assert h.role is TargetRole.WORKSTATION

    def test_windows10_name_kept(self) -> None:
        assert host("win10_22h2_pro").os_name == "Windows 10 Pro"

    def test_limited_admin_is_not_treated_as_admin(self) -> None:
        h = host("win11_25h2_pro_limited_admin")
        assert h.privilege is PrivilegeLevel.STANDARD
        assert h.elevation is ElevationType.LIMITED

    def test_server_and_domain_controller(self) -> None:
        h = host("server_2022_dc")
        assert h.role is TargetRole.SERVER and h.is_domain_controller
        assert h.os_name.startswith("Windows Server 2022")

    def test_server_core(self) -> None:
        h = host("server_2019_core")
        assert h.role is TargetRole.SERVER and h.is_server_core

    def test_registry_failure_degrades_gracefully(self) -> None:
        _, native = SCENARIOS["win10_22h2_pro"]
        h = WindowsPlatformAdapter(FakeRegistry({}, fail=True), native).host_info()
        assert h.os_build == "19045" and h.os_name == "Windows"

    @pytest.mark.parametrize(
        ("product", "build", "server", "expected"),
        [
            ("Windows 10 Pro", 22000, False, "Windows 11 Pro"),
            ("Windows 10 Pro", 19045, False, "Windows 10 Pro"),
            ("Windows Server 2025 Standard", 26100, True, "Windows Server 2025 Standard"),
            ("", 26100, True, "Windows Server"),
        ],
    )
    def test_derive_os_name(self, product: str, build: int, server: bool, expected: str) -> None:
        assert derive_os_name(product, build, server) == expected


class TestLifecycle:
    @pytest.mark.parametrize(
        ("scenario", "status", "product"),
        [
            ("win11_25h2_pro_limited_admin", SupportStatus.SUPPORTED, "Windows 11 25H2"),
            ("win11_24h2_home", SupportStatus.OUT_OF_SUPPORT, "Windows 11 24H2"),
            ("win11_24h2_enterprise_elevated", SupportStatus.SUPPORTED, "Windows 11 24H2"),
            ("win11_ltsc_2024", SupportStatus.SUPPORTED, "Windows 11 Enterprise LTSC 2024"),
            ("win10_22h2_pro", SupportStatus.OUT_OF_SUPPORT, "Windows 10 22H2"),
            ("win10_ltsc_2021", SupportStatus.ENDING_SOON, "Windows 10 Enterprise LTSC 2021"),
            ("server_2025_standard", SupportStatus.SUPPORTED, "Windows Server 2025"),
            ("server_2022_dc", SupportStatus.SUPPORTED, "Windows Server 2022"),
            ("server_2016", SupportStatus.ENDING_SOON, "Windows Server 2016"),
            ("server_2012r2", SupportStatus.OUT_OF_SUPPORT, "Windows Server 2012 R2"),
        ],
    )
    def test_status(self, scenario: str, status: SupportStatus, product: str) -> None:
        r = evaluate(host(scenario), TABLE, TODAY)
        assert (r.status, r.product) == (status, product)

    def test_same_build_different_products(self) -> None:
        """Build 26100 maps to three products depending on role and edition."""
        products = {
            evaluate(host(s), TABLE, TODAY).product
            for s in ("win11_24h2_home", "win11_ltsc_2024", "server_2025_standard")
        }
        assert len(products) == 3

    def test_unknown_build_is_never_supported(self) -> None:
        h = host("win10_22h2_pro").model_copy(update={"os_build": "99999.1"})
        r = evaluate(h, TABLE, TODAY)
        assert r.status is SupportStatus.UNKNOWN and r.end is None

    def test_win10_mentions_esu(self) -> None:
        assert "ESU" in evaluate(host("win10_22h2_pro"), TABLE, TODAY).explanation

    def test_stale_table_warns(self) -> None:
        r = evaluate(host("server_2022_dc"), TABLE, date(2028, 6, 1))
        assert "over a year old" in r.explanation

    @pytest.mark.parametrize(
        ("edition", "channel"),
        [("Core", "consumer"), ("Professional", "consumer"), ("Education", "enterprise"),
         ("EnterpriseS", "ltsc"), ("IoTEnterpriseS", "iot_ltsc")],
    )  # fmt: skip
    def test_edition_channel(self, edition: str, channel: str) -> None:
        assert edition_channel(edition) == channel

    def test_table_entries_unique(self) -> None:
        keys = [(e.role, e.build, e.channel) for e in TABLE.entries]
        assert len(keys) == len(set(keys))


class TestCompatibility:
    def test_limited_admin_gets_elevation_advice(self) -> None:
        r = assess(host("win11_25h2_pro_limited_admin"), TABLE, TODAY)
        assert r.albiz_support is AlbizSupport.SUPPORTED
        assert "Run as administrator" in r.elevation_advice
        assert r.limited_modules and all(m.reason for m in r.limited_modules)

    def test_elevated_has_no_limited_modules(self) -> None:
        r = assess(host("win11_24h2_enterprise_elevated"), TABLE, TODAY)
        assert not r.limited_modules

    def test_server_core_is_limited(self) -> None:
        r = assess(host("server_2019_core"), TABLE, TODAY)
        assert r.albiz_support is AlbizSupport.LIMITED

    def test_old_server_unsupported(self) -> None:
        r = assess(host("server_2012r2"), TABLE, TODAY)
        assert r.albiz_support is AlbizSupport.UNSUPPORTED
        assert "no longer receives security updates" in r.albiz_notes[0]

    def test_dc_note(self) -> None:
        r = assess(host("server_2022_dc"), TABLE, TODAY)
        assert any("Domain controller" in n for n in r.albiz_notes)

    def test_server_module_only_for_servers(self) -> None:
        ws = {m.spec.module_id for m in assess(host("win10_22h2_pro"), TABLE, TODAY).modules}
        sv = {m.spec.module_id for m in assess(host("server_2016"), TABLE, TODAY).modules}
        assert "server_profile" not in ws and "server_profile" in sv


class TestCatalog:
    def test_twelve_modules(self) -> None:
        assert len(MODULES) == 12
        # only modules that really exist may claim to be implemented
        assert {m.module_id for m in MODULES if m.implemented} == {
            "inventory",
            "defender_health",
            "malware",
            "process_audit",
            "startup_audit",
            "network_audit",
            "account_audit",
            "security_config",
            "event_log",
            "file_integrity",
            "vulnerability",
            "server_profile",
        }

    def test_profiles(self) -> None:
        quick_ws = profile_modules(ScanProfileKind.QUICK, TargetRole.WORKSTATION)
        quick_sv = profile_modules(ScanProfileKind.QUICK, TargetRole.SERVER)
        full_ws = profile_modules(ScanProfileKind.FULL, TargetRole.WORKSTATION)
        assert "server_profile" in quick_sv and "server_profile" not in quick_ws
        assert len(full_ws) == 11 and set(quick_ws) < set(full_ws)


@pytest.mark.windows
def test_real_host() -> None:
    import sys

    if sys.platform != "win32":
        pytest.skip("requires Windows")
    from albiz.platform import get_platform_adapter

    h = get_platform_adapter().host_info()
    assert h.os_name.startswith("Windows")
    assert int(h.os_build.split(".")[0]) >= 10240
    assert h.elevation is not ElevationType.UNKNOWN
