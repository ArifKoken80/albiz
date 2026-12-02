# Platform Detection

Implemented in `albiz.platform.windows`. Read-only: nothing is written to the
registry or the system.

## Sources

| Fact | Source | Notes |
|---|---|---|
| Major/minor/build, product type | `RtlGetVersion` (ntdll) | Not affected by the manifest-based version lie of `GetVersionEx` |
| Workstation / server / DC | `wProductType` (1/3/2), cross-checked with `InstallationType` | |
| Product name, edition, display version, UBR | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (64-bit view) | Windows 11 still reports `ProductName = "Windows 10 …"`; corrected from build ≥ 22000 |
| Server Core | `InstallationType = "Server Core"` | |
| Elevation | Token `TokenElevation` and `TokenElevationType` | Distinguishes elevated admin, **non-elevated admin (UAC-limited)** and standard user |
| Architecture | `PROCESSOR_ARCHITEW6432` / `platform.machine()` | Reports the real OS architecture from 32-bit processes |

If the registry cannot be read, detection degrades (generic name, build from
`RtlGetVersion`) instead of failing.

## Lifecycle

`src/albiz/data/lifecycle.json` maps (role, build, servicing channel) to an
end-of-support date. The channel comes from the edition, because one build can
be several products (build 26100 = Windows 11 24H2, Enterprise LTSC 2024 and
Windows Server 2025).

| Edition IDs | Channel |
|---|---|
| Core, CoreSingleLanguage, Professional, ProfessionalWorkstation, ProfessionalEducation | consumer (24 months) |
| Enterprise, Education, IoTEnterprise | enterprise (36 months) |
| EnterpriseS | LTSC |
| IoTEnterpriseS | IoT LTSC |

Rules: no matching record → `unknown` (never `supported`); within 180 days of
end → `ending_soon`; data older than a year adds a warning. Windows 10 22H2
reports `out_of_support` with a note that ESU may apply, because ESU enrollment
is not yet verifiable.

## Permission model

Each module in `albiz.application.catalog` declares `none`, `partial` or
`required` administrator need with a reason. Before a scan, the New Scan page
shows which selected modules will be limited by the current rights and, for a
non-elevated administrator, how to elevate. ALBIZ never elevates itself.

## Verification status

Detection logic is covered by recorded fixtures for 11 platform scenarios
(`tests/fakes.py`). Real-host verification so far: Windows 11 Pro 25H2 (dev
machine) and the GitHub Actions `windows-latest` runner. No isolated-VM
verification has been done yet.
