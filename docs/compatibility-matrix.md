# Platform Compatibility Matrix

**Status: planned. Nothing below is verified yet.** Each row becomes "verified"
only after tests on an isolated VM of that platform are executed and recorded.
Lifecycle dates as of December 2026 live in `src/albiz/data/lifecycle.json`
(evaluated at runtime, see [platform-detection.md](platform-detection.md)); they
will move into the signed intelligence package in Phase 12.

| Platform | Microsoft lifecycle | ALBIZ v1 plan | Verified |
|---|---|---|---|
| Windows 11 25H2 | Supported | Primary target | Detection verified on dev host (Pro); no VM yet |
| Windows 11 24H2 | Home/Pro ended Oct 2026; Ent/Edu supported | Supported; flag Home/Pro as out of support | No |
| Windows 10 22H2 | Mainstream ended 14 Oct 2025; consumer ESU ended Oct 2026; commercial ESU ongoing | Scannable; always reports "unsupported OS" unless ESU detected | No |
| Windows 10 Enterprise LTSC 2019 / 2021 | Jan 2029 / Jan 2027 | Supported | No |
| Windows Server 2016 | Extended support ends 12 Jan 2027 | Supported with end-of-support warning | No |
| Windows Server 2019 / 2022 / 2025 | Supported | Supported, read-only server profile | No |
| Windows Server 2012 R2 and older | Out of support | Not supported | — |
| Server Core (no GUI) | — | Future CLI mode | — |
| ARM64 | — | Not in v1 | — |

## Permission expectations (to be verified per platform)

| Data | Standard user | Administrator |
|---|---|---|
| OS/build, hostname | Yes | Yes |
| Defender status (`MSFT_MpComputerStatus`) | Yes (observed on Win11 25H2 dev host) | Yes |
| Defender exclusions | No | Yes |
| Security event log | No | Yes |
| Process paths of other users / services | Partial | Yes |
| Local accounts and groups | Mostly | Yes |
