# Platform Compatibility Matrix

**Status for 0.1.0: two platforms partly verified, the rest untested.** A row
becomes fully "verified" only after scans on an isolated VM of that platform are
executed and recorded.
Lifecycle dates as of December 2026 live in `src/albiz/data/lifecycle.json`
(evaluated at runtime, see [platform-detection.md](platform-detection.md)); they
will move into the signed intelligence package in Phase 12.

| Platform | Microsoft lifecycle | ALBIZ v1 plan | Verified |
|---|---|---|---|
| Windows 11 25H2 | Supported | Primary target | Partly: real quick scans (source and portable build), GUI start, self-check on the dev host (Pro, not a VM); remediation preview only, never applied |
| Windows 11 24H2 | Home/Pro ended Oct 2026; Ent/Edu supported | Supported; flag Home/Pro as out of support | No |
| Windows 10 22H2 | Mainstream ended 14 Oct 2025; consumer ESU ended Oct 2026; commercial ESU ongoing | Scannable; always reports "unsupported OS" unless ESU detected | No |
| Windows 10 Enterprise LTSC 2019 / 2021 | Jan 2029 / Jan 2027 | Supported | No |
| Windows Server 2016 | Extended support ends 12 Jan 2027 | Supported with end-of-support warning | No |
| Windows Server 2019 / 2022 | Supported | Supported, read-only server profile | No |
| Windows Server 2025 | Supported | Supported, read-only server profile | Partly: full test suite incl. Windows-only tests and the portable build smoke test (--version, --verify-install, --self-check) on the GitHub Actions runner; no interactive full scan |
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
