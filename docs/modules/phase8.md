# Modules 10–12: Vulnerability Assessment, File Integrity, Server Profile

**Status:** implemented in Phase 8, Windows only. All three modules are read-only on the host.

## Vulnerability assessment (`vulnerability`)

The module works offline. It reports only what it can state honestly without an
online catalogue. **It does not list missing patches or CVEs**; that arrives with
signed intelligence updates in Phase 12.

| Check | Source | Finding |
|---|---|---|
| OS support status | Bundled lifecycle table (Phase 3) | Out of support: Critical / High. Ending soon: Medium (informational). Unknown build: *partial* |
| Most recent update | `Win32_QuickFixEngineering.InstalledOn` | 35 days or more: Medium. 60 days or more: High. Confidence Medium, because some update types are not listed |
| Pending restart | `RebootRequired` and `RebootPending` registry keys | Low |
| Unsupported software | `data/eol_software.json`, matched against installed software | Severity comes from the list (Flash: Critical) |

The EOL list contains only well-documented end-of-support dates (Flash, Shockwave,
Silverlight, QuickTime, Python 2, Java 6/7, Office 2010–2019, SQL Server 2012/2014).
Its review date is recorded in the evidence.

## File integrity (`file_integrity`)

The module covers 21 critical files: core system binaries, shells, accessibility tools
and the hosts file.

1. **Hash:** SHA-256 of every file that is present.
2. **Signatures:** every Windows system binary must have a valid Microsoft
   (catalog) signature. Anything else is High / High.
3. **Accessibility replacement:** if `sethc`, `utilman`, `osk` or a similar tool has the
   same hash as `cmd.exe`, `powershell.exe`, `explorer.exe` or `taskmgr.exe`, the finding
   is **Critical / High**. This is the known logon-screen backdoor.
4. **Hosts file:**
   - Redirecting Microsoft, update or antivirus domains to another address: High / Medium.
   - Blocking those domains (mapping them to 0.0.0.0 or 127.x): Medium / Medium.
5. **Baseline:**
   - The baseline is stored on the ALBIZ media under `baselines/<hostname>.json`,
     never on the host. The folder is in `.gitignore`.
   - The first scan creates the baseline; the check is *partial* because there is nothing to compare yet.
   - When the Windows build changes, the baseline is renewed.
   - A detected change is **not** written into the baseline, so it keeps being reported
     until Windows is updated or the operator resets the baseline.

Limitation: the baseline file is not signed. Tampering on the USB stick is possible
until Phase 12.

## Server profile (`server_profile`, servers only)

| Check | Finding |
|---|---|
| Roles and features (`Win32_ServerFeature`) | Evidence only |
| Print Spooler running | On a domain controller: High / High. On a server without a print role: Medium / Medium |
| SMB signing not required | DC: High. Other servers: Medium |
| `LmCompatibilityLevel` below 3 (LM/NTLMv1 allowed) | High / High |
| LDAP signing not required (DCs only) | Medium / High |
| Non-default shares | Informational. Share and NTFS permissions are not evaluated |

## Verified

- **Development host** (Windows 11 25H2, not elevated):
  - All file-integrity checks completed.
  - First scan created the baseline; the second scan compared against it with 0 changes.
  - The newest update was from 2026-11-11, so there was no stale-updates finding.
  - No pending restart and no EOL software.
- **CI** (Windows Server 2025): the real server provider test runs there.
