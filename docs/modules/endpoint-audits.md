# Modules 4–9: Endpoint Audits

**Status:** implemented in Phase 7, Windows only. Every check is read-only. Nothing is
stopped, disabled, deleted or changed. Shared logic lives in `modules/common.py`. The
Windows data sources live in `platform/windows/endpoint.py`.

Command lines can contain secrets. Before any command line is stored as evidence, it
goes through the log redactor and is cut to 512 characters.

## Process audit (`process_audit`)

The process list comes from psutil. A non-elevated session cannot read the path or command line
of system and service processes; the check is then *partial* and states the count.

| Indicator | Kind | Severity / confidence |
|---|---|---|
| System process name (svchost, lsass…) running outside the Windows folder | Suspicious | High / Medium |
| Name one character away from a system name (`svch0st.exe`) | Suspicious | Medium / Low |
| Running from Temp, Downloads, Public, Recycle Bin… | Suspicious | Medium / Low |
| Living-off-the-land command line (encoded/hidden PowerShell, IEX + download, mshta/rundll32/regsvr32 script, certutil download, bitsadmin) | Suspicious | Medium, or High if two or more patterns match / Medium |
| Invalid signature (HashMismatch, NotTrusted), or unsigned program in a staging folder | Suspicious | Medium |

Signatures are checked for executables outside the Windows folder, at most 200 per scan.

## Startup & persistence (`startup_audit`)

Sources:
- Run and RunOnce keys: HKLM, HKCU, WOW6432Node and the Policies keys.
- The two Startup folders. `.lnk` targets are read through `WScript.Shell`; nothing is run.
- Scheduled tasks, including hidden ones, read through the Task Scheduler COM API.
- Automatic-start services.
- The Winlogon `Shell` and `Userinit` values.
- Image File Execution Options `Debugger` values.

Entries the user disabled in Task Manager (StartupApproved) are not flagged.

| Indicator | Kind | Severity / confidence |
|---|---|---|
| Suspicious command line in an autostart entry | Suspicious | High / Medium |
| Autostart from a staging folder | Suspicious | Medium (High for a service) / Medium |
| Target file missing (not checked for scheduled tasks) | Informational | Low / Medium |
| Unquoted service path containing spaces | Vulnerability | Medium / Medium (folder permissions are not checked) |
| Extra program in Winlogon Shell or Userinit | Suspicious | High / Medium |
| IFEO debugger | Suspicious | Medium / Medium; High / High on accessibility tools such as sethc and utilman |

## Network audit (`network_audit`)

- **Firewall profiles** come from `MSFT_NetFirewallProfile`. A disabled profile, or a
  profile whose default inbound action is Allow, is a misconfiguration (High / High).
- **Listening sockets** come from psutil. Services such as Telnet, FTP, VNC, WinRM and
  databases that listen on a non-loopback address are flagged. Severity is Medium on a
  workstation and Low on a server. Firewall rules themselves are not evaluated.
- A program in a staging folder with network connections is flagged as Suspicious (Medium / Low).
- No packets are sent. Remote addresses are stored only for flagged connections.

## Accounts & privileges (`account_audit`)

Data comes from `Win32_UserAccount` (local accounts) and the members of the group with
SID S-1-5-32-544. Passwords and hashes are never read.

- Guest enabled: High / High.
- Built-in Administrator enabled: Medium / High.
- Enabled account with the "password not required" flag: High / Medium.
- Three or more active admin accounts: Informational.
- On a domain controller, both checks are *not applicable*.

## Security configuration (`security_config`)

| Check | Source | Finding |
|---|---|---|
| UAC | `EnableLUA`, `ConsentPromptBehaviorAdmin` | Off: High. Silent elevation: Medium |
| SMBv1 | `mrxsmb10` driver, `LanmanServer\SMB1` | Vulnerability, High / High |
| Remote Desktop | `fDenyTSConnections`, `UserAuthentication` | No NLA: High. Enabled on a workstation: Informational |
| Secure Boot | `SecureBoot\State` | Off: Medium. No UEFI state: *not applicable* plus an informational finding |
| BitLocker | `Win32_EncryptableVolume` (**admin only**) | System drive unprotected: Medium (Low on a server) |
| Credential protection | `WDigest\UseLogonCredential`, `Lsa\RunAsPPL(Boot)` | WDigest on: High. No LSA protection: Low / Medium |
| PowerShell 2.0 engine | `PowerShell\1\PowerShellEngine` | Low |
| LLMNR | `DNSClient\EnableMulticast` policy | Enabled: Low / Medium |

## Event log audit (`event_log`)

Logs are read with `wevtutil qe` (allow-listed path) over the last
`scan.event_log_days` days (default 7), at most 2000 events per log. If more events
match, the check is *partial*.

- **Security log (admin only):**
  - 1102 log cleared
  - 4625 failed logons (20 or more)
  - 4720 account created
  - 4732 member added to Administrators
- **System log:**
  - 104 log cleared
  - 7045 new service; High when the service binary is in a staging folder
- **Defender Operational log:** 5001, 5010 and 5012 (protection turned off)

Exit code 5 from wevtutil means *permission denied* and is never reported as "no events".

## Verified on the development host (Windows 11 25H2, not elevated)

- **Process audit:** 326 processes, 130 not fully readable (partial). VS Code's updater
  running from Temp was flagged (Medium / Low), which is the expected behaviour for an
  installer.
- **Startup audit:** 195 scheduled tasks read. One orphaned Run entry was found.
- **Security configuration:** Secure Boot reported off and LLMNR enabled. BitLocker:
  *permission denied*.
- **Event log:** Security log *permission denied*. System and Defender logs were read.
- **Timing:** the quick profile took about 27 s; the full profile, including malware
  analysis, took about 56 s.

## Limitations

- No file-permission (ACL) analysis, so unquoted-path findings have medium confidence.
- Password policy (`net accounts`) and domain accounts are not assessed.
- Firewall rules are not evaluated, only profile state and listening sockets.
- Scheduled-task COM handlers (non-exec actions) are not inspected.
- File integrity and vulnerability assessment moved to Phase 8.
