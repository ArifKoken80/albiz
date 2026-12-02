# Module 2 — Microsoft Defender Health

**Status:** implemented (Phase 5). Windows only.

## Responsibility

Assess Microsoft Defender Antivirus through Defender's own supported
interfaces, and optionally run an operator-approved quick scan. ALBIZ never
changes Defender preferences and never disables, bypasses or weakens Defender.

## Sources

| Data | Interface | Needs elevation |
|---|---|---|
| Engine/service state, real-time components, tamper protection, signature age, scan ages | WMI `root\Microsoft\Windows\Defender` `MSFT_MpComputerStatus` | No |
| Cloud protection, PUA protection | `MSFT_MpPreference` | No |
| Exclusions | `MSFT_MpPreference.Exclusion*` | **Yes**: non-admins get the string `N/A: Must be an administrator to view exclusions`, which ALBIZ treats as *permission denied*, never as an exclusion |
| Threat history | `MSFT_MpThreat` + `MSFT_MpThreatDetection` | Possibly; reported as *partial* when not elevated |
| Quick scan | `MpCmdRun.exe -Scan -ScanType 1` (allow-listed absolute path) | No (verified on Windows 11 25H2) |

## Checks and rules

| Check | Finding | Severity / confidence |
|---|---|---|
| `status` | Antivirus disabled (`AMServiceEnabled` or `AntivirusEnabled` false) | Critical / High |
| | Real-time protection off | High / High |
| | Real-time components off (behavior, IOAV, on-access), grouped | Medium / High |
| | Tamper protection off | Medium / High |
| | Signatures ≥ 3 days old or flagged out of date / ≥ 7 days | Medium / High, High / High → verdict **Detection engine outdated** |
| | Passive mode (another AV is primary) | Informational; dependent checks become *not applicable* |
| `scan_history` | No quick scan within 30 days (or never) | Low / High |
| `preferences` | Cloud protection off (`MAPSReporting=0`) | Medium / High |
| | PUA blocking off | Low / High |
| `exclusions` | Drive roots, staging folders (Temp, Downloads, AppData, Public), executable/script extensions, LOLBin processes | High / **Medium** (some exclusions are deliberate) |
| `quick_scan` (opt-in) | Exit code 2: threats found | High / High detection |
| `threat_history` | Unresolved threat (active, allowed, or remediation failed) | ≥ High / High **detection** → verdict *Threat detected* |
| | Previously remediated threat | Low / High, informational |

Each finding's explanation states the expected value, the observed value and why it matters.

## Quick scan workflow

- Off by default. Enabled with its own checkbox in New Scan (or
  `--defender-quick-scan`), separate from scan authorization.
- Runs before the threat-history check, so new detections are included.
- Cancellation calls `MpCmdRun -Scan -Cancel` first (killing the client alone can
  leave the scan running inside the Defender service), then terminates the
  client. Verified on the dev host: cancellation completed in 5.2 s and no
  `MpCmdRun` process was left behind.
- Timeout: `scan.defender_scan_timeout_s` (default 3600 s).

## Failure handling

If the Defender WMI namespace is missing (Defender removed on Server, or broken
WMI), checks are *unsupported* and **no findings are raised**: ALBIZ cannot claim
Defender is disabled when it could not look.

## Testing

`tests/unit/test_defender.py`: rule-level tests with values recorded from a real
host; module tests with `FakeDefender` (non-admin, elevated, missing Defender,
passive mode, active/resolved threats, outdated signatures, scan opt-in/order,
scan error codes); cancellable process tests (no pipe deadlock, cancel hook,
timeout); a `@windows` test reading real status.

## Limitations

- Third-party antivirus health is not assessed (only detected via Security Center).
- Threat history visibility for standard users is not fully characterised.
- Signature-age thresholds are fixed (planned to move to configuration).
- Full scans are not offered here; they belong to the malware analysis module.
