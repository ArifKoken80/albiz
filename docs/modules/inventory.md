# Module 1 — System Inventory

**Status:** implemented (Phase 4). Windows only.

## Responsibility

Describe what the host is, as evidence for later modules (vulnerability
matching, persistence audit, risk context). It raises only two findings.

## Checks

| Check id | Source | Coverage rules |
|---|---|---|
| `inventory.os` | platform adapter (`RtlGetVersion`, registry) | completed |
| `inventory.hardware` | `psutil` CPU, memory, boot time | completed / error |
| `inventory.storage` | `psutil.disk_partitions` + `disk_usage` (fixed volumes) | locked volumes are skipped and logged |
| `inventory.services` | `psutil.win_service_iter` | **partial** when some service details are denied (counts recorded) |
| `inventory.software` | `HKLM` 64/32-bit and `HKCU` `…\Uninstall` keys | partial when keys are unreadable |
| `inventory.security_products` | WMI `root\SecurityCenter2\AntiVirusProduct` | **not_applicable** on Windows Server; **unsupported** if WMI fails |

## Findings

| Finding | Severity / confidence | Why |
|---|---|---|
| Low free space on system volume (< 10%) | Low / High | Blocks updates, definitions and logging |
| No antivirus registered with Security Center (workstation) | High / **Medium** | Some managed products do not register; never raised if the query itself failed |

## Inputs and outputs

Input: the authorized session's `HostInfo`, a cancellation token and a progress
sink. Output: one `ModuleResult` with 6 coverage records, evidence (full
service and software lists) and 0–2 findings.

## Security and privacy

- Read-only: registry opened with `KEY_READ`, no WMI writes, no service control.
- No user files, browser data, credentials or document paths are collected.
  Installed-software entries are product metadata. Service account names are
  recorded because they matter for privilege analysis.
- COM is initialised per worker thread and torn down only after every COM
  reference is released.

## Testing

`tests/unit/test_scan.py` uses `FakeInventory`, with switchable failure modes:
permission denied, unavailable component, unexpected error, denied services,
low disk, no antivirus, server role and cancellation. A `@windows` test runs the
real provider on the host.

## Limitations

- Software inventory covers MSI/Uninstall-registered products only (not
  portable apps, Store apps or per-user installs of other users).
- Security Center can be absent or incomplete on managed or server systems.
- Service binary paths are recorded but not yet analysed (Phase 7).
