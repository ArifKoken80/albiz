# ALBIZ Architecture

## Layers

```
ui (PySide6)  ->  application (orchestrator, plan, approvals)  ->  domain
                                                                     ^
platform/windows, modules, detection, risk, coverage, evidence,      |
remediation, updates, reporting, persistence, infra  --- implement ports
```

Dependencies point inward. `albiz.domain` imports nothing from outer layers and
nothing Windows-specific. Outer layers implement the Protocols in
`albiz.domain.ports`, which keeps them replaceable and mockable.

## Core contract

Every scan module returns a `ModuleResult` containing findings, evidence and at
least one `CoverageRecord` — even on failure. This is enforced by validation, so
"nothing found" can never be confused with "nothing checked".

## Key invariants (enforced in code, covered by tests)

| Invariant | Where |
|---|---|
| Severity and confidence are separate axes | `Finding` |
| A `DETECTION` must cite evidence | `Finding._check` |
| Findings may only reference evidence in the same result | `ModuleResult._check` |
| Non-completed coverage must state a reason | `CoverageRecord._check` |
| Timestamps are timezone-aware UTC | `_require_aware` |
| Entities are immutable | `DomainModel.frozen` |
| No "clean" verdict exists | `AssessmentVerdict` |
| Server profiles are low-impact | `ScanProfile._server_defaults` |
| Update package paths cannot escape the package | `PackageFile._relative` |
| External programs: allow-listed absolute paths, no shell, timeouts | `infra.process` |
| Unknown config keys are errors | `infra.config` |
| Secrets are redacted from logs | `infra.logging_setup` |

## Scan execution

`ScanOrchestrator` (application layer) runs an **authorized** `ScanSession`.
Each module receives a `ScanContext` (host, cancellation token, progress sink)
and returns a `ModuleResult`. Inside modules, `ResultBuilder.check()` maps
exceptions to coverage states (`PermissionError` → permission_denied,
`ComponentUnavailableError` → unsupported, anything else → error), so a check can
never silently disappear. Unregistered modules become `unsupported`; crashing
modules become `error`; cancellation keeps finished work and marks the rest
`skipped`. The GUI runs the orchestrator in a `TaskWorker`; a task that returns
normally always delivers its result, including a cancelled scan's partial
results.

## Portable layout

All runtime paths derive from the application root (`ALBIZ.exe` directory, or
`ALBIZ_ROOT`), never from the host profile or `%TEMP%`. Packaging will use
PyInstaller **onedir** (onefile unpacks to host `%TEMP%`).
