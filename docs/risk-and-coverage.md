# Risk and Coverage Engines (Phase 9)

Both engines are deterministic and explainable: every number can be traced back to
individual checks and findings. Code: `application/coverage.py` and `application/risk.py`.

## Weighted coverage

Coverage answers one question: how much of what was planned was actually checked?

Each check's weight is the module weight multiplied by the check's own weight. The
module weight is split across the module's applicable checks.

| Module | Weight |
|---|---|
| malware, defender_health | 3.0 |
| process_audit, startup_audit, security_config, vulnerability, server_profile | 2.0 |
| network_audit, account_audit, event_log, file_integrity | 1.5 |
| inventory (and any unknown module) | 1.0 |

| Check state | Credit |
|---|---|
| completed | 1.0 |
| partial with item counts | inspected / total |
| partial without counts | 0.5 |
| not applicable | excluded from both the credit and the total |
| skipped, permission denied, unsupported, error | 0 |

A module that was selected but is not implemented gets no credit for its full weight.
Every lost point is listed as a gap with its module, check, state and reason; the
largest gaps come first.

## Risk score (0–100)

The score is a **relative** indicator of how much attention a host needs. It is not a
probability of infection, and 0 does not mean "clean".

1. **Points per finding** = severity × confidence × kind.
   - Severity: critical 40, high 20, medium 8, low 3, informational 0.
   - Confidence: high 1.0, medium 0.7, low 0.4.
   - Kind: detection 1.0, suspicious 0.8, vulnerability 0.8, misconfiguration 0.6,
     informational 0.2.
2. **Duplicates count once.** A finding is a duplicate if it has the same category and
   affected resource as another, or if it rests only on evidence (`Evidence.dedup_key`)
   already counted in the same family.
3. **Factors.** Findings are grouped by category family (`process_*`, `config_*`, …).
   Inside a family the n-th finding counts `1/2^(n-1)`. Thirty low findings therefore
   cannot outweigh one serious finding (this is tested).
4. **Curve.** The raw sum becomes the score through `score = 100 · (1 − e^(−raw/50))`.
5. **Floors.**
   - A high-confidence detection: at least **70**.
   - A high-confidence critical finding: at least **60**.
6. **Confidence** of the assessment follows weighted coverage:
   - 85 % or more: high
   - 60 % or more: medium
   - below 60 %: low

The verdict (Threat detected, Suspicious indicators, Scan incomplete, …) keeps the
conservative rules from Phase 4. The score never changes the verdict.

## Example explanation (development host, quick profile)

> Relative risk 70/100 (not a probability of infection). Main factors: Malicious or
> suspicious files (+20); Security configuration (+5); Persistence / autostart (+0).
> Floor applied: a high-confidence detection sets a minimum of 70. Coverage 84%.
> Largest gaps: Exclusions (permission_denied); Running processes (partial); Threat
> history (partial). Assessment confidence: medium (based on coverage).

The detection in this example was real. Defender had flagged a synthetic hosts-file
fixture written by an ALBIZ test (`SettingsModifier:Win32/PossibleHostsFileHijack`).
The test was changed to stop writing such files.

## Limitations

- Module weights and points are expert judgement, documented here, not statistically
  calibrated.
- The score does not consider asset value or exposure (for example internet-facing or not).
