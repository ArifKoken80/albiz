# ALBIZ

**Portable Endpoint Security & Threat Assessment Platform**
*Inspect. Detect. Defend.*

> **Status: 0.1.0 preview release.** ALBIZ is **not** production-ready. Read [docs/known-limitations.md](docs/known-limitations.md) before using it.
> Inventory, Defender health, malware analysis and the endpoint audits (processes,
> startup, network, accounts, security configuration, event logs), vulnerability
> assessment, file integrity and the server profile are implemented, with weighted
> coverage and an explainable risk score ([docs/risk-and-coverage.md](docs/risk-and-coverage.md)), saved as JSON/HTML/PDF reports with SHA-256 integrity files ([docs/reporting.md](docs/reporting.md)), and a small catalogue of approved, backed-up, reversible fixes ([docs/remediation.md](docs/remediation.md)). Extra rules come only from Ed25519-signed packages ([docs/updates.md](docs/updates.md)). It builds into a portable `ALBIZ.exe` folder that runs from a USB stick without installation ([docs/packaging.md](docs/packaging.md)). Do not rely on it to assess real systems.

ALBIZ is a defensive, USB-portable security assessment tool for authorized Windows
workstations and servers. It orchestrates established engines (Microsoft Defender,
YARA-X) and Windows system interfaces, and produces explainable, evidence-backed
findings with explicit scan coverage.

![ALBIZ dashboard](docs/screenshots/dashboard.png)

![New Scan authorization](docs/screenshots/new-scan.png)

![Scan progress](docs/screenshots/scan-progress.png)

*Screenshots use a synthetic test host.*

## Principles

- Defensive use only, on systems you are authorized to assess.
- No stealth, no persistence, no autorun, no silent changes to the host.
- Read-only by default. Any remediation needs explicit per-action approval.
- Never reports a host as "clean": results state what was checked, what was not,
  and with what confidence.

## Planned capabilities (v1)

System inventory, Defender health, malware analysis (Defender + YARA-X + SHA-256),
process / startup / network / account / configuration / event-log audits,
file integrity, vulnerability assessment, server profile, explainable risk
scoring, coverage reporting, JSON/HTML/PDF reports, signed offline/online rule
updates, assisted remediation. See [docs/roadmap.md](docs/roadmap.md).

## Download

Portable builds are attached to [GitHub Releases](https://github.com/ArifKoken80/albiz/releases)
as `ALBIZ-<version>-win64.zip` with a `.sha256` file. Unzip, check the hash, then run
`albiz-cli.exe --verify-install` and `ALBIZ.exe`. The executables are not
Authenticode-signed, so SmartScreen may warn.

## Supported systems (partly verified)

See [docs/compatibility-matrix.md](docs/compatibility-matrix.md) and
[docs/platform-detection.md](docs/platform-detection.md).

## Architecture

See [docs/architecture.md](docs/architecture.md).

## Development

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```powershell
uv sync
uv run pytest
uv run ruff check .
uv run mypy src
uv run albiz                # desktop application
uv run albiz --self-check   # headless startup self-check
uv run albiz --host-info    # platform, lifecycle and permission assessment
uv run albiz --scan quick --operator NAME --i-am-authorized   # headless read-only scan
uv run albiz --scan full --operator NAME --i-am-authorized --scan-path D:\Share   # + malware analysis of an extra folder
uv run albiz --verify-report reports\<folder>   # check a saved report against SHA256SUMS
#   add --defender-quick-scan to also run a Microsoft Defender quick scan
```

Tests never use real malware samples; only synthetic fixtures.

## License

Apache-2.0. See [LICENSE](LICENSE).
