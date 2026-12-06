<p align="center">
  <img src="docs/brand/albiz-hero.svg" alt="ALBIZ - Inspect. Detect. Defend. Portable, read-only security assessment for authorized Windows systems." width="100%">
</p>

<p align="center">
  <a href="https://github.com/ArifKoken80/albiz/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/ArifKoken80/albiz/ci.yml?branch=main&style=flat-square&label=CI&labelColor=18263a&color=b08d57"></a>
  <a href="https://github.com/ArifKoken80/albiz/releases"><img alt="Release" src="https://img.shields.io/github/v/release/ArifKoken80/albiz?include_prereleases&style=flat-square&labelColor=18263a&color=b08d57"></a>
  <img alt="Windows 10 / 11 / Server" src="https://img.shields.io/badge/Windows-10%20%7C%2011%20%7C%20Server-b08d57?style=flat-square&labelColor=18263a">
  <img alt="Python 3.12" src="https://img.shields.io/badge/Python-3.12-b08d57?style=flat-square&labelColor=18263a">
  <a href="LICENSE"><img alt="Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-b08d57?style=flat-square&labelColor=18263a"></a>
</p>

<p align="center">
  <b>Plug in a USB stick, assess a Windows machine, leave nothing behind.</b><br>
  ALBIZ checks a Windows workstation or server you are authorized to assess and explains,<br>
  with evidence, what it found, what it could not check, and how sure it is.
</p>

> [!IMPORTANT]
> **0.1.0 is a preview.** ALBIZ is not production-ready. Read the
> [known limitations](docs/known-limitations.md) before relying on any result.

<p align="center">
  <img src="docs/brand/albiz-pillars.svg" alt="Inspect, detect, defend" width="100%">
</p>

## Why ALBIZ

| | |
|---|---|
| **Never says "clean"** | Every report states what was checked, what was not, and why. Coverage is weighted and shown next to the risk score. |
| **Severity and confidence apart** | A high-severity finding can still be uncertain. ALBIZ keeps the two separate everywhere. |
| **Read-only by default** | Scans change nothing. Six reversible fixes exist, each needing approval, elevation, a backup and a verified result. |
| **Portable, traceless** | One folder, no installer, no service, no autorun. ALBIZ writes only inside its own folder. |
| **Established engines** | Microsoft Defender, YARA-X and Windows' own interfaces. ALBIZ orchestrates them; it does not invent a new antivirus. |
| **Trust you can verify** | Rule updates only with an Ed25519 signature; reports and program files with SHA-256 lists. |

## A look inside

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/dashboard.png" alt="Dashboard"><p align="center"><sub>Dashboard: host, verdict, coverage</sub></p></td>
    <td width="50%"><img src="docs/screenshots/new-scan.png" alt="New scan"><p align="center"><sub>New scan: plan, rights and explicit authorization</sub></p></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/findings.png" alt="Findings"><p align="center"><sub>Findings with evidence and a recommended action</sub></p></td>
    <td width="50%"><img src="docs/screenshots/risk.png" alt="Risk overview"><p align="center"><sub>Explainable risk and the coverage gaps behind it</sub></p></td>
  </tr>
</table>

<sub>Screenshots use a synthetic test host.</sub>

## How a scan works

```mermaid
flowchart LR
    A([Operator authorizes]) --> B[Plan<br/>modules + rights]
    B --> C{{Read-only checks}}
    C --> D[Inventory · Defender · Processes<br/>Startup · Network · Accounts<br/>Configuration · Event logs]
    C --> E[Malware analysis<br/>Defender · YARA-X · SHA-256]
    D & E --> F[Findings<br/>severity ≠ confidence]
    F --> G[Risk score<br/>+ weighted coverage]
    G --> H[(Report<br/>JSON · HTML · PDF<br/>+ SHA256SUMS)]
    G -. optional, approved .-> I[Reversible fix<br/>backup → apply → verify]
```

## Quick start

1. Download `ALBIZ-<version>-win64.zip` from [Releases](https://github.com/ArifKoken80/albiz/releases) and compare it with the `.sha256` file.
2. Unzip it to a USB stick or a local folder. Nothing is installed.
3. Check the program files, then start ALBIZ:

```powershell
.\albiz-cli.exe --verify-install   # program files match PROGRAM.SHA256SUMS
.\ALBIZ.exe                         # graphical interface
.\albiz-cli.exe --scan quick --operator NAME --i-am-authorized   # or headless
```

Run it as administrator for full coverage; without elevation ALBIZ still works
and tells you exactly which checks were limited. The executables are not
Authenticode-signed yet, so SmartScreen may warn.

The interface speaks English and Turkish (Türkçe arayüz), findings included; it
follows the Windows display language, or pick one under **Settings**. Reports stay
English as the evidence record.

## Principles

- Defensive use only, on systems you are authorized to assess.
- No stealth, no persistence, no autorun, no silent changes to the host.
- Inspected files are never executed. Tests never use real malware, only synthetic markers.
- Results never claim a host is clean.

## Documentation

| Topic | |
|---|---|
| [Architecture](docs/architecture.md) | Hexagonal core, platform adapters, modules |
| [Risk and coverage](docs/risk-and-coverage.md) | How the score and coverage are calculated |
| [Reporting](docs/reporting.md) | JSON/HTML/PDF bundle, integrity checks, comparing two scans |
| [Remediation](docs/remediation.md) | The fix catalogue and its safety rules |
| [Signed updates](docs/updates.md) | Package format, trust anchors, anti-rollback |
| [Packaging](docs/packaging.md) | Portable build and program integrity |
| [Security review](docs/security-review.md) | Threat model and issues fixed before release |
| [Compatibility](docs/compatibility-matrix.md) · [Known limitations](docs/known-limitations.md) | What is verified, and what is not |
| [Changelog](CHANGELOG.md) · [Roadmap](docs/roadmap.md) | |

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
uv run albiz --compare reports\<older> reports\<newer>   # what is new, resolved, not re-checked
#   add --defender-quick-scan to also run a Microsoft Defender quick scan
```

Tests never use real malware samples; only synthetic fixtures.

## Brand

The mark, a shield holding an eight-pointed Seljuk star with a lens at its
centre, is drawn in code from one geometry
([`src/albiz/ui/brand.py`](src/albiz/ui/brand.py)): the same shapes become the
application icon, the exe icon and the SVGs in [`docs/brand`](docs/brand)
(`uv run python tools/make_brand.py`).

## License

Apache-2.0. See [LICENSE](LICENSE).
