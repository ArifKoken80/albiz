# ALBIZ

**Portable Endpoint Security & Threat Assessment Platform**
*Inspect. Detect. Defend.*

> **Status: early development (Phase 1 — Foundation).** ALBIZ is **not** production-ready.
> No scanning capability exists yet. Do not rely on it to assess real systems.

ALBIZ is a defensive, USB-portable security assessment tool for authorized Windows
workstations and servers. It orchestrates established engines (Microsoft Defender,
YARA-X) and Windows system interfaces, and produces explainable, evidence-backed
findings with explicit scan coverage.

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

## Supported systems (planned, not yet verified)

See [docs/compatibility-matrix.md](docs/compatibility-matrix.md).

## Architecture

See [docs/architecture.md](docs/architecture.md).

## Development

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```powershell
uv sync
uv run pytest
uv run ruff check .
uv run mypy src
uv run albiz        # bootstrap only for now
```

Tests never use real malware samples; only synthetic fixtures.

## License

Apache-2.0. See [LICENSE](LICENSE).
