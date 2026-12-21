# The Freshness Trap in AI Coding Agents

Evaluating release-age cooldown policies against provenance-bypassing supply
chain hijacks and delayed CVE fixes.

AI coding agents install the newest package versions instantly — which is
exactly what fast-moving supply chain hijacks exploit. This project measures
the trade-off: how much protection a release-age cooldown buys, and how many
legitimate CVE fixes it delays in return.

![Cooldown trade-off: hijack incidents blocked vs CVE fixes delayed](results/cooldown_tradeoff.png)

## Key findings (2025–2026 incident data)

- A **1-day cooldown blocks 7/7** of the rapid-detection hijack incidents,
  but delays **28.9% of PyPI CVE fixes**.
- A **14-day cooldown delays 51.1%** of CVE fixes **with no extra protection**
  over the 1-day window.

## CLI showcase: `prototype/policy_guard.py`

Read-only checker for dependency files before installing:

```bash
python prototype/policy_guard.py --file requirements.txt --cooldown-days 1
python prototype/policy_guard.py --file package.json --cooldown-days 3
python prototype/policy_guard.py --file .github/workflows/ci.yml
python prototype/policy_guard.py --file requirements.txt --cooldown-days 3 --simulate-now 2026-05-11T19:30:00Z
```

It prints `ALLOW_MATURE`, `ALLOW_CVE_BYPASS`, `BLOCK_COOLDOWN` (with remaining
hours), or `WARN_MUTABLE_TAG` (non-SHA GitHub Actions refs), and exits `1`
if anything is blocked.

## Using `SKILL.md` with an AI coding agent

`SKILL.md` is a skill file for OpenCode / Claude Code (and similar agents).
Load it in your agent session, and the agent is instructed to run
`policy_guard.py --cooldown-days 1` **before** any `pip install` /
`npm install` or edit to `requirements.txt` / `package.json`, and to obey
the checker's statuses instead of auto-installing blocked versions.

## Setup (manual)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scripts/simulate_cooldown.py   # regenerates results/ and the plot above
```

## Safety notes

- All checks are **read-only**: registry (PyPI/npm) and OSV lookups only,
  cached in `data/raw_cache/`. Nothing is installed or executed from
  benchmark/incident packages.
- Incident data in `data/incidents_2025_2026.csv` uses verified UTC
  timestamps from primary sources; unfilled fields stay empty, never guessed.
- CI (`.github/workflows/policy-guard.yml`) re-runs the 1-day guard on
  changes to dependency files and workflows.
