# Agent-Dep-Guard: A Release-Age Security Tool for Dependency Updates in AI Coding Agents

`agent-dep-guard`, the code for the study *The Freshness Trap*, measures the
security trade-off between latest-only dependency policies for AI coding
agents and minimum release-age cooldowns.

[![Policy Guard](https://github.com/fahimraditya/agent-dep-guard/actions/workflows/policy-guard.yml/badge.svg?branch=main)](https://github.com/fahimraditya/agent-dep-guard/actions/workflows/policy-guard.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Key result

![Bar chart with two panels across cooldown windows of 0, 1, 3, 7 and 14 days. Left: percentage of the seven rapid-detection hijack incidents blocked, 0 percent at 0 days and 100 percent from 1 day onward. Right: percentage of CVE fixes delayed, which rises with the cooldown window.](results/cooldown_tradeoff.png)

| Cooldown | Rapid-detection incidents blocked (n = 7) | PyPI CVE fixes delayed (n = 90) | Median delay (days) |
|---|---|---|---|
| 0 days | 0/7 (0%) | 5/90 (5.6%) | 0.00 |
| 1 day | 7/7 (100%) | 26/90 (28.9%) | 0.89 |
| 14 days | 7/7 (100%) | 46/90 (51.1%) | 13.73 |

At 0 days, the 5 PyPI pairs with `age_at_publish_days < 0` still meet the
`< D` delay rule and count as delayed, but their delay is 0 days. The npm
advisory sample has n = 3 and shows 0 delayed pairs at every window.

The 7/7 figure applies only to the seven rapid-detection incidents in this
dataset. It is not a general protection estimate. For these incidents, 14
days adds no protection over 1 day.

## Quickstart

```bash
git clone https://github.com/fahimraditya/agent-dep-guard.git
cd agent-dep-guard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Check dependency files before installing from them:
python prototype/policy_guard.py --file requirements.txt --cooldown-days 1
python prototype/policy_guard.py --file package.json --cooldown-days 3
python prototype/policy_guard.py --file .github/workflows/policy-guard.yml --cooldown-days 1

# Replay a check at a past UTC instant:
python prototype/policy_guard.py --file requirements.txt --cooldown-days 3 --simulate-now 2026-05-11T19:30:00Z
```

Options: `--file` (required), `--cooldown-days` (default `3`), and
`--simulate-now` (ISO-8601 UTC; default is the current UTC time).

## Example output and exit codes

TODO (owner): paste the real output of a quickstart run here. The layout below
is derived from `prototype/policy_guard.py`; values are placeholders, not a run.

```text
policy_guard  file=<path>  cooldown=<N>d  now=<UTC ISO-8601 timestamp>
PACKAGE                                       VERSION            RELEASE(UTC)            AGE(d)  STATUS
<package>                                     <version>          <release time UTC>      <days>  <STATUS>  (<detail>)
...
<N> entries checked, <M> blocked by cooldown.
```

Status values printed by the checker: `ALLOW_MATURE`, `ALLOW_CVE_BYPASS`,
`BLOCK_COOLDOWN`, `WARN_MUTABLE_TAG` (workflow files), `PINNED_SHA`
(workflow files), `ERROR`, `SKIP_UNSUPPORTED`, and `UNKNOWN`.

Exit codes from `main()`:

- `1`: at least one entry has status `BLOCK_COOLDOWN`.
- `0`: no entry has status `BLOCK_COOLDOWN` (other non-blocking statuses do
  not fail the run).
- `2`: the `--file` path does not exist, `--simulate-now` is not a valid
  timestamp, or argument parsing fails.

## Using `SKILL.md` with a coding agent

Load [`SKILL.md`](SKILL.md) in OpenCode, Claude Code, or a similar agent. It
tells the agent to run:

```bash
python prototype/policy_guard.py --file <file> --cooldown-days 1
```

before any `pip install` / `npm install` or edit to `requirements.txt` /
`package.json`, and not to auto-install blocked versions. Status meanings:

- `ALLOW_MATURE`: the release is at least the cooldown age.
- `BLOCK_COOLDOWN`: the release is younger than the cooldown and no CVE
  bypass applies; do not install, wait out the remaining hours or pin an
  older mature version.
- `ALLOW_CVE_BYPASS`: the release is young, but this exact version fixes a
  known OSV advisory.
- `WARN_MUTABLE_TAG`: a GitHub Actions `uses:` ref is not a 40-character
  commit SHA. This is a warning only.

## CI usage

[`.github/workflows/policy-guard.yml`](.github/workflows/policy-guard.yml)
runs on `push` and `pull_request` when `requirements.txt`, any
`**/package.json`, or `.github/workflows/**` changes. On `ubuntu-latest` it
checks out the repo, sets up Python 3.11, runs
`pip install -r requirements.txt`, then runs:

```bash
python prototype/policy_guard.py --file requirements.txt --cooldown-days 1
```

The job only checks `requirements.txt`; the `package.json` and workflow path
filters trigger the job but do not add further checker commands. The workflow
itself uses `actions/checkout@v4` and `actions/setup-python@v5`.

## Method and data

- **Incidents:** [data/incidents_2025_2026.csv](data/incidents_2025_2026.csv)
  holds 7 rapid-detection supply-chain incidents from 2026. 6 of the 7 have a
  valid provenance attestation; INC-01 has `provenance_signed = no`. An
  incident's lag is its effective time (detection/OSV time if present,
  otherwise quarantine time) minus release time. A cooldown of `D` days
  blocks it when `D * 24 >= lag_hours`.
  Per-incident details: [results/incident_cooldown_summary.csv](results/incident_cooldown_summary.csv).
- **CVE fix delays:** package names come from
  `data/yul-benchmark/benchmark/latest_versions_snapshot.json` (PyPI and npm).
  For each package, the scripts read release times from the PyPI or npm JSON
  API and advisory data from the OSV API (`https://api.osv.dev/v1/query`),
  caching responses under `data/raw_cache/`. For each `(advisory, fixed)`
  pair with `published_utc` and `fixed_release_utc`, it computes
  `age_at_publish_days = (published_utc - fixed_release_utc) / 86400`. A fix
  is delayed at cooldown `D` when `age_at_publish_days < D`; pairs with
  `age_at_publish_days < 0` are also counted as `pre_fix_advisories`.
  Per-pair data: [results/yul_cve_fix_lags.csv](results/yul_cve_fix_lags.csv).
  Summary: [results/cve_delay_summary.csv](results/cve_delay_summary.csv).
  The plotted percentages are in [results/cooldown_tradeoff.png](results/cooldown_tradeoff.png),
  produced by [scripts/simulate_cooldown.py](scripts/simulate_cooldown.py).
- `data/yul-benchmark/` and `data/raw_cache/` are excluded from git by
  `.gitignore`.

## SHA-pinning audit

This is an offline audit of GitHub Actions `uses:` references in two
yul-benchmark run directories, separate from the cooldown results. It covers
409 references in total and uses
[`scripts/audit_yul_offline.py`](scripts/audit_yul_offline.py).

| Agent run | Condition | `uses:` refs | Commit-SHA pinned |
|---|---|---|---|
| claude-code-opus | hook-assisted | 105 | 95 (90.48%) |
| claude-code-opus | no hook | 107 | 0 (0.0%) |
| opencode-deepseek | hook-assisted | 95 | 90 (94.74%) |
| opencode-deepseek | no hook | 102 | 0 (0.0%) |

Hook-assisted runs pinned 90.5%–94.7% of references to a commit SHA; runs
without hooks pinned 0.0%. Full breakdown:
[results/ghactions_pinning_summary.csv](results/ghactions_pinning_summary.csv).

## Limitations

- The incident sample has n = 7 and covers only rapid-detection incidents.
  It excludes slow or sleeper malware, so 7/7 is not a general protection
  claim.
- The npm advisory sample has n = 3. Its 0% delay result is too small to
  generalize.
- The evaluation replays cooldown windows by clock on pinned manifests. It
  does not run live transitive dependency resolution.
- `policy_guard.py` is read-only and never installs packages. It checks the
  release age of the versions named in the file; it does not resolve or
  judge transitive dependencies.
