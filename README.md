# Agent-Dep-Guard: A Release-Age Security Tool for Dependency Updates in AI Coding Agents

`agent-dep-guard` helps AI coding agents wait before installing very new
package versions. Attackers sometimes publish a bad version and get people
to install it within hours. Waiting a short time blocks many of those cases,
but it can also delay real security fixes. This project measures both sides.

Repository: <https://github.com/fahimraditya/agent-dep-guard>

![Cooldown trade-off: hijacks blocked vs CVE fixes delayed](results/cooldown_tradeoff.png)

## Main findings

- A **1-day wait blocks 7/7** fast 2026 hijacks, but delays **28.9% of PyPI
  CVE fixes**.
- A **14-day wait delays 51.1%** of CVE fixes, with no extra protection
  compared with the 1-day wait.

## Quickstart

```bash
git clone https://github.com/fahimraditya/agent-dep-guard.git
cd agent-dep-guard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Check a file before installing from it:
python prototype/policy_guard.py --file requirements.txt --cooldown-days 1
python prototype/policy_guard.py --file package.json --cooldown-days 3
python prototype/policy_guard.py --file .github/workflows/ci.yml
```

The checker prints `ALLOW_MATURE`, `ALLOW_CVE_BYPASS`, `BLOCK_COOLDOWN`
(with the hours left to wait), or `WARN_MUTABLE_TAG`. It exits with code
`1` if anything is blocked. To replay a past incident, add
`--simulate-now 2026-05-11T19:30:00Z`. To rebuild the results and chart
above, run `python scripts/simulate_cooldown.py`.

## Using `SKILL.md` with an AI coding agent

Load `SKILL.md` in OpenCode, Claude Code, or a similar agent. It tells the
agent to run the checker with `--cooldown-days 1` before any
`pip install` / `npm install` or edit to `requirements.txt` /
`package.json`, and not to install blocked versions automatically.

## Safety note

All checks are **read-only**. They only look up package information from
PyPI, npm, and OSV (results are cached in `data/raw_cache/`). Nothing is
installed or run from benchmark or incident packages. Incident times in
`data/incidents_2025_2026.csv` come from primary sources in UTC; empty
fields are left empty, never guessed. CI
(`.github/workflows/policy-guard.yml`) re-runs the 1-day check when
dependency files or workflows change.
