---
name: policy-guard
description: Check release-age cooldown before installing or editing dependency files. Use before any pip/npm install or change to requirements.txt / package.json.
---

# Policy Guard Skill

Before running `pip install` / `npm install` (or any install command), and
before modifying `requirements.txt` or `package.json`, run the read-only
checker first:

```bash
python prototype/policy_guard.py --file <file> --cooldown-days 1
```

where `<file>` is the `requirements.txt` or `package.json` you are about to
install from or edit. Do not auto-install anything the checker blocks.

## Status meanings

| Status | Meaning | Action |
|---|---|---|
| `ALLOW_MATURE` | Release is at least `--cooldown-days` old. | Safe to proceed. |
| `BLOCK_COOLDOWN` | Release is younger than the cooldown and no CVE bypass applies. Exit code 1. | Do not install; wait out the remaining hours shown, or pin an older mature version. |
| `ALLOW_CVE_BYPASS` | Release is young, but this exact version fixes a known OSV advisory. | Allowed despite the cooldown (security fix urgency wins). |
| `WARN_MUTABLE_TAG` | GitHub Actions `uses:` ref is not a 40-char commit SHA (e.g. `@v4`, `@main`). | Warning only; pin to a full commit SHA to harden the workflow. |

Notes: the checker is read-only (registry/OSV lookups only, cached under
`data/raw_cache/`). Exit code `1` means at least one `BLOCK_COOLDOWN`;
`0` means everything passed. `--simulate-now <ISO-UTC>` replays a check as
of a historical instant (e.g. during a past incident's live window).
