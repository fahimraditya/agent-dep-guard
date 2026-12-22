# Contributing

## Reporting an incident

Open a GitHub issue with one incident per report and include:

- a proposed `incident_id` (`INC-NN`, next free number)
- `ecosystem` (`npm` or `PyPI`)
- `package_name` and `compromised_version`
- `release_time_utc` in UTC with a `Z` suffix
- `detection_or_osv_time_utc` and/or `quarantine_time_utc` in UTC, if known
- `provenance_signed` (`yes` or `no`)
- `source_url`: a primary source such as a vendor advisory, registry removal
  notice, maintainer postmortem, or OSV entry
- short `notes`

Rules:

- Fill in only values verified from the primary source. Leave unknown fields
  empty; do not guess dates, counts, or URLs. Mark open questions in `notes`
  with `TODO`.
- Use UTC for every timestamp.
- Link to reports; do not paste package code or malware samples.

## Proposing data corrections

Open an issue or pull request that cites the primary source and states the
old value and the new value. Change only the affected fields and leave
unrelated columns untouched. If a correction changes an input CSV, mention
which results in `results/` need to be regenerated; do not hand-edit result
CSV files or the chart without noting it.
