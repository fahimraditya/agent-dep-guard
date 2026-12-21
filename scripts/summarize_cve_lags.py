"""Summarize results/yul_cve_fix_lags.csv (read-only).

Prints totals per ecosystem, stats of (published - fixed_release) in days,
and the 5 rows whose diff lies in [0, 14] days (closest to 0 first) --
the most cooldown-sensitive CVE-fix candidates. All times UTC.
"""

import csv
import statistics
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CSV_PATH = PROJECT_ROOT / "results" / "yul_cve_fix_lags.csv"
LABELS = {"pypi": "PyPI", "npm": "npm"}


def parse_dt(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def main() -> None:
    if not CSV_PATH.is_file():
        print(f"Not found: {CSV_PATH} (run simulate_cooldown.py Part B first)")
        return
    with CSV_PATH.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    advisories: dict[str, set] = {}
    for row in rows:
        eco = LABELS.get(row["ecosystem"].lower(), row["ecosystem"])
        advisories.setdefault(eco, set()).add(row["advisory_id"])
    print(f"Total rows: {len(rows)}")
    for eco in ("PyPI", "npm"):
        print(f"  {eco}: {len(advisories.get(eco, set()))} advisories"
              f" ({sum(r['ecosystem'].lower() == eco.lower() for r in rows)} rows)")

    diffs = []  # (diff_days, row); diff = published - fixed_release
    for row in rows:
        published, fixed = parse_dt(row["published_utc"]), parse_dt(row["fixed_release_utc"])
        if published and fixed:
            diffs.append(((published - fixed).total_seconds() / 86400, row))
    if not diffs:
        print("No rows with both published_utc and fixed_release_utc; no stats.")
        return
    values = [d for d, _ in diffs]
    print(f"\npublished - fixed_release (days), n={len(values)} "
          f"(skipped {len(rows) - len(values)} rows missing a timestamp):")
    print(f"  min={min(values):.2f}  median={statistics.median(values):.2f}"
          f"  mean={statistics.mean(values):.2f}  max={max(values):.2f}")
    print(f"  <= 14 days: {sum(v <= 14 for v in values)}"
          f"   < 0 days: {sum(v < 0 for v in values)}")

    print("\n5 samples with diff in [0, 14] days (closest to 0 first):")
    samples = sorted((d, r) for d, r in diffs if 0 <= d <= 14)[:5]
    if not samples:
        print("  (none)")
    for diff, row in samples:
        print(f"  {diff:6.2f}d  {row['ecosystem']:<5} {row['package']:<25}"
              f" {row['advisory_id']:<18} fixed={row['fixed_version']:<12}"
              f" published={row['published_utc']} fixed_release={row['fixed_release_utc']}")


if __name__ == "__main__":
    main()
