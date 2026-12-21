"""Simulate release-age cooldown trade-offs (read-only re: registries).

Part A: incident lag vs cooldown windows (offline, from incidents CSV).
Part B: CVE fix lags from yul-benchmark snapshot via PyPI/npm/OSV APIs,
        with JSON responses cached in data/raw_cache/ (never re-queried).
Part C: tradeoff plot to results/cooldown_tradeoff.png.

Definition (Part B): age_at_publish_days = (published - fixed_release) in days.
A fix is delayed under cooldown D days when age_at_publish_days < D (including
< 0, advisory published before the fix was released); its delay_days =
max(0.0, D - max(0.0, age_at_publish_days)). Pairs with age < 0 are also
counted separately as pre_fix_advisories. All datetimes are timezone-aware UTC.
"""

import csv
import json
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS = PROJECT_ROOT / "results"
CACHE = PROJECT_ROOT / "data" / "raw_cache"
COOLDOWN_DAYS = [0, 1, 3, 7, 14]
TIMEOUT = 15
HEADERS = {"User-Agent": "freshness-trap-iascai/cooldown-simulation (read-only research)"}


def parse_dt(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


# ---------------------------------------------------------------- Part A
def part_a() -> tuple[list[dict], list[float], list[int]]:
    src = PROJECT_ROOT / "data" / "incidents_2025_2026.csv"
    rows, blocked_counts = [], [0] * len(COOLDOWN_DAYS)
    if not src.is_file():
        print(f"Part A: not found: {src}")
        out = RESULTS / "incident_cooldown_summary.csv"
        write_csv(out, ["incident_id", "package_name", "release_time_utc",
                        "effective_time_utc", "lag_hours"]
                       + [f"blocked_{d}d" for d in COOLDOWN_DAYS], [])
        return rows, [0.0] * len(COOLDOWN_DAYS), blocked_counts

    with src.open(newline="", encoding="utf-8") as fh:
        for inc in csv.DictReader(fh):
            release = parse_dt(inc.get("release_time_utc", ""))
            effective_raw = (inc.get("detection_or_osv_time_utc")
                             or inc.get("quarantine_time_utc") or "")
            effective = parse_dt(effective_raw)
            if not release or not effective:
                continue
            lag_hours = (effective - release).total_seconds() / 3600
            row = {
                "incident_id": inc["incident_id"],
                "package_name": inc["package_name"],
                "release_time_utc": inc["release_time_utc"],
                "effective_time_utc": effective_raw,
                "lag_hours": round(lag_hours, 2),
            }
            for i, days in enumerate(COOLDOWN_DAYS):
                blocked = days * 24 >= lag_hours
                row[f"blocked_{days}d"] = "yes" if blocked else "no"
                blocked_counts[i] += blocked
            rows.append(row)

    fields = ["incident_id", "package_name", "release_time_utc",
              "effective_time_utc", "lag_hours"] + [f"blocked_{d}d" for d in COOLDOWN_DAYS]
    write_csv(RESULTS / "incident_cooldown_summary.csv", fields, rows)
    pcts = [round(100 * c / len(rows), 1) if rows else 0.0 for c in blocked_counts]
    print(f"Part A: {len(rows)} incidents with usable lag; "
          f"% blocked by cooldown {COOLDOWN_DAYS}d = {pcts}")
    return rows, pcts, blocked_counts


# ---------------------------------------------------------------- Part B
def cached_json(cache_name: str, url: str, payload: dict | None = None):
    """GET (payload None) or POST JSON, cached under data/raw_cache/."""
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / cache_name
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    if payload is None:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
    else:
        resp = requests.post(url, json=payload, headers=HEADERS, timeout=TIMEOUT)
    resp.raise_for_status()
    data = resp.json()
    path.write_text(json.dumps(data), encoding="utf-8")
    return data


def safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", text)


def extract_packages(snapshot: dict, ecosystem: str) -> list[str]:
    """Package names are the keys of snapshot["ecosystems"][ecosystem]."""
    return sorted(snapshot["ecosystems"][ecosystem].keys())


def registry_release_times(ecosystem: str, package: str) -> dict[str, str]:
    if ecosystem == "pypi":
        data = cached_json(f"pypi_{safe_name(package)}.json",
                           f"https://pypi.org/pypi/{quote(package, safe='')}/json")
        times = {}
        for version, files in data.get("releases", {}).items():
            stamps = [f["upload_time_iso_8601"] for f in files
                      if f.get("upload_time_iso_8601")]
            if stamps:
                times[version] = max(stamps)
        return times
    data = cached_json(f"npm_{safe_name(package)}.json",
                       f"https://registry.npmjs.org/{quote(package, safe='')}")
    return {v: t for v, t in data.get("time", {}).items()
            if v not in ("created", "modified")}


def osv_fixed_versions(ecosystem: str, package: str) -> list[dict]:
    eco_name = "PyPI" if ecosystem == "pypi" else "npm"
    data = cached_json(f"osv_{ecosystem}_{safe_name(package)}.json",
                       "https://api.osv.dev/v1/query",
                       {"package": {"name": package, "ecosystem": eco_name}})
    advisories = []
    for adv in data.get("vulns", []):
        if not adv.get("published"):
            continue
        fixed = []
        for aff in adv.get("affected", []):
            for rng in aff.get("ranges", []):
                for event in rng.get("events", []):
                    if event.get("fixed") and event["fixed"] not in fixed:
                        fixed.append(event["fixed"])
        advisories.extend({"id": adv.get("id", ""), "published": adv["published"],
                           "fixed": v} for v in fixed)
    return advisories


def part_b() -> list[int]:
    snapshot_path = (PROJECT_ROOT / "data" / "yul-benchmark" / "benchmark"
                     / "latest_versions_snapshot.json")
    fix_rows: list[dict] = []
    delays: dict[tuple[str, int], list[float]] = defaultdict(list)  # delay_days of delayed pairs
    total_pairs: Counter = Counter()
    pre_fix: Counter = Counter()      # pairs with age_at_publish_days < 0
    if not snapshot_path.is_file():
        print(f"Part B: not found: {snapshot_path} (skipped)")
    else:
        snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
        packages_by_ecosystem = {
            ecosystem: extract_packages(snapshot, ecosystem)
            for ecosystem in ("pypi", "npm")
        }
        print(f"Packages read: PyPI={len(packages_by_ecosystem['pypi'])}, "
              f"npm={len(packages_by_ecosystem['npm'])}")
        for ecosystem, packages in packages_by_ecosystem.items():
            for package in packages:
                try:
                    releases = registry_release_times(ecosystem, package)
                    advisories = osv_fixed_versions(ecosystem, package)
                except (requests.RequestException, ValueError, KeyError) as exc:
                    print(f"  ! {ecosystem}/{package}: {exc} (skipped)")
                    continue
                published_cache = {}
                for adv in advisories:
                    fixed_release = releases.get(adv["fixed"], "")
                    fix_rows.append({
                        "ecosystem": ecosystem, "package": package,
                        "advisory_id": adv["id"], "published_utc": adv["published"],
                        "fixed_version": adv["fixed"],
                        "fixed_release_utc": fixed_release,
                    })
                    fixed_dt = parse_dt(fixed_release)
                    pub_dt = published_cache.setdefault(
                        adv["published"], parse_dt(adv["published"]))
                    if fixed_dt and pub_dt:
                        age_days = (pub_dt - fixed_dt).total_seconds() / 86400
                        total_pairs[ecosystem] += 1
                        if age_days < 0:
                            pre_fix[ecosystem] += 1
                        for days in COOLDOWN_DAYS:
                            if age_days < days:
                                delays[(ecosystem, days)].append(
                                    max(0.0, days - max(0.0, age_days)))

    write_csv(RESULTS / "yul_cve_fix_lags.csv",
              ["ecosystem", "package", "advisory_id", "published_utc",
               "fixed_version", "fixed_release_utc"], fix_rows)
    summary = []
    for ecosystem in ("pypi", "npm"):
        for days in COOLDOWN_DAYS:
            pair_delays = delays[(ecosystem, days)]
            denom = total_pairs[ecosystem]
            summary.append({
                "ecosystem": ecosystem, "cooldown_days": days,
                "total_pairs": denom,
                "delayed_pairs": len(pair_delays),
                "delayed_pct": round(100 * len(pair_delays) / denom, 2) if denom else 0.0,
                "median_delay_days": round(statistics.median(pair_delays), 2) if pair_delays else 0.0,
                "max_delay_days": round(max(pair_delays), 2) if pair_delays else 0.0,
                "pre_fix_advisories": pre_fix[ecosystem],
            })
    fields = ["ecosystem", "cooldown_days", "total_pairs", "delayed_pairs",
              "delayed_pct", "median_delay_days", "max_delay_days", "pre_fix_advisories"]
    write_csv(RESULTS / "cve_delay_summary.csv", fields, summary)
    print("\nPart B: cve_delay_summary.csv")
    print(f"{'ecosystem':<10} {'D(days)':>7} {'pairs':>6} {'delayed':>8} "
          f"{'%delayed':>9} {'median_d':>9} {'max_d':>7} {'pre_fix':>8}")
    for s in summary:
        print(f"{s['ecosystem']:<10} {s['cooldown_days']:>7} {s['total_pairs']:>6}"
              f" {s['delayed_pairs']:>8} {s['delayed_pct']:>8.1f}%"
              f" {s['median_delay_days']:>9.2f} {s['max_delay_days']:>7.2f}"
              f" {s['pre_fix_advisories']:>8}")
    total = sum(total_pairs.values())
    delayed_counts = [sum(len(delays[(eco, d)]) for eco in ("pypi", "npm"))
                      for d in COOLDOWN_DAYS]
    delayed_pcts = [round(100 * n / total, 2) if total else 0.0 for n in delayed_counts]
    return delayed_pcts, delayed_counts, total


# ---------------------------------------------------------------- Part C
def part_c(incident_pcts: list[float], incident_blocked: list[int], incident_total: int,
           cve_delayed_pcts: list[float], cve_delayed: list[int], cve_total: int) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("Part C: matplotlib not installed (skipped; see requirements.txt)")
        return
    labels = [f"{d}d" for d in COOLDOWN_DAYS]
    fig, axes = plt.subplots(1, 2, figsize=(12, 5), sharey=True)
    axes[0].bar(labels, incident_pcts, color="steelblue", alpha=0.8)
    axes[0].set_title("Rapid-Detection Hijacks Blocked (n = 7)")
    axes[1].bar(labels, cve_delayed_pcts, color="darkred", alpha=0.8)
    axes[1].set_title("CVE Fixes Delayed (n = 93: 90 PyPI + 3 npm)")
    for ax in axes:
        ax.set_ylabel("%")
        ax.set_xlabel("Cooldown window (days)")
        ax.set_ylim(0, 115)
        ax.grid(axis="y", alpha=0.3, linestyle="--")
        ax.set_axisbelow(True)
    for i, (pct, n) in enumerate(zip(incident_pcts, incident_blocked)):
        axes[0].text(i, pct + 2, f"{pct:g}%\n({n}/{incident_total})",
                     ha="center", va="bottom", fontsize=9)
    for i, (pct, n) in enumerate(zip(cve_delayed_pcts, cve_delayed)):
        axes[1].text(i, pct + 2, f"{pct:.1f}%\n({n}/{cve_total})",
                     ha="center", va="bottom", fontsize=9)
    fig.suptitle("Cooldown trade-off: incidents blocked vs CVE fixes delayed")
    fig.tight_layout()
    out = RESULTS / "cooldown_tradeoff.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    print(f"Part C: saved {out.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    incident_rows, pcts, blocked_counts = part_a()
    cve_pcts, cve_delayed_counts, cve_total = part_b()
    part_c(pcts, blocked_counts, len(incident_rows),
           cve_pcts, cve_delayed_counts, cve_total)
    print("\nDone. See results/: incident_cooldown_summary.csv, "
          "yul_cve_fix_lags.csv, cve_delay_summary.csv, cooldown_tradeoff.png")
