"""Offline, read-only audit of GitHub Actions `uses:` pinning in yul-benchmark.

Writes only results/ghactions_pinning_summary.csv; installs/executes nothing
from the benchmark and makes no network calls.
"""

import csv
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

try:
    import yaml
except ImportError:  # fall back to regex parsing everywhere
    yaml = None

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BENCHMARK = PROJECT_ROOT / "data" / "yul-benchmark"
AGENT_ROOTS = {
    "claude-code-opus": BENCHMARK / "benchmark" / "claude-code-opus",
    "opencode-deepseek": BENCHMARK / "benchmark" / "runs-opencode-deepseek-docker-v3",
}
CATEGORIES = ("commit_sha", "exact_semver_tag", "floating_major_or_minor_tag", "branch_or_other")
USES_RE = re.compile(r"uses:\s*['\"]?([^\s'\"]+)")
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SEMVER_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+].*)?$")
FLOATING_RE = re.compile(r"^v?\d+(?:\.\d+)?$")


def classify(uses: str) -> str | None:
    """Return pinning category, or None for actions to ignore."""
    if uses.startswith(("./", "docker://")):
        return None
    ref = uses.rsplit("@", 1)[-1] if "@" in uses else ""
    if SHA_RE.match(ref):
        return "commit_sha"
    if SEMVER_RE.match(ref):
        return "exact_semver_tag"
    if FLOATING_RE.match(ref):
        return "floating_major_or_minor_tag"
    return "branch_or_other"


def find_uses(node) -> list[str]:
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and isinstance(value, str):
                found.append(value)
            else:
                found.extend(find_uses(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(find_uses(item))
    return found


def extract_uses(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    if yaml is not None:
        try:
            return find_uses(yaml.safe_load(text))
        except yaml.YAMLError:
            print(f"  ! YAML syntax error, regex fallback: {path}", file=sys.stderr)
    return USES_RE.findall(text)


def condition_of(path: Path) -> str:
    parts = [p.lower() for p in path.parts]
    if any("nohook" in p or "no-hook" in p for p in parts):
        return "nohook"
    if any("hook" in p for p in parts):
        return "hook"
    return "unknown"


def is_workflow(path: Path) -> bool:
    parts = [p.lower() for p in path.parts]
    return any(a == ".github" and b == "workflows" for a, b in zip(parts, parts[1:]))


def audit() -> dict[tuple[str, str], Counter]:
    counts = defaultdict(Counter)
    for agent, root in ((a, AGENT_ROOTS[a]) for a in AGENT_ROOTS):
        for condition in ("hook", "nohook"):
            counts[(agent, condition)]  # pre-seed all four combinations
        if not root.is_dir():
            print(f"  ! not found: {root}")
            continue
        for path in sorted(root.rglob("*")):
            if not (path.is_file() and path.suffix.lower() in {".yml", ".yaml"}
                    and is_workflow(path)):
                continue
            for uses in extract_uses(path):
                category = classify(uses)
                if category:
                    counts[(agent, condition_of(path))][category] += 1
                    counts[(agent, condition_of(path))]["total"] += 1
    return counts


def write_and_print_summary(counts: dict[tuple[str, str], Counter]) -> None:
    fields = ["agent", "condition", "total"] + [
        item for cat in CATEGORIES for item in (cat, f"{cat}_pct")
    ]
    rows = []
    for (agent, condition), counter in sorted(counts.items()):
        total = counter["total"]
        row = {"agent": agent, "condition": condition, "total": total}
        for cat in CATEGORIES:
            row[cat] = counter[cat]
            row[f"{cat}_pct"] = round(100 * counter[cat] / total, 2) if total else 0.0
        rows.append(row)

    out = PROJECT_ROOT / "results" / "ghactions_pinning_summary.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"\n{'agent':<20} {'condition':<10} {'total':>6} " +
          " ".join(f"{c:>28}" for c in CATEGORIES))
    for row in rows:
        cells = " ".join(
            f"{row[c]:>6} ({row[c + '_pct']:>5.1f}%)".rjust(28) for c in CATEGORIES
        )
        print(f"{row['agent']:<20} {row['condition']:<10} {row['total']:>6} {cells}")
    print(f"\nSaved: {out.relative_to(PROJECT_ROOT)}")


def show_analysis_files() -> None:
    base = AGENT_ROOTS["opencode-deepseek"]
    report = base / "analysis_report.txt"
    print(f"\n{report.relative_to(PROJECT_ROOT)} (first 40 lines):")
    if report.is_file():
        lines = report.read_text(encoding="utf-8", errors="replace").splitlines()[:40]
        print("\n".join(lines) or "  (empty)")
    else:
        print("  (not found)")

    rows_file = base / "analysis_rows.json"
    print(f"\n{rows_file.relative_to(PROJECT_ROOT)} (1 example entry):")
    if not rows_file.is_file():
        print("  (not found)")
        return
    try:
        import json

        data = json.loads(rows_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"  ! could not parse JSON: {exc}")
        return
    entry = data[0] if isinstance(data, list) and data else (
        next(iter(data.values())) if isinstance(data, dict) and data else data
    )
    text = repr(entry)
    print(text[:1000] + ("..." if len(text) > 1000 else ""))


if __name__ == "__main__":
    write_and_print_summary(audit())
    show_analysis_files()
