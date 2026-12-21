"""Inspect the local yul-benchmark checkout (read-only).

Lists the top two levels, finds snapshot/task/result/summary/latest
JSON/YAML files, previews the first 10 keys/entries of JSON snapshots,
and counts GitHub Actions workflow files. Installs and executes nothing.
"""

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BENCHMARK = PROJECT_ROOT / "data" / "yul-benchmark"
KEYWORDS = ("snapshot", "task", "result", "summary", "latest")
MAX_DEPTH = 2


def list_depth(path: Path, depth: int = 1) -> None:
    if depth > MAX_DEPTH or not path.is_dir():
        return
    for child in sorted(path.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        suffix = "/" if child.is_dir() else ""
        print(f"{'  ' * depth}{child.name}{suffix}")
        if child.is_dir():
            list_depth(child, depth + 1)


def preview_json(path: Path) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"  -> could not read JSON ({exc})")
        return
    if isinstance(data, dict):
        items = list(data.items())[:10]
    elif isinstance(data, list):
        items = list(enumerate(data[:10]))
    else:
        items = [(type(data).__name__, data)]
    print(f"  -> first {len(items)} entries:")
    for key, value in items:
        text = repr(value)
        print(f"     {key!r}: {text[:200]}{'...' if len(text) > 200 else ''}")
    if isinstance(data, dict) and len(data) > 10:
        print(f"     ... ({len(data) - 10} more keys)")


def main() -> None:
    if not BENCHMARK.is_dir():
        print(f"yul-benchmark not found: {BENCHMARK}")
        print("Clone it manually first (see README.md).")
        return

    for target in (BENCHMARK, BENCHMARK / "benchmark"):
        print(f"\n{target.relative_to(PROJECT_ROOT)} (depth <= {MAX_DEPTH}):")
        if target.is_dir():
            list_depth(target)
        else:
            print("  (not present)")

    data_files = [
        p for p in BENCHMARK.rglob("*")
        if p.is_file() and p.suffix.lower() in {".json", ".yaml", ".yml"}
    ]
    matched = [p for p in data_files if any(k in p.name.lower() for k in KEYWORDS)]
    print(f"\nFiles matching {KEYWORDS} ({len(matched)}):")
    for path in sorted(matched):
        print(f"  {path.relative_to(PROJECT_ROOT)}")

    snapshots = [
        p for p in matched
        if p.suffix.lower() == ".json"
        and any(k in p.name.lower() for k in ("snapshot", "summary", "result", "latest"))
    ]
    for path in sorted(snapshots)[:5]:
        print(f"\nPreview: {path.relative_to(PROJECT_ROOT)}")
        preview_json(path)

    workflows = [
        p for p in data_files
        if p.suffix.lower() in {".yml", ".yaml"}
        and any("github" in part.lower() or "workflow" in part.lower()
                for part in p.relative_to(BENCHMARK).parts)
    ]
    print(f"\nGitHub Actions workflow files: {len(workflows)}")
    for path in sorted(workflows):
        print(f"  {path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()
