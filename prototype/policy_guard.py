"""policy_guard: read-only cooldown checker for dependency files (showcase).

Supports requirements.txt (PyPI), package.json (npm), and GitHub Actions
.yml/.yaml workflows. Fetches release metadata + OSV data with a JSON cache
in data/raw_cache/ (timeout 15s); installs and executes nothing.

Exit code: 1 if any BLOCK_COOLDOWN, else 0 (2 on usage/file errors).
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CACHE = PROJECT_ROOT / "data" / "raw_cache"
TIMEOUT = 15
HEADERS = {"User-Agent": "freshness-trap-iascai/policy_guard (read-only showcase)"}
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
USES_RE = re.compile(r"uses:\s*['\"]?([^\s'\"]+)")


def parse_dt(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def cached_json(cache_name: str, url: str, payload: dict | None = None):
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


def pypi_release(package: str, wanted: str) -> tuple[str, datetime | None, str]:
    data = cached_json(f"pypi_{safe_name(package)}.json",
                       f"https://pypi.org/pypi/{quote(package, safe='')}/json")
    version = wanted or data["info"]["version"]
    stamps = [f["upload_time_iso_8601"] for f in data["releases"].get(version, [])
              if f.get("upload_time_iso_8601")]
    raw = max(stamps) if stamps else ""
    return version, parse_dt(raw), raw


def npm_release(package: str, wanted: str) -> tuple[str, datetime | None, str]:
    data = cached_json(f"npm_{safe_name(package)}.json",
                       f"https://registry.npmjs.org/{quote(package, safe='')}")
    version = wanted or data["dist-tags"]["latest"]
    raw = data.get("time", {}).get(version, "")
    return version, parse_dt(raw), raw


def osv_fixed_versions(osv_ecosystem: str, package: str) -> set[str]:
    key = "pypi" if osv_ecosystem == "PyPI" else "npm"
    data = cached_json(f"osv_{key}_{safe_name(package)}.json",
                       "https://api.osv.dev/v1/query",
                       {"package": {"name": package, "ecosystem": osv_ecosystem}})
    fixed = set()
    for adv in data.get("vulns", []):
        for aff in adv.get("affected", []):
            for rng in aff.get("ranges", []):
                for event in rng.get("events", []):
                    if event.get("fixed"):
                        fixed.add(event["fixed"])
    return fixed


def check_package(ecosystem: str, package: str, wanted: str,
                  now: datetime, cooldown_days: int) -> dict:
    row = {"package": package, "version": wanted, "release": "-",
           "age_days": "-", "status": "UNKNOWN", "detail": ""}
    try:
        if ecosystem == "pypi":
            version, released, raw = pypi_release(package, wanted)
            osv_eco = "PyPI"
        else:
            version, released, raw = npm_release(package, wanted)
            osv_eco = "npm"
    except (requests.RequestException, ValueError, KeyError) as exc:
        row.update(status="ERROR", detail=f"registry lookup failed: {exc}"[:100])
        return row
    row["version"], row["release"] = version, raw or "(not found)"
    if released is None:
        row["detail"] = "release time not found for this version"
        return row
    age_days = (now - released).total_seconds() / 86400
    row["age_days"] = f"{age_days:.2f}"
    if age_days >= cooldown_days:
        row["status"] = "ALLOW_MATURE"
        return row
    try:
        bypass = version in osv_fixed_versions(osv_eco, package)
    except (requests.RequestException, ValueError, KeyError) as exc:
        row.update(status="ERROR", detail=f"OSV lookup failed: {exc}"[:100])
        return row
    if bypass:
        row["status"] = "ALLOW_CVE_BYPASS"
        row["detail"] = "version fixes a known advisory (OSV)"
    else:
        row["status"] = "BLOCK_COOLDOWN"
        row["detail"] = f"{(cooldown_days - age_days) * 24:.1f}h remaining"
    return row


def parse_requirements(path: Path) -> list[tuple[str, str]]:
    packages = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split("#")[0].strip()
        if not line or line.startswith("-") or "://" in line or line.startswith("git+"):
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)", line.split(";")[0])
        if not m:
            continue
        vm = re.search(r"==\s*([^\s,]+)", m.group(3))
        packages.append((m.group(1), vm.group(1).strip("'\"") if vm else ""))
    return packages


def parse_package_json(path: Path) -> list[tuple[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    deps = {}
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        if isinstance(data.get(section), dict):
            deps.update(data[section])
    packages = []
    for name, spec in deps.items():
        spec = str(spec)
        if spec.startswith(("file:", "link:", "git+", "http")):
            packages.append((name, f"UNSUPPORTED:{spec}"))
            continue
        vm = re.search(r"(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)", spec)
        packages.append((name, vm.group(1) if vm else ""))
    return packages


def check_workflow(path: Path) -> list[dict]:
    rows, seen = [], set()
    for uses in USES_RE.findall(path.read_text(encoding="utf-8", errors="replace")):
        if uses.startswith(("./", "docker://")) or uses in seen:
            continue
        seen.add(uses)
        ref = uses.rsplit("@", 1)[-1] if "@" in uses else ""
        pinned = bool(SHA_RE.match(ref))
        rows.append({
            "package": uses, "version": ref or "(no ref)", "release": "-",
            "age_days": "-", "status": "PINNED_SHA" if pinned else "WARN_MUTABLE_TAG",
            "detail": "" if pinned else "ref is not a 40-char commit SHA",
        })
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--file", required=True, help="requirements.txt, package.json, or workflow .yml/.yaml")
    parser.add_argument("--cooldown-days", type=int, default=3)
    parser.add_argument("--simulate-now", help="ISO-UTC instant to evaluate against (default: now)")
    args = parser.parse_args()

    now = parse_dt(args.simulate_now) if args.simulate_now else datetime.now(timezone.utc)
    if now is None:
        parser.error(f"invalid --simulate-now timestamp: {args.simulate_now}")
    path = Path(args.file)
    if not path.is_file():
        print(f"error: file not found: {path}", file=sys.stderr)
        return 2

    print(f"policy_guard  file={path}  cooldown={args.cooldown_days}d  now={now.isoformat()}")
    if path.suffix.lower() in {".yml", ".yaml"}:
        rows = check_workflow(path)
    elif path.name == "package.json":
        rows = [({"package": n, "version": v, "release": "-", "age_days": "-",
                  "status": "SKIP_UNSUPPORTED", "detail": "non-registry spec"}
                 if v.startswith("UNSUPPORTED:")
                 else check_package("npm", n, v, now, args.cooldown_days))
                for n, v in parse_package_json(path)]
    else:
        rows = [check_package("pypi", n, v, now, args.cooldown_days)
                for n, v in parse_requirements(path)]

    print(f"{'PACKAGE':<45} {'VERSION':<18} {'RELEASE(UTC)':<22} {'AGE(d)':>7}  STATUS")
    for r in rows:
        print(f"{r['package'][:44]:<45} {r['version'][:17]:<18} {r['release'][:21]:<22}"
              f" {r['age_days']:>7}  {r['status']}"
              + (f"  ({r['detail']})" if r["detail"] else ""))
    blocked = sum(r["status"] == "BLOCK_COOLDOWN" for r in rows)
    print(f"\n{len(rows)} entries checked, {blocked} blocked by cooldown.")
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
