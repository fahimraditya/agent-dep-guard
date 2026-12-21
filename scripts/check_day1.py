"""Day 1 read-only checks: local benchmark layout + PyPI/npm/OSV reachability.

Never installs or executes packages from benchmark/incident datasets.
"""

from pathlib import Path

import requests

TIMEOUT = 15
HEADERS = {"User-Agent": "freshness-trap-iascai/day1-check (read-only research)"}
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def check_yul_benchmark() -> None:
    benchmark = PROJECT_ROOT / "data" / "yul-benchmark"
    print(f"yul-benchmark: {benchmark}")
    if not benchmark.is_dir():
        print("  -> not found (clone it manually; see README.md)")
        return
    files = [p for p in benchmark.rglob("*") if p.suffix.lower() in {".json", ".yaml", ".yml"}]
    ecosystems = sorted(p.name for p in benchmark.iterdir() if p.is_dir())
    print(f"  -> JSON/YAML files: {len(files)}")
    print(f"  -> ecosystem folders: {ecosystems or '(none at top level)'}")


def check_pypi() -> None:
    print("PyPI (requests):")
    try:
        r = requests.get("https://pypi.org/pypi/requests/json", headers=HEADERS, timeout=TIMEOUT)
        r.raise_for_status()
        data = r.json()
        version = data["info"]["version"]
        upload_times = [f["upload_time_iso_8601"] for f in data["releases"].get(version, [])]
        print(f"  -> latest version: {version}")
        print(f"  -> upload_time_iso_8601: {max(upload_times) if upload_times else 'not found'}")
    except requests.RequestException as exc:
        print(f"  -> network/HTTP error: {exc}")
    except (KeyError, ValueError, TypeError) as exc:
        print(f"  -> unexpected response shape: {exc}")


def check_npm() -> None:
    print("npm (lodash):")
    try:
        r = requests.get("https://registry.npmjs.org/lodash", headers=HEADERS, timeout=TIMEOUT)
        r.raise_for_status()
        data = r.json()
        latest = data["dist-tags"]["latest"]
        print(f"  -> latest version: {latest}")
        print(f"  -> time[latest]: {data['time'][latest]}")
    except requests.RequestException as exc:
        print(f"  -> network/HTTP error: {exc}")
    except (KeyError, ValueError, TypeError) as exc:
        print(f"  -> unexpected response shape: {exc}")


def check_osv() -> None:
    print("OSV (requests / PyPI):")
    try:
        r = requests.post(
            "https://api.osv.dev/v1/query",
            json={"package": {"name": "requests", "ecosystem": "PyPI"}},
            headers=HEADERS,
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        vulns = r.json().get("vulns", [])
        first_id = vulns[0]["id"] if vulns else "(none)"
        print(f"  -> advisories returned: {len(vulns)}")
        print(f"  -> first advisory ID: {first_id}")
    except requests.RequestException as exc:
        print(f"  -> network/HTTP error: {exc}")
    except (KeyError, ValueError, TypeError) as exc:
        print(f"  -> unexpected response shape: {exc}")


if __name__ == "__main__":
    check_yul_benchmark()
    check_pypi()
    check_npm()
    check_osv()
