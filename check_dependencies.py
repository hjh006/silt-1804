"""Offline consistency check on the dated PyPI advisory snapshot, never a live scan."""

import argparse
import json
from importlib import metadata
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pg", action="store_true", help="include PostgreSQL and Valkey drivers")
    args = parser.parse_args()
    base = Path(__file__).resolve().parent
    doc = json.loads((base / "evidence/dependencies.json").read_bytes())
    pins = {}
    for name in ["requirements.txt", "requirements-pg.txt"]:
        for line in (base / name).read_text().splitlines():
            if "==" in line:
                package, version = line.split("==")
                pins[package] = (version, name == "requirements-pg.txt")
    # The two logical requirement files and platform-specific hashes must agree.
    wheels = json.loads((base / "evidence/wheels.json").read_bytes())
    lines = (base / "wheels.lock").read_text().splitlines()
    if (
        len(wheels) != len(pins)
        or {w["pin"] for w in wheels} != {k + "==" + v[0] for k, v in pins.items()}
        or lines != [w["pin"] + " --hash=sha256:" + w["sha256"] for w in wheels]
    ):
        raise SystemExit("wheel lock mismatch")
    records = {r["package"]: r for r in doc["results"]}
    if set(records) != set(pins) or len(doc["results"]) != len(pins):
        raise SystemExit("snapshot mismatch")
    checked = 0
    for name, (version, extension) in sorted(pins.items()):
        entry = records[name]
        if (
            entry["version"] != version
            or entry["status"] != "checked"
            or entry["advisory_ids"] != []
            or entry["source"] != f"https://pypi.org/pypi/{name}/{version}/json"
        ):
            raise SystemExit("review snapshot: " + name)
        if not extension or args.pg:
            if metadata.version(name) != version:
                raise SystemExit("installed version mismatch: " + name)
            checked += 1
    print(
        "Snapshot",
        doc["checked_at"],
        "pins",
        len(pins),
        "installed matched",
        checked,
        "active IDs in snapshot 0; not a current or OS/container scan",
    )


if __name__ == "__main__":
    main()
