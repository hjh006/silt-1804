"""Compare installed Python distributions and designated source headers to the explicit allowlist.

Run without --strict to inventory. With --strict, unresolved licenses return 2.
No third-party packages, network, service identity or keys are required.
"""

import argparse
import hashlib
import json
from importlib import metadata
from pathlib import Path

ALLOWED = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "PostgreSQL"}
# Exact strings reported by the installed distributions in this specific lock.
LEGACY = {"Apache 2.0": "Apache-2.0", "BSD 3-Clause License": "BSD-3-Clause", "MIT License": "MIT"}


def report():
    root = Path(__file__).resolve().parent
    records = []
    for filename in ["requirements.txt", "requirements-pg.txt"]:
        for line in (root / filename).read_text().splitlines():
            if "==" not in line:
                continue
            name, version = line.split("==")
            dist = metadata.distribution(name)
            if version != dist.version:
                raise SystemExit("Lock mismatch for " + name)
            raw = (
                dist.metadata.get("License-Expression")
                or (dist.metadata.get("License") or "UNKNOWN").splitlines()[0]
            )
            expression = LEGACY.get(raw, raw)
            basis = "distribution metadata"
            if name == "bazel-runfiles" and raw == "UNKNOWN" and version == "2.5.2":
                # No License field in this wheel. Check both upstream module headers
                # against the hashes of the two sources from the pinned distribution.
                expected = {
                    "runfiles/__init__.py": "de7afb4b62f022c858553e5a1a9df86f4e9ac6685e6a37f680c23df6a30cb4cc",
                    "runfiles/runfiles.py": "9e8f1f677942ae529198d2525ecb618e7a0106bee1956a876c774e38ead55d62",
                }
                code = {str(f): f.read_binary() for f in dist.files or [] if f.suffix == ".py"}
                if (
                    {k: hashlib.sha256(v).hexdigest() for k, v in code.items()} == expected
                    and all(
                        b"Licensed under the Apache License, Version 2.0" in v[:240]
                        for v in code.values()
                    )
                    and not any(f.suffix in {".so", ".dll", ".pyd"} for f in dist.files or [])
                ):
                    expression = "Apache-2.0"
                    basis = "both source headers and hashes, metadata lacks license field"
            accepted = expression in ALLOWED or expression == "Apache-2.0 OR BSD-3-Clause"
            records.append(
                {
                    "package": name,
                    "version": version,
                    "metadata": raw,
                    "basis": basis,
                    "assessed": expression,
                    "allowlist": "matched" if accepted else "unresolved",
                }
            )
    return sorted(records, key=lambda r: r["package"].lower())


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--strict", action="store_true")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    records = report()
    blocked = [x for x in records if x["allowlist"] != "matched"]
    if args.json:
        print(json.dumps(records, indent=2))
    else:
        print(
            "Python packages (metadata + exact bazel-runfiles source headers):",
            len(records),
            "distributions,",
            len(blocked),
            "unresolved",
        )
        for item in blocked:
            print(item["package"], item["version"], item["metadata"])
        print("Does not cover interpreter, bundled binary components, images, or host packages.")
    if args.strict and blocked:
        raise SystemExit(2)
