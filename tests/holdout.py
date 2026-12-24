"""Frozen additional, independently annotated synthetic challenge (not included in 280)."""

import hashlib
import json
import sys
from pathlib import Path

from sdk.evaluate import _score


def grade():
    raw = Path(__file__).with_name("holdout.jsonl").read_bytes()
    if (
        hashlib.sha256(raw).hexdigest()
        != "30dc480b08ade39eb13726e903d5841fe599e349b9126233b0199673e772d417"
    ):
        raise ValueError("Unexpected dataset revision")
    rows = []
    for i, line in enumerate(raw.decode().splitlines(), 1):
        item = json.loads(line)
        spans = []
        for kind, val in item["targets"]:
            if item["text"].count(val) != 1:
                raise ValueError("ambiguous annotation")
            a = item["text"].index(val)
            spans.append({"start": a, "end": a + len(val), "kind": kind})
        rows.append(
            {"id": f"case {i}", "text": item["text"], "spans": sorted(spans, key=lambda x: x["start"])}
        )
    if len(rows) != 24:
        raise ValueError("Unexpected challenge length")
    return _score(rows, False)


if __name__ == "__main__":
    sys.exit(0 if grade() else 1)
