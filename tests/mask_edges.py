"""Exact entity and row diagnostics for frozen, synthetic, annotated segments."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from sdk import redact, restore

SHA = "e667c6fb96b3f2814a0c016e8130d58c418bb4de99bc5e3d865054b661af3c78"
LABELS = {
    "phone": "手机号",
    "id_card": "身份证号",
    "bank_card": "银行卡号",
    "name": "姓名",
    "address": "详细地址",
}
Span = tuple[str, int, int]


def annotated(parts: list) -> tuple[str, set[Span]]:
    """Literal segments and typed segments are authored independently of the SDK."""
    text = ""
    spans = set()
    for part in parts:
        if isinstance(part, str):
            text += part
            continue
        kind, raw = part
        if kind not in LABELS or not raw or raw.strip() != raw:
            raise ValueError("invalid label")
        digits = "".join(str(int(c)) for c in raw if c.isdecimal())
        if kind == "phone" and not re.fullmatch(r"(?:86|0086)?10[0-9]{9}", digits):
            raise ValueError("non-synthetic phone pattern")
        if kind in ("id_card", "bank_card") and not digits.startswith("0000"):
            raise ValueError("non-synthetic card pattern")
        spans.add((kind, len(text), len(text) + len(raw)))
        text += raw
    return text, spans


def observed(text: str) -> set[Span]:
    """Reconstruct actual offsets from public calls and check reuse and byte-exact recovery."""
    records = {}
    revealed = set()

    def seal(kind, raw):
        if (kind, raw) in records.values():
            raise AssertionError("repeated entity was not reused")
        key = f"stub:{len(records)}"
        records[key] = (kind, raw)
        return key

    def reveal(key):
        if key in revealed:
            raise AssertionError("duplicate resolution")
        revealed.add(key)
        return records[key][1]

    clean, links = redact(text, seal)
    if len(links) != len(records) or set(links.values()) != set(records):
        raise AssertionError("unexpected map")
    if restore(clean, links, reveal) != text or revealed != set(records):
        raise AssertionError("restore mismatch")
    spans = set()
    pos = end = 0
    for match in re.finditer("〔[^〕]+〕", clean):
        kind, raw = records[links[match[0]]]
        if not re.fullmatch("〔" + LABELS[kind] + "_[1-9][0-9]*〕", match[0]):
            raise AssertionError("incorrect slot")
        start = end + match.start() - pos
        end = start + len(raw)
        if text[start:end] != raw:
            raise AssertionError("mismatched callback")
        spans.add((kind, start, end))
        pos = match.end()
    return spans


def show(spans):
    return ",".join(f"{kind}@{a}:{b}" for kind, a, b in sorted(spans, key=lambda s: s[1])) or "-"


def main() -> int:
    fixture = Path(__file__).with_suffix(".jsonl").read_bytes()
    if hashlib.sha256(fixture).hexdigest() != SHA:
        raise ValueError("unexpected dataset revision")
    cases = [json.loads(line) for line in fixture.decode("utf-8").splitlines()]
    if len(cases) != 44 or len({row["id"] for row in cases}) != 44:
        raise ValueError("case count or ID mismatch")
    print("mask_edges.jsonl sha256=" + SHA)
    seen = set()
    tp, fp, fn, absent, false_rows = (Counter() for _ in range(5))
    exact = negatives = misflagged_negatives = 0
    for row in cases:
        text, truth = annotated(row["parts"])
        if text in seen:
            raise ValueError("duplicate input")
        seen.add(text)
        got = observed(text)
        extra, missed = got - truth, truth - got
        print(
            row["id"], "truth=" + show(truth), "FP=" + show(extra), "FN=" + show(missed), "restore=OK"
        )
        exact += truth == got
        negatives += not truth
        misflagged_negatives += bool(not truth and got)
        tp.update(k for k, _, _ in truth & got)
        fp.update(k for k, _, _ in extra)
        fn.update(k for k, _, _ in missed)
        missing = LABELS.keys() - {k for k, _, _ in truth}
        absent.update(missing)
        false_rows.update(missing & {k for k, _, _ in got})
    n = len(cases)
    print(
        f"rows={n} exact={exact} restore={n} all_negative_false_rows={misflagged_negatives}/{negatives}"
    )
    print("kind TP FP FN FP/predicted FN/annotated false_rows/absent")
    for k in LABELS:
        print(
            k,
            tp[k],
            fp[k],
            fn[k],
            f"{fp[k]}/{tp[k] + fp[k]}",
            f"{fn[k]}/{tp[k] + fn[k]}",
            f"{false_rows[k]}/{absent[k]}",
        )
    print("entities", f"TP={tp.total()} FP={fp.total()} FN={fn.total()}")
    return int(exact != n)


if __name__ == "__main__":
    raise SystemExit(main())
