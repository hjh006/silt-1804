"""Score the public SDK on the bundled synthetic annotations, offline."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from . import redact, restore

_MIN_RECALL = {"phone": 100, "id_card": 100, "name": 95, "address": 95, "bank_card": 95}
_DISPLAY = {
    "phone": "手机号",
    "id_card": "身份证号",
    "name": "姓名",
    "address": "详细地址",
    "bank_card": "银行卡号",
}
_CASES = Path(__file__).with_name("synthetic.jsonl")


def _measure(text: str) -> set[tuple[int, int, str]]:
    """Infer offsets from public callbacks, not from the SDK's matchers."""
    records: dict[str, tuple[str, str]] = {}

    def capture(kind: str, raw: str) -> str:
        token = f"sample:{len(records) + 1:04d}"
        records[token] = (kind, raw)
        return token

    clean, mapping = redact(text, capture)
    if set(mapping.values()) != set(records) or len(mapping) != len(records):
        raise AssertionError("unexpected token table")
    if restore(clean, mapping, lambda token: records[token][1]) != text:
        raise AssertionError("lossy round trip")
    at = original = 0
    result = set()
    for slot in re.finditer("〔[^〕]+〕", clean):
        kind, value = records[mapping[slot[0]]]
        if not re.fullmatch("〔" + _DISPLAY[kind] + "_[1-9][0-9]*〕", slot[0]):
            raise AssertionError("wrong placeholder type")
        original += slot.start() - at
        end = original + len(value)
        if text[original:end] != value:
            raise AssertionError("callback value differs from original")
        result.add((original, end, kind))
        original, at = end, slot.end()
    return result


def _score(rows: list[dict], detail: bool) -> bool:
    tp, fp, fn, absent, false_row = (Counter() for _ in range(5))
    negative_rows = negative_hits = exact = 0
    for row in rows:
        text = row["text"]
        expected = set()
        last = 0
        for span in row["spans"]:
            a, b, kind = span["start"], span["end"], span["kind"]
            if not 0 <= last <= a < b <= len(text) or kind not in _MIN_RECALL:
                raise ValueError("invalid truth: " + row["id"])
            expected.add((a, b, kind))
            last = b
        actual = _measure(text)
        if detail or expected != actual:
            print(row["id"], "truth=", sorted(expected), "predicted=", sorted(actual))
        exact += expected == actual
        negative_rows += not expected
        negative_hits += int(not expected and bool(actual))
        tp.update(k for _, _, k in expected & actual)
        fn.update(k for _, _, k in expected - actual)
        fp.update(k for _, _, k in actual - expected)
        missing_kinds = set(_MIN_RECALL).difference(k for _, _, k in expected)
        absent.update(missing_kinds)
        false_row.update(missing_kinds.intersection(k for _, _, k in actual))

    print(
        f"rows={len(rows)} exact={exact} round_trip={len(rows)} "
        f"all_negative_false_rows={negative_hits}/{negative_rows} "
        f"({negative_hits / negative_rows:.2%})"
    )
    print("kind truth tp fp fn precision recall absent_row_fp")
    ok = True
    for k, minimum in _MIN_RECALL.items():
        truth = tp[k] + fn[k]
        identified = tp[k] + fp[k]
        precision = f"{tp[k] / identified:.2%}" if identified else "n/a"
        recall = f"{tp[k] / truth:.2%}" if truth else "n/a"
        print(
            k,
            truth,
            tp[k],
            fp[k],
            fn[k],
            precision,
            recall,
            f"{false_row[k]}/{absent[k]} ({false_row[k] / absent[k]:.2%})",
        )
        ok &= truth > 0 and tp[k] * 100 >= minimum * truth
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detail", action="store_true", help="show all offsets and kinds")
    data = parser.parse_args()
    buf = _CASES.read_bytes()
    rows = [json.loads(line) for line in buf.decode("utf-8").splitlines()]
    if len(rows) != 280 or any(len({r[key] for r in rows}) != len(rows) for key in ("id", "text")):
        raise ValueError("fixture count or uniqueness mismatch")
    print("synthetic.jsonl sha256=" + hashlib.sha256(buf).hexdigest())
    print("ALL")
    ok = _score(rows, data.detail)
    print("CHALLENGE (included above)")
    challenge = [r for r in rows if r["split"] == "challenge"]
    if len(challenge) != 24:
        raise ValueError("challenge count mismatch")
    challenge_ok = _score(challenge, False)
    print("recall_thresholds", "PASS" if ok and challenge_ok else "FAIL")
    return 0 if ok and challenge_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
