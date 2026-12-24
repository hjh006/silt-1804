"""Count annotated instances and target-absent rows separately. Synthetic inputs only."""

import json
from pathlib import Path

from sdk.evaluate import _measure
from shield.mock import local_completion
from tests.mask_edges import LABELS, annotated

ROOT = Path(__file__).resolve().parents[1]


def rows():
    for item in ("sdk/synthetic.jsonl", "tests/holdout.jsonl", "tests/mask_edges.jsonl"):
        for line in (ROOT / item).read_text().splitlines():
            r = json.loads(line)
            if "parts" in r:
                text, regions = annotated(r["parts"])
                expected = {(i, j, k) for k, i, j in regions}
            elif "spans" in r:
                text = r["text"]
                expected = {(d["start"], d["end"], d["kind"]) for d in r["spans"]}
            else:
                text = r["text"]
                assert all(text.count(v) == 1 for _, v in r["targets"])
                expected = {(text.index(v), text.index(v) + len(v), k) for k, v in r["targets"]}
            yield text, expected, _measure(text)


def summarize(data):
    unique = {s for s, _, _ in data}
    negatives = [a for _, e, a in data if not e]
    print(
        f"fields rows={len(data)} unique={len(unique)} negative_rows_with_hits={sum(map(bool, negatives))}/{len(negatives)}"
    )
    assert len(unique) == len(data)
    print("field truth TP FP FN preserve_rows preserved_rows false_rows absent_row_fp recall")
    for k in LABELS:
        expected = {(r, i, j) for r, (_, e, _) in enumerate(data) for i, j, t in e if t == k}
        actual = {(r, i, j) for r, (_, _, a) in enumerate(data) for i, j, t in a if t == k}
        absent = set(range(len(data))) - {r for r, _, _ in expected}
        false_rows = absent & {r for r, _, _ in actual}
        tp = len(actual & expected)
        print(
            k,
            len(expected),
            tp,
            len(actual - expected),
            len(expected - actual),
            len(absent),
            len(absent - false_rows),
            len(false_rows),
            f"{len(false_rows) / len(absent):.2%}",
            f"{tp / len(expected):.2%}",
        )
        assert 100 * tp >= (100 if k in ("phone", "id_card") else 95) * len(expected)


def main():
    data = list(rows())
    assert len(data) == 348
    print("Regression corpus only")
    summarize(data)
    assert all(e == a for _, e, a in data)
    # Separate ambiguity probes. Do not tune the pattern matcher to these examples.
    # Measure the failure directly and enforce the outbound safety rule regardless of recognition.
    for label, text, expected in [
        ("unlabelled_name", "昨天岚冰汀提交了申请。", {(2, 5, "name")}),
        ("tracking_number", "追踪码：10800010998", set()),
    ]:
        actual = _measure(text)
        data.append((text, expected, actual))
        print(label, "FP", len(actual - expected), "FN", len(expected - actual))
        try:
            local_completion([text])
        except ValueError as exc:
            assert str(exc) == "free text not accepted"
        else:
            raise AssertionError("Unexpected free text egress")
    print("Combined, including two ambiguity probes; both raw inputs rejected at mock boundary")
    summarize(data)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    main()
