"""Verify the stored HMAC chain against the separate, trusted checkpoint."""

from .storage import check_chain


def localize(store):
    with store.tx(check=False):
        rows = store.sql("SELECT * FROM audit ORDER BY seq")
        head = store.head()
        return check_chain(store.keys, rows, head)


def selftest(st):
    with st.tx(check=False):
        rows = st.sql("SELECT * FROM audit ORDER BY seq")
        head = st.head()
    if not rows or check_chain(st.keys, rows, head) is not None:
        raise RuntimeError("expected a valid non-empty chain")
    for i, row in enumerate(rows):
        shadow = rows.copy()
        shadow[i] = dict(row, result="changed-for-test")
        if check_chain(st.keys, shadow, head) != i + 1:
            raise RuntimeError("wrong row")
    for i in (0, len(rows) // 2, len(rows) - 1):
        if check_chain(st.keys, rows[:i] + rows[i + 1 :], head) != i + 1:
            raise RuntimeError("missing row not localized")
    print(
        f"PASS signed audit: changed rows located {len(rows)}/{len(rows)}, deletion checks 3/3 (incl. tail)"
    )


if __name__ == "__main__":
    import argparse
    from tempfile import TemporaryDirectory

    from .storage import Store

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--change-row", type=int, default=3, choices=range(1, 6))
    args = parser.parse_args()
    with TemporaryDirectory() as d:
        st = Store(d)
        with st.tx():
            for i in range(5):
                st.log("demo", "view", str(i))
        selftest(st)
        with st.tx():
            rows = st.sql("SELECT * FROM audit ORDER BY seq")
        rows[args.change_row - 1]["who"] = "modified"
        pos = check_chain(st.keys, rows, st.head())
        st.close()
        print("first_invalid_row", pos)
        raise SystemExit(0 if pos == args.change_row else 1)
