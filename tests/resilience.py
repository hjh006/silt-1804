"""Disposable local failure injection. Never inspect an existing deployment."""

import os
import secrets
import shutil
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

from bootstrap import setup
from shield.storage import Store, check_chain, open_box, seal


@contextmanager
def refused():
    try:
        yield
    except (OSError, RuntimeError, ValueError):
        return
    raise AssertionError("Expected protective stop")


def aborted_rotation(store):
    seq = store.head()
    original = store.keys.active()
    try:
        with store.tx():
            assert store.rotate_key("operator") == original + 1
            assert store.keys.active() == original
            raise InterruptedError("synthetic-before-commit")
    except InterruptedError as error:
        assert str(error) == "synthetic-before-commit"
    assert store.head() == seq and store.keys.active() == original
    assert not (store.keys.folder / f"data-{original + 1}").exists()
    with store.tx():
        assert store.one("SELECT COUNT(*) AS n FROM key_history")["n"] == original
        assert store.verify() is None
    print("PASS rotation rolled back before commit: no new marker, staged key, ledger row or audit row")


def concurrent_check(root):
    ctx = ["demo", "synthetic", "name", "C1", "S1"]
    with closing(Store(root)) as store:
        barrier = Barrier(8)

        def op(index):
            barrier.wait(timeout=10)
            with store.tx():
                if index % 2 == 0:
                    return store.rotate_key("operator")
                value = "fictional" + str(index)
                ver, nonce, box = seal(store.keys, value, ctx)
                return value, {"ver": ver, "nonce": nonce, "box": box}

        with ThreadPoolExecutor(8) as executor:
            result = list(executor.map(op, range(8)))
        assert sorted(result[::2]) == [2, 3, 4, 5]
    with closing(Store(root)) as again, again.tx():
        assert again.keys.active() == 5 and again.verify() is None
        assert again.one("SELECT COUNT(*) AS n FROM audit WHERE action='rotate'")["n"] == 4
        assert all(open_box(again.keys, row, ctx) == value for value, row in result[1::2])
    print(
        "PASS eight concurrent callers, four serialized rotations and four envelopes readable on reopen"
    )


def boundaries():
    for case in (
        "missing",
        "rewind",
        "replacement",
        "permissions",
        "truncated",
        "linked",
        "head",
        "issuer",
    ):
        with TemporaryDirectory() as folder:
            d = Path(folder)
            with closing(Store(d)) as store, store.tx():
                store.rotate_key("operator")
            keys = d / "keys"
            if case == "missing":
                (keys / "data-1").unlink()
            if case == "rewind":
                (keys / "active").write_bytes(b"1")
            if case == "replacement":
                (keys / "data-2").write_bytes(secrets.token_bytes(32))
            if case == "issuer":
                (keys / "staff").write_bytes(secrets.token_bytes(32))
            if case == "permissions":
                (keys / "active").chmod(0o640)
            if case == "truncated":
                (keys / "data-2").write_bytes(b"")
            if case == "linked":
                (keys / "active").rename(keys / "other")
                (keys / "active").symlink_to("other")
            if case == "head":
                (d / "audit.head").write_bytes(b"[]")
            with refused(), closing(Store(d)):
                pass
    print("PASS 8/8 inconsistent key or audit states rejected on open")


def after_commit(root):
    current = root / "current"
    saved = root / "cold"
    ctx = ["demo", "synthetic", "name", "C1", "S1"]
    with closing(Store(current)) as before, before.tx():
        v, n, b = seal(before.keys, "synthetic-field", ctx)
        before.log("system", "test")
    # Offline, cleanly closed synthetic copy. Never restores over live files.
    shutil.copytree(current, saved)
    with closing(Store(current)) as store:
        with patch.object(
            store.keys, "activate", side_effect=OSError("synthetic-activation-failure")
        ) as fault:
            with refused(), store.tx():
                store.rotate_key("operator")
            assert fault.call_count == 1
        assert store.quarantined and (current / "keys/data-2").is_file()
        with refused(), store.tx():
            pass
    with refused(), closing(Store(current)):
        pass
    with closing(Store(saved)) as restored, restored.tx():
        assert restored.head()[0] == 1 and restored.keys.active() == 1
        assert open_box(restored.keys, {"ver": v, "nonce": n, "box": b}, ctx) == "synthetic-field"
    print("PASS post-commit activation failure quarantines store, retains material and refuses restart")
    print("PASS separate matched offline copy reopens at prior checkpoint, no replay of later work")


def audit_cases(root):
    with closing(Store(root)) as st:
        with st.tx():
            for i in range(7):
                st.log("unit", "view", str(i))
        with st.tx():
            rows = st.sql("SELECT * FROM audit ORDER BY seq")
            anchor = st.head()
            assert check_chain(st.keys, rows, anchor) is None
            fields = tuple(rows[0])
            assert len(fields) == 9
            for i, r in enumerate(rows):
                for col in fields:
                    alt = r.copy()
                    alt[col] = r[col] + 1 if isinstance(r[col], int) else r[col] + "x"
                    assert check_chain(st.keys, rows[:i] + [alt] + rows[i + 1 :], anchor) == i + 1
                assert check_chain(st.keys, rows[:i] + rows[i + 1 :], anchor) == i + 1
            assert check_chain(st.keys, rows[:2] + [rows[3], rows[2]] + rows[4:], anchor) == 3
            assert check_chain(st.keys, rows + [rows[-1]], anchor) == 8
        (root / "audit.head").write_bytes(b"[]")
        with refused(), st.tx():
            pass
    print(
        "PASS audit matrix 63/63 cell changes, 7/7 deletions, reorder, duplicate and malformed checkpoint"
    )


def bootstrap_cases(root):
    for case in ("malformed", "duplicate"):
        d = root / case
        for name in ("state", "material", "owner", "dbsecret", "cachesecret"):
            (d / name).mkdir(parents=True)
        setup(d, os.getuid())
        config = d / "cachesecret/valkey.conf"
        previous = config.read_bytes()
        path = d / "cachesecret/password"
        path.chmod(0o600)
        path.write_bytes(b"Z" * 64 if case == "malformed" else (d / "owner/password").read_bytes())
        with refused():
            setup(d, os.getuid())
        assert config.read_bytes() == previous
    print("PASS malformed and reused synthetic service credentials rejected before config replacement")


def main():
    with TemporaryDirectory() as folder:
        d = Path(folder)
        with closing(Store(d / "abort")) as store:
            aborted_rotation(store)
            with store.tx():
                assert store.rotate_key("operator") == 2
        concurrent_check(d / "rotation")
        boundaries()
        after_commit(d)
        audit_cases(d / "audit")
        bootstrap_cases(d)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    main()
