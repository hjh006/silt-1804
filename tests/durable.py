"""Fresh stores only. Test restart with still-live old data and the actual cleanup task."""

import asyncio
from tempfile import TemporaryDirectory

from shield.api import make_app
from shield.storage import Store, open_box, seal


async def check():
    with TemporaryDirectory() as d:
        now = [1800000000]
        store = Store(d, clock=lambda: now[0])
        context = ["synthetic", "item1", "name", "C1", "S1"]
        raw = "合成样本甲"
        with store.tx():
            store.sql(
                "INSERT INTO consent VALUES(?,?,?,?,?,?,?,?)",
                ["item1", "C1", "S1", "v1", now[0], "web", 0, "syntheticowner"],
            )
            store.sql(
                "INSERT INTO vault VALUES(?,?,?,?,?,?,?,?)",
                [*context[:3], *seal(store.keys, raw, context), now[0], now[0] + 60],
            )
            store.log("test", "tokenize", "synthetic")
            assert store.rotate_key("test") == 2
        store.close()
        store = Store(d, clock=lambda: now[0])
        try:
            with store.tx():
                row = store.one("SELECT * FROM vault")
                assert row["ver"] == 1 and store.keys.active() == 2
                assert open_box(store.keys, row, context) == raw
            now[0] += 60
            app = make_app(store)
            async with app.router.lifespan_context(app):
                await asyncio.sleep(0.05)
                with store.tx():
                    assert not store.one("SELECT * FROM vault")
                    assert store.one("SELECT seq FROM audit WHERE action='delete' AND result='expiry'")
                    assert store.verify() is None
            print(
                "PASS restart with live old ciphertext, startup sweep deletes expired row and preserves audit (SQLite)"
            )
        finally:
            store.close()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use normal Python without -O")
    asyncio.run(check())
