"""Synthetic evaluation server. No public credential issuer."""

import argparse
import contextlib
import os
import tempfile
from pathlib import Path

import uvicorn

from shield.api import make_app
from shield.storage import FileKeys, Store


def run_api(store, host, port):
    try:
        uvicorn.run(
            make_app(store),
            host=host,
            port=port,
            workers=1,
            access_log=False,
            log_level="critical",
            http="h11",
            loop="asyncio",
            ws="none",
            proxy_headers=False,
        )
    finally:
        store.close()


def persistent(root, port, *, loopback=False, pg_port=5432, cache_port=6379):
    import valkey

    if not loopback and root != Path("/"):
        raise ValueError("test servers must use loopback")
    db = {
        "user": "silt",
        "database": "privacy",
        "host": "127.0.0.1" if loopback else "db",
        "port": pg_port,
        "password": (root / "dbsecret/password").read_text().strip(),
    }
    with contextlib.closing(
        valkey.Valkey(
            host="127.0.0.1" if loopback else "cache",
            port=cache_port,
            password=(root / "cachesecret/password").read_text().strip(),
            socket_timeout=2,
            socket_connect_timeout=2,
        )
    ) as cache:
        cache.ping()
        keys = root / "material/keys"
        state = root / "state"
        if (state / "audit.head").exists() != (keys / "active").exists():
            raise RuntimeError("inconsistent state and key volumes")
        store = Store(state, keys=FileKeys(keys), pg=db, counter=cache)
        run_api(store, "127.0.0.1" if loopback else "0.0.0.0", port)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compose", action="store_true", help="only in the private Compose stack")
    parser.add_argument("--port", type=int, default=8134)
    args = parser.parse_args()
    os.umask(0o077)
    if args.compose:
        persistent(Path("/"), args.port)
    else:
        with tempfile.TemporaryDirectory() as temp:
            run_api(Store(temp), "127.0.0.1", args.port)


if __name__ == "__main__":
    main()
