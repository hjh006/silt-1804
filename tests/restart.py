"""Real service restarts in a disposable local database. No container claims."""

import contextlib
import os
import socket
import subprocess
import sys
import time
from http.client import HTTPConnection
from pathlib import Path

from tests.probe import check_phase


def check(root, pg_port, cache_port, restart):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    def check_service(phase):
        check_phase(phase, root=root, port=port, pg_port=pg_port, cache_port=cache_port)

    @contextlib.contextmanager
    def up():
        process = subprocess.Popen(
            [
                sys.executable,
                "-B",
                "-m",
                "tests.restart",
                str(root),
                str(port),
                str(pg_port),
                str(cache_port),
            ],
            cwd=Path(__file__).resolve().parents[1],
            env={"PATH": os.environ["PATH"], "LANG": "C.UTF-8", "PYTHONUTF8": "1"},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(200):
                if process.poll() is not None:
                    raise AssertionError("local persistent service failed to start")
                try:
                    with contextlib.closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
                        client.request("GET", "/api/v1/health")
                        assert client.getresponse().status == 200
                    break
                except ConnectionRefusedError:
                    time.sleep(0.04)
            else:
                raise AssertionError("startup incomplete")
            yield
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)

    with up():
        check_service("seed")
        print("PASS native HTTP cold start, scoped writes in two key versions", flush=True)
    restart()
    with up():
        check_service("recover")
        print(
            "PASS PostgreSQL, Valkey and API restart; retained head, v1/v2 approval and one-use reads, withdrawal",
            flush=True,
        )
    with up():
        check_service("withdrawn")
        print(
            "PASS second API restart: both removed records denied, audit intact (native paths only)",
            flush=True,
        )


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 5:
        raise SystemExit("Start via verify_pg.py with both disposable services")
    from serve import persistent

    os.umask(0o077)
    persistent(
        Path(sys.argv[1]),
        int(sys.argv[2]),
        loopback=True,
        pg_port=int(sys.argv[3]),
        cache_port=int(sys.argv[4]),
    )
