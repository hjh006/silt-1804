"""Smoke-test the documented local server command as an independent process."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from http.client import HTTPConnection
from pathlib import Path

from bootstrap import setup


def smoke():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = subprocess.Popen(
        [sys.executable, "-B", "serve.py", "--port", str(port)], cwd=Path(__file__).resolve().parents[1]
    )
    try:
        for _ in range(150):
            if server.poll() is not None:
                raise SystemExit("failed to boot")
            try:
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/api/v1/health")
                response = conn.getresponse()
                assert response.status == 200 and json.loads(response.read()) == {"ok": True}
                break
            except ConnectionRefusedError:
                time.sleep(0.05)
        else:
            raise SystemExit("startup timeout")
        conn.request("GET", "/api/v1/openapi.json")
        spec = json.loads(conn.getresponse().read())
        assert "/api/v1/vault/tokenize" in spec["paths"]
        conn.request("POST", "/api/v1/vault/tokenize", b"{}", {"Content-Type": "application/json"})
        denied = conn.getresponse()
        assert denied.status == 401 and json.loads(denied.read())["code"] == "AUTH"
        conn.close()
        print(
            "PASS serve.py: health 200, OpenAPI paths",
            len(spec["paths"]),
            "unauthenticated request 401",
        )
    finally:
        server.terminate()
        server.wait(timeout=10)
    if os.getuid() == os.getgid():
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for path in ("state", "material", "dbsecret", "cachesecret", "owner"):
                (root / path).mkdir()
            setup(root, os.getuid())
            keep = (root / "dbsecret/password").read_bytes()
            setup(root, os.getuid())
            assert keep == (root / "dbsecret/password").read_bytes()
            assert keep != (root / "cachesecret/password").read_bytes()
            assert keep != (root / "owner/password").read_bytes()
            print("PASS temporary volume bootstrap idempotency (host only)")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use normal Python without -O")
    smoke()
