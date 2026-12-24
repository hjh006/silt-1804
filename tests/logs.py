"""Check the actual service's stdout, stderr, errors and audit rows using random synthetic markers."""

import base64
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from shield.api import issue_for_test
from shield.storage import FileKeys, Store


def check(folder, port):
    # The child uses the same entry point and log settings as serve.py.
    process = subprocess.Popen(
        [sys.executable, "-B", "-m", "tests.logs", "child", str(folder), str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=Path(__file__).resolve().parents[1],
        env={"PATH": os.environ["PATH"], "LANG": "C.UTF-8", "PYTHONUTF8": "1"},
    )
    needles = []
    errors = []
    headers = []
    sid = str(uuid4())

    def req(role, path, body=None, expected=200, method="POST"):
        auth = {"Content-Type": "application/json"}
        if role:
            actor = role + suffix
            bearer = issue_for_test(keys, role, sid, actor)
            auth["Authorization"] = "Bearer " + bearer
            needles.extend([actor, bearer])
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as http:
            http.request(
                method, "/api/v1/" + path, None if body is None else json.dumps(body).encode(), auth
            )
            out = http.getresponse()
            data = out.read()
            assert out.status == expected and out.getheader("Cache-Control") == "no-store"
            headers.append(str(out.getheaders()))
            if expected != 200:
                assert set(json.loads(data)) == {"code", "message"}
                errors.append(data.decode())
            return json.loads(data)

    try:
        for _ in range(250):
            assert process.poll() is None
            try:
                assert req(None, "health", method="GET") == {"ok": True}
                break
            except ConnectionRefusedError:
                time.sleep(0.03)
        else:
            raise AssertionError("startup")
        keys = FileKeys(folder / "keys")
        suffix = secrets.token_hex(9)
        value = "SyntheticText" + secrets.token_hex(16)
        why = "SyntheticPurpose" + secrets.token_hex(15)
        needles.extend([sid, suffix, value, why])
        req("applicant", "consents", {"version": "v1", "channel": "web"})
        token = req("recruiter", "vault/tokenize", {"type": "name", "value": value})["token"]
        needles.append(token)
        body = {"token": token, "reason": why}
        req(None, "vault/detokenize", body, 401)
        req("auditor", "vault/detokenize", body, 403)
        req("recruiter", "vault/detokenize", {"token": token}, 422)
        req("recruiter", "vault/tokenize", {"type": "name", "value": value, "unknown": why}, 422)
        req("recruiter", "vault/" + token + "/", {"value": value}, 404, method="PUT")
        grant = {**body, "action": "view"}
        gid = req("recruiter", "approvals", grant)["request_id"]
        needles.append(gid)
        req("admin", "approvals/" + gid + "/approve", grant)
        assert req("recruiter", "vault/detokenize", body) == {"value": value}
        req("recruiter", "vault/detokenize", body, 403)
        for name in (*keys.labels, "data-1"):
            material = keys.fetch(name)
            needles.extend(
                [
                    material.hex(),
                    base64.b64encode(material).decode(),
                    base64.urlsafe_b64encode(material).decode().rstrip("="),
                ]
            )
    finally:
        process.terminate()
        try:
            out, err = process.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise AssertionError("child shutdown timeout") from None
    assert process.returncode in (0, -15)
    with closing(Store(folder)) as store, store.tx():
        rows = store.sql("SELECT * FROM audit ORDER BY seq")
        assert any(r["action"] == "detokenize" and r["result"] == "INPUT" for r in rows)
        assert any(r["action"] == "detokenize" and r["result"] == "DENIED" for r in rows)
        assert store.verify() is None

    def clear(text):
        return all(v.encode() not in text for v in needles)

    assert not clear(value.encode()) and not clear(why.encode())
    streams = (
        out,
        err,
        json.dumps(headers).encode(),
        json.dumps(errors).encode(),
        json.dumps(rows).encode(),
    )
    assert len(errors) == 6 and all(clear(item) for item in streams)
    print(
        "PASS logs: process stdout/stderr bytes",
        len(out),
        len(err),
        "- 6 error responses, headers and",
        len(rows),
        "audit rows checked; zero marker matches, 2 positive controls",
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    if len(sys.argv) == 4 and sys.argv[1] == "child":
        from serve import run_api

        loc = Path(sys.argv[2])
        if not loc.is_dir() or any(loc.iterdir()):
            raise SystemExit("Expected a fresh temporary root")
        os.umask(0o077)
        run_api(Store(loc), "127.0.0.1", int(sys.argv[3]))
    elif len(sys.argv) == 1:
        with TemporaryDirectory() as d:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            check(Path(d), port)
    else:
        raise SystemExit("No arguments allowed")
