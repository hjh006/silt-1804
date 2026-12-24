"""Synthetic 3-phase probe for an EMPTY, isolated deployment. Never prints credentials."""

import hashlib
import json
import os
import sys
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from uuid import uuid4

import valkey

from shield.api import issue_for_test
from shield.postgres import Postgres
from shield.storage import FileKeys, as_bytes, replace_private


def check_phase(phase, *, root, port, pg_port, cache_port):
    if not __debug__ or phase not in ("seed", "recover", "withdrawn"):
        raise ValueError("Use seed, recover, withdrawn with normal Python")
    compose = root == Path("/")
    if compose:
        assert os.getuid() == os.getgid() == 10001
        assert not (root / "owner/password").exists()
        assert (root / ".dockerenv").exists()
        assert os.statvfs("/app").f_flag & os.ST_RDONLY
        for name in ("dbsecret", "cachesecret"):
            assert os.statvfs(root / name).f_flag & os.ST_RDONLY
    for name in ("state", "material", "material/keys"):
        directory = root / name
        assert not directory.is_symlink() and directory.stat().st_uid == os.getuid()
        assert directory.stat().st_mode & 0o077 == 0
    marker = root / "state/.synthetic-probe"
    anchor = root / "state/audit.head"
    keys = FileKeys(root / "material/keys")
    assert anchor.is_file()

    def head():
        return hashlib.sha256(anchor.read_bytes()).hexdigest()

    def db_read(statement):
        with (
            closing(
                Postgres(
                    user="silt",
                    database="privacy",
                    host="db" if compose else "127.0.0.1",
                    port=pg_port,
                    password=(root / "dbsecret/password").read_text().strip(),
                )
            ) as db,
            db.transaction(),
        ):
            return db.query(statement)

    assert db_read("""SELECT current_user='silt' AND NOT rolsuper AND NOT rolcreatedb
        AND NOT rolcreaterole AND NOT rolbypassrls AND NOT rolreplication
        AND NOT has_schema_privilege('public','CREATE')
        AND NOT has_table_privilege('audit','UPDATE,DELETE,TRUNCATE')
        AND current_setting('server_version_num')::int / 10000 = 16 AS ok
        FROM pg_roles WHERE rolname=current_user""") == [{"ok": True}]
    with closing(
        valkey.Valkey(
            host="cache" if compose else "127.0.0.1",
            port=cache_port,
            password=(root / "cachesecret/password").read_text().strip(),
            socket_timeout=2,
            socket_connect_timeout=2,
        )
    ) as cache:
        assert cache.ping()
    if phase == "seed":
        assert not marker.exists() and keys.active() == 1
        assert db_read("SELECT 1 FROM audit LIMIT 1") == []
        assert db_read("SELECT 1 FROM consent LIMIT 1") == []
        sid = str(uuid4())
    else:
        assert marker.is_file() and not marker.is_symlink() and marker.stat().st_mode & 0o077 == 0
        state = json.loads(marker.read_bytes())
        assert state["next"] == phase and head() == state["head"] and keys.active() == 2
        sid = state["sid"]
        tokens = state["tokens"]

    def req(path, body=None, role=None, expected=200, method="POST", site="S1"):
        headers = {"Content-Type": "application/json"}
        if role:
            headers["Authorization"] = "Bearer " + issue_for_test(keys, role, sid, role, site=site)
        with closing(HTTPConnection("127.0.0.1", port, timeout=6)) as conn:
            conn.request(
                method, "/api/v1/" + path, None if body is None else json.dumps(body).encode(), headers
            )
            response = conn.getresponse()
            assert response.status == expected, (phase, path.split("/")[0], response.status, expected)
            assert "no-store" in response.getheader("Cache-Control", "")
            return json.loads(response.read())

    def save(next_phase):
        replace_private(
            marker, as_bytes({"sid": sid, "tokens": tokens, "head": head(), "next": next_phase})
        )

    assert req("health", method="GET") == {"ok": True}
    samples = ["10000000110", "朔星砾"]
    if phase == "seed":
        req("consents", {"version": "v1", "channel": "web"}, "applicant")
        first = req("vault/tokenize", {"type": "phone", "value": samples[0]}, "recruiter")["token"]
        req("keys/rotate", {}, "recruiter", 403)
        assert keys.active() == 1
        assert req("keys/rotate", {}, "admin")["version"] == 2
        second = req("vault/tokenize", {"type": "name", "value": samples[1]}, "recruiter")["token"]
        tokens = [first, second]
        assert first != second
        rows = db_read("SELECT * FROM vault ORDER BY ver")
        assert [r["ver"] for r in rows] == [1, 2] and [r["token"] for r in rows] == tokens
        assert all(sample not in as_bytes(rows).decode() for sample in samples)
        for i, row in enumerate(rows):
            assert len(bytes.fromhex(row["nonce"])) == 12
            assert len(bytes.fromhex(row["box"])) == len(samples[i].encode()) + 16
        save("recover")
    elif phase == "recover":
        for token, sample in zip(tokens, samples, strict=True):
            body = {"token": token, "reason": "recovery-check"}
            grant = {**body, "action": "view"}
            req("vault/detokenize", body, "recruiter", 403)
            req("vault/detokenize", {"token": token}, "recruiter", 422)
            rid = req("approvals", grant, "recruiter")["request_id"]
            req("approvals/" + rid + "/approve", grant, "admin")
            req("vault/detokenize", body, "recruiter", 403, site="S2")
            assert req("vault/detokenize", body, "recruiter") == {"value": sample}
            req("vault/detokenize", body, "recruiter", 403)
        assert req("audit/verify", role="auditor", method="GET")["intact"]
        assert req("consents/current", role="applicant", method="DELETE")["deleted"] == 2
        save("withdrawn")
    else:
        assert not db_read("SELECT 1 FROM vault LIMIT 1")
        assert not db_read("SELECT 1 FROM grants LIMIT 1")
        for token in tokens:
            req("vault/detokenize", {"token": token, "reason": "post-withdrawal"}, "recruiter", 403)
        assert req("audit/verify", role="auditor", method="GET")["intact"]
        marker.unlink()
    print("PASS", phase, "HTTP, private keys, restricted PG16 and authenticated cache", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[2] != "--isolated-compose":
        raise SystemExit("Disposable Compose volumes only")
    try:
        check_phase(sys.argv[1], root=Path("/"), port=8134, pg_port=5432, cache_port=6379)
    except Exception:  # noqa: BLE001 -- keep service details out of the runner log
        raise SystemExit("Synthetic deployment probe failed") from None
