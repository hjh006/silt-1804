"""Use only self-created synthetic fixtures. Single command, no calls off the host."""

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from pathlib import Path
from uuid import uuid4

import jwt
import uvicorn
from tink import TinkError

from sdk import mask, redact, restore
from shield.api import ROLES, issue_for_test, make_app, purge
from shield.audit import selftest
from shield.events import EVENTS, drain, enqueue, verify
from shield.mock import local_completion
from shield.storage import DAY, Store, open_box

HERE = Path(__file__).resolve().parent
if not __debug__:
    raise SystemExit("Use normal Python without -O")


class Clock:
    value = 1800000000

    def __call__(self):
        return self.value


def run(st, clock, pg):
    app = make_app(st, periodic=False)
    http = socket.socket()
    http.bind(("127.0.0.1", 0))
    port = http.getsockname()[1]
    srv = uvicorn.Server(
        uvicorn.Config(
            app,
            access_log=False,
            log_level="critical",
            loop="asyncio",
            http="h11",
            ws="none",
            lifespan="on",
        )
    )
    t = threading.Thread(target=srv.run, kwargs={"sockets": [http]}, daemon=True)
    t.start()
    try:
        for _ in range(500):
            if srv.started:
                break
            time.sleep(0.01)
        assert srv.started, "local server did not start"
        sid = str(uuid4())

        def bearer(role, who=None, subject=sid, city="C1", site="S1"):
            return issue_for_test(st.keys, role, subject, who or role, city, site)

        personnel = {r: bearer(r) for r in (*ROLES, "applicant")}

        def call(path, body=None, role="recruiter", status=200, method="POST"):
            conn = HTTPConnection("127.0.0.1", port, timeout=6)
            headers = {"Content-Type": "application/json"}
            if role is not None:
                headers["Authorization"] = "Bearer " + personnel.get(role, role)
            conn.request(
                method,
                "/api/v1/" + path,
                body=json.dumps(body, ensure_ascii=False).encode() if body is not None else None,
                headers=headers,
            )
            res = conn.getresponse()
            payload = json.loads(res.read())
            conn.close()
            assert res.status == status, (
                method,
                path.split("/")[0],
                res.status,
                status,
                payload.get("code"),
            )
            assert res.getheader("Cache-Control") == "no-store"
            if status != 200:
                assert set(payload) == {"code", "message"}
            return payload

        def query(sql, params=()):
            with st.tx():
                return st.sql(sql, params)

        def count(table):
            return query("SELECT COUNT(*) AS n FROM " + table)[0]["n"]

        def put(kind, value, role="recruiter"):
            ans = call("vault/tokenize", {"type": kind, "value": value}, role)
            assert set(ans) == {"token"} and ans["token"].startswith("vt_")
            return ans["token"]

        reason = "synthetic-only-review"

        def read(tok, role="recruiter", status=200, why=reason, action="detokenize"):
            return call("vault/" + action, {"token": tok, "reason": why}, role, status)

        def request(tok, role="recruiter", action="view"):
            return call("approvals", {"token": tok, "reason": reason, "action": action}, role)[
                "request_id"
            ]

        def authorize(tok, role="recruiter", action="view"):
            gid = request(tok, role, action)
            call(
                "approvals/" + gid + "/approve",
                {"token": tok, "reason": reason, "action": action},
                "admin",
            )

        def consent(role="applicant", minor=False):
            return call("consents", {"version": "v2.1", "channel": "qr", "minor": minor}, role)

        spec = call("openapi.json", method="GET", role=None)
        assert spec == json.loads((HERE / "docs/openapi.json").read_text())
        assert set(spec["components"]["schemas"]["Plain"]["required"]) == {"type", "value"}
        assert set(spec["components"]["schemas"]["Access"]["required"]) == {"token", "reason"}
        post = spec["paths"]["/api/v1/vault/detokenize"]["post"]["responses"]
        for status, model in [("200", "Restored"), ("422", "ApiError"), ("403", "ApiError")]:
            assert post[status]["content"]["application/json"]["schema"]["$ref"].endswith("/" + model)
        assert call("health", method="GET", role=None) == {"ok": True}
        assert len(spec["paths"]) >= 14
        print("PASS live HTTP, OpenAPI snapshot, v1 JSON inputs, no-store")
        phone = "10000000167"
        sample = {"type": "phone", "value": phone}
        call("vault/tokenize", sample, status=403)
        call("vault/tokenize", sample, None, 401)
        call("vault/tokenize", sample, "applicant", 401)
        with tempfile.TemporaryDirectory() as other:
            from shield.storage import FileKeys

            unrelated = issue_for_test(FileKeys(other), "recruiter", sid, "recruiter")
            call("vault/tokenize", sample, unrelated, 401)
        print("PASS foreign issuer material rejected (independent security domains)")
        consent()
        call("consents", {"version": "v1", "channel": "web"}, "applicant", 409)
        mismatch = bearer("applicant", "differentuser")
        call("consents/current", role=mismatch, status=403, method="DELETE")
        call("rights", {"action": "copy"}, role=mismatch, status=403)
        tok = put("phone", phone)
        tok2 = put("phone", phone)
        assert tok != tok2
        r = query("SELECT * FROM vault WHERE token=?", [tok])[0]
        assert len(bytes.fromhex(r["nonce"])) == 12 and len(st.keys.fetch("data-1")) == 32
        assert r["nonce"] != query("SELECT nonce FROM vault WHERE token=?", [tok2])[0]["nonce"]
        try:
            open_box(st.keys, r, [tok2, sid, "phone", "C1", "S1"])
            raise AssertionError("wrong binding accepted")
        except TinkError:
            pass
        for column in ("nonce", "box"):
            copy = dict(r)
            altered = bytearray.fromhex(r[column])
            altered[-1] ^= 1
            copy[column] = altered.hex()
            try:
                open_box(st.keys, copy, [tok, sid, "phone", "C1", "S1"])
            except TinkError:
                pass
            else:
                raise AssertionError("altered field accepted")
        print("PASS Tink RAW AES256-GCM: wrong binding, changed nonce and changed tag rejected")
        assert call("keys/rotate", {}, "admin")["version"] == 2
        tok3 = put("phone", phone)
        assert query("SELECT ver FROM vault WHERE token=?", [tok3])[0]["ver"] == 2
        authorize(tok)
        assert read(tok) == {"value": phone}
        read(tok, status=403)
        need = read(tok, "auditor", 403)
        assert need["code"] == "DENIED"
        call("vault/detokenize", {"token": tok}, status=422)
        read(tok, status=422, why="  ")
        denied = query("SELECT result FROM audit WHERE action='detokenize' ORDER BY seq DESC LIMIT 3")
        assert [q["result"] for q in denied] == ["INPUT", "INPUT", "DENIED"]
        print(
            "PASS consent, JWT isolation, randomized AES-256-GCM, AAD binding, key v1 read after v2, denied/empty reasons audited"
        )
        for role in ROLES:
            for scope in [("C2", "S1"), ("C1", "S2")]:
                read(tok, bearer(role, city=scope[0], site=scope[1]), 403)
        read(tok, bearer("recruiter", subject=str(uuid4())), 403)
        for role in ["recruiter", "manager", "ops"]:
            authorize(tok, role)
            assert read(tok, role)["value"] == phone
        for role in ["admin", "auditor"]:
            read(tok, role, 403)
        gid = request(tok, "manager")
        body = {"action": "view", "reason": reason, "token": tok}
        call("approvals/" + gid + "/approve", body, "manager", 403)
        call("approvals/" + gid + "/approve", body, bearer("admin", city="C2"), 403)
        for change in ({"action": "export"}, {"reason": "other"}, {"token": tok2}):
            call("approvals/" + gid + "/approve", body | change, "admin", 403)
        authorize(tok)
        read(tok, status=403, why="other")
        read(tok, status=403, action="export")
        clock.value += 301
        read(tok, status=403)
        authorize(tok, action="export")
        assert read(tok, action="export")["value"] == phone
        authorize(tok)
        call("vault/" + tok, {"value": "10000000471"}, method="PUT")
        read(tok, status=403)
        authorize(tok)

        def race(_):
            try:
                return read(tok)["value"] == "10000000471"
            except AssertionError as exc:
                assert exc.args[0][2] == 403
                return False

        with ThreadPoolExecutor(2) as pool:
            assert sum(pool.map(race, range(2))) == 1
        assert count("alerts") > 0
        assert query("""SELECT target FROM audit WHERE action IN ('apply_view','approve_view','redeem_view')
                       AND result='ok' GROUP BY target HAVING COUNT(DISTINCT action)=3""")
        if st.counter is not None:
            markers = list(st.counter.scan_iter(match="silt:burst:*"))
            assert markers and all(0 < st.counter.ttl(key) <= 60 for key in markers)
            print("PASS Valkey opaque burst markers with TTL and durable SQL alerts")
        print(
            "PASS five roles x two foreign scopes, distinct reviewer, purpose/action/expiry, correction revocation, one-use race, burst alarm"
        )
        msg = "我叫星屿岚，手机" + phone + "，地址是测试市样例路009号。"
        redacted, mapping = redact(msg, put)
        assert len(mapping) == 3 and not any(x in redacted for x in (phone, "星屿岚", "009号"))
        assert local_completion(list(mapping))["choices"][0]["message"]["content"] == " ".join(mapping)
        try:
            local_completion([msg])
        except ValueError:
            pass
        else:
            raise AssertionError("unstructured mock prompt")
        for v in mapping.values():
            authorize(v)
        assert restore(redacted, mapping, lambda v: read(v)["value"]) == msg
        assert mask("phone", phone) == "100****0167" and mask("name", "星屿岚") == "星**"
        for table in [
            "consent",
            "vault",
            "grants",
            "rights",
            "audit",
            "alerts",
            "outbox",
            "policy",
            "key_history",
        ]:
            dumped = json.dumps(query("SELECT * FROM " + table), ensure_ascii=False)
            assert not any(
                x in dumped for x in (phone, "星屿岚", "测试市样例路009号", "10000000471", reason)
            )
        print(
            "PASS SDK -> live vault -> approved restore; data, reason and sample fields absent in direct table reads"
        )
        for kind, sample_value in [
            ("bank_card", "0000 1122 3344 5566"),
            ("id_card", "00000020010101888X"),
        ]:
            key = put(kind, sample_value)
            authorize(key)
            assert read(key) == {"value": sample_value}
            for table in ["vault", "audit", "grants", "alerts"]:
                assert sample_value not in json.dumps(query("SELECT * FROM " + table))
        print("PASS synthetic card and identity fields: approved reads and direct table checks")
        rids = [
            call("rights", {"action": act}, "applicant")["id"] for act in ("view", "correct", "copy")
        ]
        call("rights/" + rids[0] + "/review", {}, "manager")
        assert call("rights/" + rids[0], role="applicant", method="GET")["status"] == "reviewed"
        doc = "rights/" + rids[2] + "/download"
        call(doc, role="applicant", status=403, method="GET")
        call("rights/" + rids[2] + "/review", {}, "manager")
        call(doc, role=mismatch, status=403, method="GET")
        assert {"type": "phone", "value": phone} in call(doc, role="applicant", method="GET")["fields"]
        call(doc, role="applicant", status=403, method="GET")
        print(
            "PASS applicant subject binding, purpose/action/token approval, trace linkage, one-use subject download, local-only placeholders"
        )
        fix = call("rights", {"action": "correct"}, "applicant")["id"]
        change = {"value": "10000000347", "request_id": fix}
        call("vault/" + tok2, change, status=403, method="PUT")
        call("rights/" + fix + "/review", {}, "manager")
        call("vault/" + tok2, {**change, "request_id": rids[0]}, status=403, method="PUT")
        authorize(tok2)
        call("vault/" + tok2, change, method="PUT")
        read(tok2, status=403)
        assert call("rights/" + fix, role="applicant", method="GET")["status"] == "complete"
        call("vault/" + tok2, change, status=403, method="PUT")
        assert call("rights/" + rids[0], role="applicant", method="GET")["status"] == "open"
        call("rights/" + rids[0] + "/download", role="applicant", method="GET", status=403)
        call("rights/" + rids[0] + "/review", {}, "manager")
        authorize(tok2)
        assert read(tok2)["value"] == change["value"]
        for table in ["vault", "audit", "rights", "grants"]:
            assert change["value"] not in json.dumps(query("SELECT * FROM " + table))
        print(
            "PASS reviewed correction closed once, fresh consent-scope approval for changed data, stale approval revoked"
        )
        for name in EVENTS:
            with st.tx():
                enqueue(st, name, uuid4())

        def receiver(raw, sig):
            assert verify(st.keys, raw, sig) and not verify(st.keys, raw + b"x", sig)
            assert set(json.loads(raw)) == {"entity_id", "id", "type", "at"}
            return True

        assert drain(st, lambda *_: False) == 0
        assert drain(st, receiver) == 6 and drain(st, receiver) == 0
        print("PASS three non-delete request types, review, six signed mock outbox events and retry")
        raw = put("conversation", msg)
        for table in ["vault", "audit", "outbox"]:
            snapshot = json.dumps(query("SELECT * FROM " + table), ensure_ascii=False)
            assert msg not in snapshot and phone not in snapshot and "星屿岚" not in snapshot
        subject = str(uuid4())
        minor = bearer("applicant", subject=subject)
        consent(minor, True)
        mt = put("name", "月桐霁", bearer("recruiter", subject=subject))
        call("retention", {"type": "name", "days": 2}, "admin", method="PUT")
        clock.value += DAY - 61
        reader = bearer("recruiter", subject=subject)
        authorize_minor = request(mt, reader)
        call(
            "approvals/" + authorize_minor + "/approve",
            {"token": mt, "action": "view", "reason": reason},
            bearer("admin", subject=subject),
        )
        clock.value += 1
        read(mt, reader, 403)
        assert query("SELECT 1 FROM vault WHERE token=?", [mt])
        with st.tx():
            purge(st)
        assert not query("SELECT 1 FROM vault WHERE token=?", [mt])
        clock.value += 60
        clock.value += DAY
        with st.tx():
            purge(st)
        assert not query("SELECT 1 FROM vault WHERE kind='name'")
        clock.value += 6 * DAY
        assert call("rights/" + rids[1], role="applicant", method="GET")["overdue"]
        assert call("rights/" + rids[0], role="applicant", method="GET")["overdue"]
        assert not call("rights/" + rids[2], role="applicant", method="GET")["overdue"]
        call("rights/" + rids[1] + "/review", {}, "manager", 403)
        clock.value += 22 * DAY
        with st.tx():
            purge(st)
        assert not query("SELECT 1 FROM vault WHERE token=?", [raw])
        assert query("SELECT 1 FROM vault WHERE token=?", [tok2])
        clock.value += 60 * DAY
        with st.tx():
            purge(st)
        assert count("vault") == 0 and count("consent") == 0
        consent()
        revoked = put("name", "霁云棠")
        authorize(revoked)
        call("rights", {"action": "copy"}, "applicant")
        assert count("rights") == 1 and count("grants") == 1
        assert call("consents/current", role="applicant", method="DELETE")["deleted"] == 1
        read(revoked, status=403)
        assert count("grants") == 0 and count("rights") == 0
        consent()
        put("name", "霁云棠")
        assert call("rights", {"action": "delete"}, "applicant")["status"] == "complete"
        assert count("vault") == 0 and query(
            "SELECT 1 FROM audit WHERE action='delete' AND result='withdrawn'"
        )
        print(
            "PASS time travel: minor 24h, custom 2d, rights overdue, conversation 30d, default 90d, withdrawal and rights deletion"
        )
        if pg:
            from asyncpg.exceptions import InsufficientPrivilegeError as DatabaseError
        else:
            from sqlite3 import DatabaseError
        commands = ["UPDATE audit SET result='test' WHERE seq=1", "DELETE FROM audit WHERE seq=1"]
        if pg:
            commands.append("TRUNCATE audit")
            for tbl in ("key_history", "alerts"):
                commands.extend(
                    [
                        f"UPDATE {tbl} SET " + ("proof=proof" if tbl == "key_history" else "seq=seq"),
                        f"DELETE FROM {tbl}",
                        f"TRUNCATE {tbl}",
                    ]
                )
        for command in commands:
            try:
                query(command)
            except DatabaseError as exc:
                if pg:
                    assert exc.sqlstate == "42501"
                else:
                    assert "append only" in str(exc)
            else:
                raise AssertionError("mutation permitted")
        if pg:
            print(
                "PASS restricted SQL role refused UPDATE, DELETE, TRUNCATE on audit, alerts and key_history"
            )
        assert call("audit/verify", role="auditor", method="GET")["intact"]
        clock.value += 185 * DAY
        with st.tx():
            purge(st)
        assert query("SELECT seq FROM audit WHERE seq=1")
        selftest(st)
        print("PASS append-only guards and >6 month simulated survival")
    finally:
        srv.should_exit = True
        t.join(5)
        http.close()
        assert not t.is_alive()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--pg", action="store_true", help="dedicated ephemeral PostgreSQL test harness only"
    )
    args = ap.parse_args()
    pg = None
    if args.pg:
        pg = {
            "user": "silt",
            "database": "postgres",
            "host": "127.0.0.1",
            "port": int(os.environ["SILT_TEST_PORT"]),
            "password": Path(os.environ["SILT_TEST_PWFILE"]).read_text().strip(),
        }
    cache = None
    if pg and "SILT_TEST_CACHE_PORT" in os.environ:
        import valkey

        cache = valkey.Valkey(
            host="127.0.0.1",
            port=int(os.environ["SILT_TEST_CACHE_PORT"]),
            password=Path(os.environ["SILT_TEST_CACHE_PASSWORD_FILE"]).read_text().strip(),
            socket_timeout=2,
            socket_connect_timeout=2,
        )
        assert cache.ping()
        print("Valkey", cache.info("server")["valkey_version"], flush=True)
    clock = Clock()
    print("Python", sys.version.split()[0], "PyJWT", jwt.__version__, flush=True)
    with tempfile.TemporaryDirectory() as d:
        st = Store(d, pg=pg, clock=clock, counter=cache)
        try:
            if pg:
                with st.tx():
                    version = st.one("SHOW server_version")["server_version"]
                    assert version.startswith("16.")
                    import asyncpg

                    print("PostgreSQL", version, "asyncpg", asyncpg.__version__)
                    sample = "synthetic '?' %s $1"
                    row = st.one("SELECT '?' AS literal, ?::text AS sample", [sample])
                    assert row == {"literal": "?", "sample": sample}
                try:
                    with st.tx():
                        st.sql("INSERT INTO policy VALUES(?,?,?,?)", ["CT", "ST", "probe", 1])
                        assert st.one("SELECT days FROM policy WHERE kind=?", ["probe"])["days"] == 1
                        raise InterruptedError("synthetic rollback")
                except InterruptedError as exc:
                    assert str(exc) == "synthetic rollback"
                with st.tx():
                    assert st.one("SELECT 1 FROM policy WHERE kind=?", ["probe"]) is None
                    print("PASS PostgreSQL parameter binding, rollback and connection reuse")
                    print(
                        "PASS restricted database role: no superuser, role/db/schema creation or audit updates, deletes, truncation"
                    )
            else:
                import sqlite3

                print("SQLite", sqlite3.sqlite_version)
            from tests.resilience import aborted_rotation

            aborted_rotation(st)
            run(st, clock, pg)
        finally:
            st.close()
        if cache is not None:
            cache.close()
        again = Store(d, pg=pg, clock=clock)
        with again.tx():
            assert again.verify() is None and again.keys.active() == 2
        again.close()
        print("PASS stored versions and chain reopened", flush=True)
    for cmd in (
        ["-m", "tests.durable"],
        ["-m", "unittest", "sdk.test_sdk"],
        ["-m", "sdk.evaluate"],
        ["-m", "tests.holdout"],
        ["-m", "tests.mask_edges"],
        ["-m", "tests.field_report"],
        ["-m", "tests.domains"],
        ["-m", "tests.resilience"],
        ["-m", "tests.logs"],
    ):
        subprocess.run([sys.executable, "-B", *cmd], cwd=HERE, check=True)
    print("PASS verification complete")


if __name__ == "__main__":
    main()
