"""Exercise two live loopback deployments. No claim of shared-database tenancy."""

import json
import multiprocessing
import socket
import sqlite3
import time
from collections import Counter
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import uvicorn

from shield.api import issue_for_test, make_app
from shield.storage import FileKeys, Store

LOOPBACK = "127.0.0.1"
CONSENT = {"version": "v1", "channel": "web"}
DENIALS = {"AUTH": 401, "INPUT": 422, "ALREADY_RECORDED": 409}
READ = "vault/detokenize"
EXPORT = "vault/export"


def serve(sock, folder, business_time):
    """Only the business clock is advanced. JWT validity uses real time."""
    try:
        with closing(Store(folder, clock=lambda: business_time.value)) as store:
            config = uvicorn.Config(
                make_app(store, periodic=False),
                loop="asyncio",
                http="h11",
                ws="none",
                access_log=False,
                log_level="critical",
                lifespan="on",
            )
            uvicorn.Server(config).run(sockets=[sock])
    except Exception:  # noqa: BLE001 -- do not log exception contents in workers
        raise SystemExit(2) from None


@contextmanager
def deployment(sid):
    ctx = multiprocessing.get_context("spawn")
    clock = ctx.Value("q", 1800000000)
    with TemporaryDirectory() as folder, socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        port = sock.getsockname()[1]
        worker = ctx.Process(target=serve, args=(sock, folder, clock))
        worker.start()
        try:
            for _ in range(250):
                assert worker.is_alive()
                with closing(HTTPConnection(LOOPBACK, port, timeout=3)) as conn:
                    try:
                        conn.request("GET", "/api/v1/health")
                    except ConnectionRefusedError:
                        time.sleep(0.04)
                        continue
                    res = conn.getresponse()
                    assert res.status == 200 and json.loads(res.read()) == {"ok": True}
                    break
            else:
                raise AssertionError("startup timeout")
            root = Path(folder)
            uri = (root / "db/vault.db").as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as audit:
                yield Client(port, clock, sid, FileKeys(root / "keys"), audit)
            assert worker.is_alive()
        finally:
            worker.terminate()
            worker.join(5)
            if worker.is_alive():
                worker.kill()
                worker.join()
                raise AssertionError("worker shutdown timeout")
            worker.close()


class Client:
    """Only the local fixture issuer and read-only observations bypass HTTP."""

    def __init__(self, port, clock, sid, keys, audit):
        self.port, self.clock, self.sid = port, clock, sid
        self.keys, self.audit = keys, audit
        self.counts = Counter()

    def sign(self, role, actor=None, sid=None, **scope):
        return issue_for_test(self.keys, role, sid or self.sid, actor or role, **scope)

    def call(self, role, path, body=None, reject=None, *, method="POST", auth=None):
        before = self.audit.execute("SELECT coalesce(max(seq),0) FROM audit").fetchone()[0]
        headers = {"Content-Type": "application/json"}
        if role:
            headers["Authorization"] = "Bearer " + (auth or self.sign(role))
        with closing(HTTPConnection(LOOPBACK, self.port, timeout=6)) as conn:
            data = None if body is None else json.dumps(body).encode()
            conn.request(method, "/api/v1/" + path, data, headers)
            response = conn.getresponse()
            assert response.getheader("Cache-Control") == "no-store"
            payload = json.loads(response.read())
        rows = self.audit.execute(
            "SELECT action,result FROM audit WHERE seq>? ORDER BY seq", [before]
        ).fetchall()
        if reject:
            assert response.status == DENIALS.get(reject, 403)
            assert set(payload) == {"code", "message"} and payload["code"] == reject
            assert len(rows) == 1 and rows[0][1] == reject
            if path in (READ, EXPORT):
                assert rows[0][0] == path.split("/")[-1]
        else:
            assert response.status == 200 and rows and rows[-1][1] == "ok"
        self.counts[response.status] += 1
        return payload

    def seed(self, value, sid=None):
        self.call("applicant", "consents", CONSENT, auth=self.sign("applicant", sid=sid))
        return self.call(
            "recruiter",
            "vault/tokenize",
            {"type": "name", "value": value},
            auth=self.sign("recruiter", sid=sid),
        )["token"]

    def apply(self, body):
        result = self.call("recruiter", "approvals", body)
        assert result["ttl_seconds"] == 300
        return "approvals/" + result["request_id"] + "/approve"

    def right(self, kind):
        result = self.call("applicant", "rights", {"action": kind})
        assert result["due"] == self.clock.value + 604800 and result["status"] == "open"
        return "rights/" + result["id"]


def isolation(local, foreign, token, expected):
    access = {"token": token, "reason": "synthetic-check"}
    grant = {**access, "action": "view"}
    approval = local.apply(grant)
    right = local.right("copy")
    # Same subject, role, city, site and actor. Only the issuing material differs.
    local.call("recruiter", READ, access, "AUTH", auth=foreign.sign("recruiter"))
    local.call("admin", approval, grant, "AUTH", auth=foreign.sign("admin"))
    local.call("applicant", right, reject="AUTH", method="GET", auth=foreign.sign("applicant"))
    # Correct credentials in the other domain must not resolve these objects.
    foreign.call("recruiter", "approvals", grant, "SCOPE")
    foreign.call("admin", approval, grant, "APPROVAL")
    foreign.call("recruiter", READ, access, "SCOPE")
    foreign.call("applicant", right, reject="SCOPE", method="GET")
    foreign.call("manager", right + "/review", {}, "SCOPE")
    foreign.call("applicant", right + "/download", reject="APPROVAL", method="GET")
    local.call("admin", approval, grant)
    assert local.call("recruiter", READ, access) == {"value": expected}
    local.call("manager", right + "/review", {})
    assert local.call("applicant", right + "/download", method="GET") == {
        "fields": [{"type": "name", "value": expected}]
    }


def grants(d, token, other, expected):
    access = {"token": token, "reason": "synthetic-lookup"}
    grant = {**access, "action": "view"}
    d.call(None, READ, access, "AUTH")
    d.call("applicant", "consents", CONSENT, "ALREADY_RECORDED")
    approval = d.apply(grant)
    for role in ("recruiter", "ops", "auditor"):
        d.call(role, approval, grant, "DENIED")
    d.call("admin", approval, grant, "SELF_APPROVAL", auth=d.sign("admin", "recruiter"))
    d.call("manager", approval, grant, "SCOPE", auth=d.sign("manager", sid=other))
    for change in ({"reason": "another-purpose"}, {"action": "export"}):
        d.call("admin", approval, grant | change, "APPROVAL")
    d.call("manager", approval, grant)
    d.call("admin", approval, grant, "APPROVAL")
    for actor in ("secondReader", "manager"):
        d.call("recruiter", READ, access, "APPROVAL", auth=d.sign("recruiter", actor))
    for scope in ({"sid": other}, {"city": "C2"}, {"site": "S2"}):
        d.call("recruiter", READ, access, "SCOPE", auth=d.sign("recruiter", **scope))
    d.call("recruiter", READ, access | {"reason": "other"}, "APPROVAL")
    for reason in ("  ", "x" * 181):
        d.call("recruiter", READ, access | {"reason": reason}, "INPUT")
    d.call("recruiter", READ, {"token": token}, "INPUT")
    d.call("recruiter", EXPORT, access, "APPROVAL")
    assert d.call("recruiter", READ, access) == {"value": expected}
    d.call("recruiter", READ, access, "APPROVAL")
    export = grant | {"action": "export"}
    d.call("admin", d.apply(export), export)
    d.call("recruiter", READ, access, "APPROVAL")
    assert d.call("recruiter", EXPORT, access) == {"value": expected}
    d.call("recruiter", EXPORT, access, "APPROVAL")

    # Review at +299 must not refresh the original application deadline.
    early = d.apply(grant)
    last = d.apply(export)
    pending = d.apply(grant)
    d.clock.value += 299
    d.call("admin", early, grant)
    d.call("admin", last, export)
    assert d.call("recruiter", READ, access) == {"value": expected}
    d.clock.value += 1
    d.call("admin", pending, grant, "APPROVAL")
    d.call("recruiter", EXPORT, access, "APPROVAL")


def rights(d, token, other, expected):
    right = d.right("copy")
    review, download = right + "/review", right + "/download"
    d.call("applicant", download, reject="APPROVAL", method="GET")
    for role in ("admin", "ops", "auditor", "recruiter"):
        d.call(role, review, {}, "DENIED")
    for scope in ({"sid": other}, {"city": "C2"}, {"site": "S2"}):
        d.call("manager", review, {}, "SCOPE", auth=d.sign("manager", **scope))
    d.call("manager", review, {})
    d.call("manager", review, {}, "SCOPE")
    for identity, error in (
        (d.sign("applicant", "anotherOwner"), "SCOPE"),
        (d.sign("applicant", sid=other), "APPROVAL"),
    ):
        d.call("applicant", right, reject="SCOPE", method="GET", auth=identity)
        d.call("applicant", download, reject=error, method="GET", auth=identity)
    d.call("manager", download, reject="AUTH", method="GET")
    correction = d.right("correct")
    d.call("manager", correction + "/review", {})
    d.call("applicant", correction + "/download", reject="APPROVAL", method="GET")
    changed = {"value": "合成更正", "request_id": correction.split("/")[-1]}
    for role in ("ops", "admin", "auditor"):
        d.call(role, "vault/" + token, changed, "DENIED", method="PUT")
    d.call(
        "recruiter",
        "vault/" + token,
        changed,
        "SCOPE",
        method="PUT",
        auth=d.sign("recruiter", sid=other),
    )
    assert d.call("applicant", download, method="GET") == {
        "fields": [{"type": "name", "value": expected}]
    }
    d.call("applicant", download, reject="APPROVAL", method="GET")
    view = d.right("view")
    d.call("manager", view + "/review", {})
    d.call("recruiter", "vault/" + token, changed, method="PUT")
    assert d.call("applicant", view, method="GET")["status"] == "open"
    d.call("applicant", view + "/download", reject="APPROVAL", method="GET")
    waiting, late = d.right("copy"), d.right("copy")
    d.clock.value += 604799
    d.call("manager", view + "/review", {})
    d.call("manager", late + "/review", {})
    assert d.call("applicant", view + "/download", method="GET") == {
        "fields": [{"type": "name", "value": changed["value"]}]
    }
    d.clock.value += 1
    d.call("manager", waiting + "/review", {}, "SCOPE")
    d.call("applicant", late + "/download", reject="APPROVAL", method="GET")
    assert d.call("applicant", late, method="GET")["overdue"]


def main():
    sid, other = str(uuid4()), str(uuid4())
    with deployment(sid) as a, deployment(sid) as b:
        first, second = "合成甲", "合成乙"
        ta, tb = a.seed(first), b.seed(second)
        isolation(a, b, ta, first)
        isolation(b, a, tb, second)
        print(
            "PASS two loopback processes, distinct SQLite and issuers, same subject and actor IDs, both directions"
        )
        a.seed("合成丙", other)
        grants(a, ta, other, first)
        print(
            "PASS actor, subject, city/site, purpose, view/export and approval boundaries +299/+300 s"
        )
        rights(a, ta, other, first)
        print("PASS rights review, one-use copy, correction and download boundaries +604799/+604800 s")
        for d in (a, b):
            d.call("manager", "audit/verify", reject="DENIED", method="GET")
            assert d.call("auditor", "audit/verify", method="GET")["intact"]
        counts = a.counts + b.counts
    print("PASS HTTP status counts", dict(sorted(counts.items())), "each rejection audited once")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use normal Python without -O")
    try:
        main()
    except Exception as exc:  # noqa: BLE001 -- report only local line numbers, never exception text
        trace = exc.__traceback__
        lines = []
        while trace:
            if trace.tb_frame.f_code.co_filename == __file__:
                lines.append(trace.tb_lineno)
            trace = trace.tb_next
        raise SystemExit(f"FAIL synthetic domain test at module lines {lines}") from None
