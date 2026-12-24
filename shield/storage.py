"""Single-process demo. One transaction per request; no request bodies in logs."""

import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Protocol

from .field_aead import field_cipher

DAY = 86400
SCHEMA = """
CREATE TABLE IF NOT EXISTS key_history (ver INTEGER PRIMARY KEY, proof TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS consent (
 sid TEXT PRIMARY KEY,city TEXT NOT NULL,site TEXT NOT NULL,version TEXT NOT NULL,
 agreed INTEGER NOT NULL,channel TEXT NOT NULL,minor INTEGER NOT NULL,owner TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vault (
 token TEXT PRIMARY KEY, sid TEXT NOT NULL REFERENCES consent(sid) ON DELETE CASCADE,
 kind TEXT NOT NULL, ver INTEGER NOT NULL, nonce TEXT NOT NULL, box TEXT NOT NULL,
 born INTEGER NOT NULL, expiry INTEGER NOT NULL, UNIQUE(ver,nonce));
CREATE INDEX IF NOT EXISTS by_expiry ON vault(expiry);
CREATE TABLE IF NOT EXISTS grants (
 gid TEXT PRIMARY KEY, who TEXT NOT NULL, token TEXT NOT NULL REFERENCES vault(token) ON DELETE CASCADE,
 purpose TEXT NOT NULL,action TEXT NOT NULL, until_at INTEGER NOT NULL, approver TEXT);
CREATE TABLE IF NOT EXISTS rights (
 rid TEXT PRIMARY KEY,sid TEXT NOT NULL REFERENCES consent(sid) ON DELETE CASCADE,
 action TEXT NOT NULL, opened INTEGER NOT NULL,due INTEGER NOT NULL,state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policy (
 city TEXT NOT NULL,site TEXT NOT NULL,kind TEXT NOT NULL,days INTEGER NOT NULL,PRIMARY KEY(city,site,kind));
CREATE TABLE IF NOT EXISTS audit (
 seq INTEGER PRIMARY KEY,at INTEGER NOT NULL,who TEXT NOT NULL,action TEXT NOT NULL,
 target TEXT NOT NULL,result TEXT NOT NULL,purpose TEXT NOT NULL,prev TEXT NOT NULL,mac TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS by_actor ON audit(who,at);
CREATE TABLE IF NOT EXISTS alerts(seq INTEGER PRIMARY KEY,at INTEGER NOT NULL,kind TEXT NOT NULL,who TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (
 eid TEXT PRIMARY KEY, event TEXT NOT NULL, payload TEXT NOT NULL,signature TEXT NOT NULL,delivered INTEGER NOT NULL);
"""


def as_bytes(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


class KeyProvider(Protocol):
    def fetch(self, label: str) -> bytes: ...
    def active(self) -> int: ...
    def stage(self) -> int: ...
    def activate(self, version: int) -> None: ...
    def abort(self, version: int) -> None: ...


def sync_folder(folder):
    descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def replace_private(path, data):
    tmp = path.with_name("new-" + secrets.token_hex(8))
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        sync_folder(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def read_private(path, maximum):
    # A dedicated local directory, single writer. Refuse shared or unusual file types.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        item = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(item.st_mode)
            or item.st_nlink != 1
            or item.st_uid != os.geteuid()
            or item.st_mode & 0o077
            or not 0 < item.st_size <= maximum
        ):
            raise RuntimeError("Unsafe private file")
        payload = stream.read(maximum + 1)
        if len(payload) != item.st_size:
            raise RuntimeError("Inconsistent private file")
        return payload


class FileKeys:
    """Local single-writer provider. Newly staged keys are never selected before SQL commit."""

    labels = ("audit", "binding", "webhook", "staff", "applicant")

    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._check_dir()
        if not (self.folder / "active").exists():
            if any(self.folder.iterdir()):
                raise RuntimeError("Incomplete key store")
            for label in (*self.labels, "data-1"):
                replace_private(self.folder / label, secrets.token_bytes(32))
            replace_private(self.folder / "active", b"1")
        for label in (*self.labels, "data-" + str(self.active())):
            self.fetch(label)

    def _check_dir(self):
        mode = self.folder.lstat()
        if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.geteuid() or mode.st_mode & 0o077:
            raise RuntimeError("Isolate the key directory (0700)")

    def fetch(self, label):
        self._check_dir()
        if label not in self.labels and not re.fullmatch("data-[1-9][0-9]{0,8}", label):
            raise ValueError("Unknown key label")
        key = read_private(self.folder / label, 32)
        if len(key) != 32:
            raise RuntimeError("Invalid key length")
        return key

    def active(self):
        self._check_dir()
        value = read_private(self.folder / "active", 9)
        if not re.fullmatch(b"[1-9][0-9]{0,8}", value):
            raise RuntimeError("Invalid key version")
        return int(value)

    def stage(self):
        version = self.active() + 1
        path = self.folder / f"data-{version}"
        if version > 999999999 or path.is_symlink() or path.exists():
            raise RuntimeError("Unexpected key version, reconcile offline")
        replace_private(path, secrets.token_bytes(32))
        return version

    def activate(self, version):
        if version != self.active() + 1:
            raise RuntimeError("Unexpected key transition")
        self.fetch(f"data-{version}")
        replace_private(self.folder / "active", str(version).encode())

    def abort(self, version):
        if version != self.active() + 1:
            raise RuntimeError("Cannot discard a committed key")
        (self.folder / f"data-{version}").unlink()
        sync_folder(self.folder)


def tag(keys, label, value):
    return hmac.digest(keys.fetch(label), as_bytes(value), "sha256").hex()


def seal(keys: KeyProvider, value, binding):
    ver = keys.active()
    payload = value.encode()
    wire = field_cipher(keys.fetch(f"data-{ver}")).encrypt(payload, as_bytes([ver, *binding]))
    # RAW output must keep the existing 12-byte IV and 16-byte authentication tag.
    if len(wire) != 12 + len(payload) + 16:
        raise RuntimeError("Unexpected field envelope")
    return ver, wire[:12].hex(), wire[12:].hex()


def open_box(keys: KeyProvider, row, binding):
    ver = row["ver"]
    nonce, box = bytes.fromhex(row["nonce"]), bytes.fromhex(row["box"])
    if len(nonce) != 12 or len(box) < 16:
        raise ValueError("Invalid field envelope")
    return (
        field_cipher(keys.fetch(f"data-{ver}")).decrypt(nonce + box, as_bytes([ver, *binding])).decode()
    )


def check_chain(keys, rows, anchor):
    prev = "0" * 64
    pos = 0
    audit_key = keys.fetch("audit")
    for item in rows:
        pos += 1
        body = [item[k] for k in ("seq", "at", "who", "action", "target", "result", "purpose", "prev")]
        if (
            item["seq"] != pos
            or item["prev"] != prev
            or not hmac.compare_digest(
                hmac.digest(audit_key, as_bytes(body), "sha256").hex(), item["mac"]
            )
        ):
            return pos
        prev = item["mac"]
    if anchor != [pos, prev]:
        return pos + 1 if anchor[0] > pos else max(1, pos)
    return None


class Store:
    def __init__(self, root, *, keys=None, pg=None, counter=None, clock=time.time):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if (
            self.root.is_symlink()
            or self.root.stat().st_uid != os.geteuid()
            or self.root.stat().st_mode & 0o077
        ):
            raise RuntimeError("State directory must be private")
        if (
            keys is None
            and (self.root / "audit.head").exists()
            and not (self.root / "keys/active").exists()
        ):
            raise RuntimeError("Missing key material")
        self.keys = keys if keys is not None else FileKeys(self.root / "keys")
        self.pg = pg
        self.counter = counter
        self.cache_failures = 0
        self.clock = clock
        self.lock = threading.RLock()
        self.anchor = self.root / "audit.head"
        (self.root / "db").mkdir(exist_ok=True, mode=0o700)
        if pg:
            from .postgres import Postgres

            self.conn = Postgres(**pg)
        else:
            self.conn = sqlite3.connect(
                self.root / "db" / "vault.db", check_same_thread=False, isolation_level=None
            )
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.execute("PRAGMA secure_delete=ON")
        self.changed = None
        self.pending = None
        self.quarantined = False
        self.in_tx = False
        try:
            self._initialize()
        except BaseException:
            self.close()
            raise

    def _initialize(self):
        with self.tx(check=False):
            if self.pg:
                rights = self.one("""SELECT current_user AS who,rolsuper,rolcreaterole,rolcreatedb,
                     rolreplication,rolbypassrls,
                     has_schema_privilege('public','CREATE') AS can_create,
                     has_table_privilege('audit','UPDATE,DELETE,TRUNCATE') AS can_change_audit,
                     has_table_privilege('key_history','UPDATE,DELETE,TRUNCATE') AS can_change_versions,
                     has_table_privilege('alerts','UPDATE,DELETE,TRUNCATE') AS can_change_alerts
                     FROM pg_roles WHERE rolname=current_user""")
                if not rights or rights.pop("who") != "silt" or any(rights.values()):
                    raise RuntimeError("Application database role is overprivileged")
            else:
                for ddl in SCHEMA.strip().split(";"):
                    if ddl.strip():
                        self.sql(ddl)
                for op in ("UPDATE", "DELETE"):
                    self.sql(f"""CREATE TRIGGER IF NOT EXISTS guard_{op} BEFORE {op} ON audit
                          BEGIN SELECT RAISE(ABORT,'append only'); END""")
            if not self.one("SELECT 1 FROM key_history LIMIT 1"):
                if (
                    self.one("SELECT 1 FROM audit LIMIT 1")
                    or self.one("SELECT 1 FROM vault LIMIT 1")
                    or self.keys.active() != 1
                    or self.anchor.exists()
                ):
                    raise RuntimeError("Missing key history, restore the matching snapshot")
                self.sql("INSERT INTO key_history VALUES(?,?)", [1, self._proof(1)])
            self._check_versions()
            if not self.anchor.exists() and not self.one("SELECT seq FROM audit LIMIT 1"):
                replace_private(self.anchor, as_bytes([0, "0" * 64]))
            bad = self.verify()
            if bad:
                raise RuntimeError(f"audit verification failed at row {bad}")

    def _proof(self, version):
        # Authenticate key identity without storing keys in SQL.
        material = (
            b"silt/key-state/v1" + version.to_bytes(4, "big") + self.keys.fetch(f"data-{version}")
        )
        if version == 1:
            material += b"".join(self.keys.fetch(k) for k in ("audit", "staff", "applicant", "webhook"))
        return hmac.digest(self.keys.fetch("binding"), material, "sha256").hex()

    def _check_versions(self):
        versions = self.sql("SELECT ver,proof FROM key_history ORDER BY ver")
        if self.keys.active() != len(versions) or any(
            item["ver"] != n or not hmac.compare_digest(item["proof"], self._proof(n))
            for n, item in enumerate(versions, 1)
        ):
            raise RuntimeError("Key versions do not match the database")

    def rotate_key(self, actor):
        if not self.in_tx or self.pending is not None:
            raise RuntimeError("Rotation needs one dedicated transaction")
        self.pending = self.keys.stage()
        self.sql("INSERT INTO key_history VALUES(?,?)", [self.pending, self._proof(self.pending)])
        self.log(actor, "rotate", str(self.pending))
        return self.pending

    def now(self):
        return int(self.clock())

    def sql(self, statement, params=()):
        if self.pg:
            with self.lock:
                return self.conn.query(statement, params)
        cur = self.conn.cursor()
        try:
            cur.execute(statement, tuple(params))
            if not cur.description:
                return []
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]
        finally:
            cur.close()

    def one(self, statement, params=()):
        rows = self.sql(statement, params)
        return rows[0] if rows else None

    def head(self):
        head = json.loads(read_private(self.anchor, 128))
        if not (
            isinstance(head, list)
            and len(head) == 2
            and type(head[0]) is int
            and head[0] >= 0
            and isinstance(head[1], str)
            and re.fullmatch("[0-9a-f]{64}", head[1])
        ):
            raise RuntimeError("Malformed audit checkpoint")
        return head

    def verify(self):
        return check_chain(self.keys, self.sql("SELECT * FROM audit ORDER BY seq"), self.head())

    @contextmanager
    def tx(self, check=True):
        with self.lock:
            if self.quarantined or self.in_tx:
                raise RuntimeError("Storage unavailable until recovery")
            self.changed = None
            self.alert_tags = []
            if self.pg:
                self.conn.begin()
            else:
                self.sql("BEGIN IMMEDIATE")
            committing = False
            self.in_tx = True
            try:
                if check:
                    self._check_versions()
                    if self.verify() is not None:
                        raise RuntimeError("Audit mismatch")
                yield
                committing = True
                self.conn.commit()
                if self.changed:
                    replace_private(self.anchor, as_bytes(self.changed))
                if self.pending is not None:
                    self.keys.activate(self.pending)
                if self.counter is not None:
                    from valkey.exceptions import ValkeyError

                    for actor in self.alert_tags:
                        try:
                            self.counter.setex("silt:burst:" + actor, 60, "1")
                        except (ValkeyError, OSError):
                            # This cache is advisory; alerts are durable in SQL.
                            self.cache_failures += 1
            except BaseException:
                if committing:
                    # Even a failed commit reply can mean the SQL commit took effect.
                    # Never remove key material after crossing the commit boundary.
                    self.quarantined = True
                else:
                    try:
                        self.conn.rollback()
                        if self.pending is not None:
                            self.keys.abort(self.pending)
                    except BaseException:
                        self.quarantined = True
                        raise
                raise
            finally:
                self.in_tx = False
                self.pending = None

    def log(self, who, action, target="", result="ok", reason=""):
        now = self.now()
        seq, prev = self.changed or self.head()
        actor = tag(self.keys, "binding", ["actor", who])
        event = [
            seq + 1,
            now,
            actor,
            action,
            tag(self.keys, "binding", ["target", target]),
            result,
            tag(self.keys, "binding", ["reason", reason]),
            prev,
        ]
        mac = tag(self.keys, "audit", event)
        self.sql("INSERT INTO audit VALUES(?,?,?,?,?,?,?,?,?)", [*event, mac])
        self.changed = [seq + 1, mac]
        if action in ("view", "export", "detokenize"):
            count = self.one(
                """SELECT count(*) AS n FROM audit WHERE who=? AND at>?
                       AND action IN ('view','export','detokenize')""",
                [actor, now - 60],
            )["n"]
            if count == 5:
                self.sql("INSERT INTO alerts VALUES(?,?,?,?)", [seq + 1, now, "burst", actor])
                self.alert_tags.append(actor)
        return seq + 1

    def close(self):
        with self.lock:
            self.conn.close()
