"""Private synthetic-data service. One uvicorn worker; claims come from a local issuer."""

import asyncio
import contextlib
import secrets
import time
from typing import Literal
from uuid import UUID, uuid4

import jwt
from fastapi import Depends, FastAPI, Request, Security
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException

from .storage import DAY, open_box, seal, tag

ROLES = ("recruiter", "manager", "ops", "admin", "auditor")
WRITERS = ("recruiter", "manager")
VIEWERS = ("recruiter", "manager", "ops")
PREFIX = "/api/v1"
Kind = Literal["name", "phone", "id_card", "bank_card", "address", "conversation"]
staff_scheme = HTTPBearer(auto_error=False, scheme_name="StaffJWT")
session_scheme = HTTPBearer(auto_error=False, scheme_name="ApplicantSession")


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, strict=True)


class ApiError(BaseModel):
    code: str
    message: str


class Restored(BaseModel):
    value: str


class Plain(Contract):
    type: Kind
    value: str = Field(min_length=1, max_length=4096)


class Token(Contract):
    token: str = Field(pattern=r"^vt_[A-Za-z0-9_-]{32}$")


class Access(Token):
    reason: str = Field(min_length=1, max_length=180)


class Grant(Access):
    action: Literal["view", "export"]


class Consent(Contract):
    version: str = Field(pattern=r"^v[0-9]{1,3}(\.[0-9]{1,3})?$")
    channel: Literal["qr", "mobile", "web"]
    minor: bool = False


class Change(Contract):
    request_id: str | None = Field(
        default=None, pattern=r"^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$"
    )
    value: str = Field(min_length=1, max_length=4096)


class Retention(Contract):
    type: Kind
    days: int = Field(ge=1, le=90)


class Right(Contract):
    action: Literal["view", "correct", "delete", "copy"]


class Denied(Exception):
    def __init__(self, code, status=403):
        self.code, self.status = code, status


def require(flag, code="DENIED", status=403):
    if not flag:
        raise Denied(code, status)


def error(code, status):
    messages = {
        "INPUT": "Invalid or missing input",
        "AUTH": "Authentication required",
        "INTERNAL": "Service unavailable",
        "NOT_FOUND": "Not available",
        "APPROVAL": "An eligible approval is required",
    }
    return JSONResponse(
        status_code=status,
        content={"code": code, "message": messages.get(code, "Request not permitted")},
    )


def issue_for_test(keys, role, sid, actor, city="C1", site="S1"):
    """Local fixture issuer. No route or CLI exposes bearer strings."""
    now = int(time.time())
    label = "applicant" if role == "applicant" else "staff"
    return jwt.encode(
        {
            "iss": "silt-local",
            "aud": label,
            "sub": actor,
            "role": role,
            "sid": str(sid),
            "city": city,
            "site": site,
            "iat": now,
            "exp": now + 600,
        },
        keys.fetch(label),
        algorithm="HS256",
    )


def purge(st, why="expiry", sid=None):
    now = st.now()
    if sid is None:
        rows = st.sql("SELECT token FROM vault WHERE expiry<=?", [now])
    else:
        rows = st.sql("SELECT token FROM vault WHERE sid=?", [sid])
    for r in rows:
        st.sql("DELETE FROM vault WHERE token=?", [r["token"]])
        st.log("cleanup", "delete", r["token"], why)
    if sid is not None:
        st.sql("DELETE FROM consent WHERE sid=?", [sid])
    else:
        unused = st.sql(
            """SELECT sid FROM consent WHERE NOT EXISTS (
               SELECT 1 FROM vault WHERE vault.sid=consent.sid)
               AND ((minor=1 AND agreed<=?) OR agreed<=?)""",
            [now - DAY + 60, now - 90 * DAY],
        )
        for c in unused:
            st.sql("DELETE FROM consent WHERE sid=?", [c["sid"]])
            st.log("cleanup", "delete", c["sid"], "consent_expired")
        st.sql("DELETE FROM grants WHERE until_at<=?", [now])
    return len(rows)


def make_app(st, *, periodic=True):
    gate = asyncio.Lock()

    @contextlib.asynccontextmanager
    async def lifespan(app):
        async def reap():
            while True:
                async with gate:
                    with st.tx():
                        purge(st)
                await asyncio.sleep(30)

        task = asyncio.create_task(reap()) if periodic else None
        api.state.cleanup = task
        try:
            yield
        finally:
            if task:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    api = FastAPI(
        title="Silt · synthetic privacy lab",
        version="1.3.0",
        redirect_slashes=False,
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
        openapi_url=PREFIX + "/openapi.json",
        responses={x: {"model": ApiError} for x in (401, 403, 404, 409, 422, 503)},
    )

    api.state.failures = 0

    @api.middleware("http")
    async def privacy(req: Request, call_next):
        req.state.actor = "unknown"
        req.state.target = "-"
        req.state.reason = ""
        req.state.action = "request"
        try:
            async with gate:
                response = await call_next(req)
        except Exception:  # noqa: BLE001 -- final boundary, never echo sensitive exception text
            api.state.failures += 1
            response = error("INTERNAL", 503)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    async def refuse(req, code, status):
        with st.tx():
            st.log(req.state.actor, req.state.action, req.state.target, code, req.state.reason)
        return error(code, status)

    @api.exception_handler(Denied)
    async def denied(req, exc):
        return await refuse(req, exc.code, exc.status)

    @api.exception_handler(RequestValidationError)
    async def invalid(req, exc):
        return await refuse(req, "INPUT", 422)

    @api.exception_handler(HTTPException)
    async def unsupported(req, exc):
        return await refuse(req, "NOT_FOUND", exc.status_code)

    def auth(label, scheme):
        credential = Security(scheme)

        async def identity(req: Request, cred: HTTPAuthorizationCredentials | None = credential):
            req.state.action = req.scope["endpoint"].__name__
            require(cred is not None, "AUTH", 401)
            try:
                claims = jwt.decode(
                    cred.credentials,
                    st.keys.fetch(label),
                    algorithms=["HS256"],
                    issuer="silt-local",
                    audience=label,
                    options={
                        "require": ["iss", "sub", "exp", "iat", "aud", "sid", "role", "city", "site"]
                    },
                )
                claims["sid"] = str(UUID(claims["sid"]))
                assert_role = ROLES if label == "staff" else ("applicant",)
                if claims["role"] not in assert_role or any(
                    not isinstance(claims[k], str)
                    or not claims[k].isascii()
                    or not claims[k].isalnum()
                    or len(claims[k]) > 48
                    for k in ("city", "site", "sub")
                ):
                    raise ValueError()
            except (jwt.InvalidTokenError, ValueError, TypeError, AttributeError, KeyError):
                raise Denied("AUTH", 401)
            req.state.actor = claims["sub"]
            req.state.target = claims["sid"]
            return claims

        return identity

    staff = Depends(auth("staff", staff_scheme))
    applicant = Depends(auth("applicant", session_scheme))

    def belong(p):
        row = st.one("SELECT * FROM consent WHERE sid=?", [p["sid"]])
        require(row and (row["city"], row["site"]) == (p["city"], p["site"]), "SCOPE")
        if p["role"] == "applicant":
            require(
                secrets.compare_digest(row["owner"], tag(st.keys, "binding", ["applicant", p["sub"]])),
                "SCOPE",
            )
        require(row["agreed"] + (DAY - 60 if row["minor"] else 90 * DAY) > st.now(), "EXPIRED")
        return row

    def find(p, tok):
        belong(p)
        row = st.one(
            "SELECT * FROM vault WHERE token=? AND sid=? AND expiry>?", [tok, p["sid"], st.now()]
        )
        require(row, "SCOPE")
        return row

    def binding(row, p):
        return [row["token"], p["sid"], row["kind"], p["city"], p["site"]]

    @api.get(PREFIX + "/health")
    async def health():
        with st.tx():
            require(not periodic or not getattr(api.state, "cleanup", None).done(), "INTERNAL", 503)
            st.sql("SELECT 1")
        return {"ok": True}

    @api.post(PREFIX + "/consents")
    async def consent(data: Consent, p=applicant):
        with st.tx():
            require(
                not st.one("SELECT sid FROM consent WHERE sid=?", [p["sid"]]), "ALREADY_RECORDED", 409
            )
            now = st.now()
            st.sql(
                "INSERT INTO consent VALUES(?,?,?,?,?,?,?,?)",
                [
                    p["sid"],
                    p["city"],
                    p["site"],
                    data.version,
                    now,
                    data.channel,
                    int(data.minor),
                    tag(st.keys, "binding", ["applicant", p["sub"]]),
                ],
            )
            st.log(p["sub"], "consent", p["sid"])
            return {"version": data.version, "at": now, "channel": data.channel}

    @api.delete(PREFIX + "/consents/current")
    async def withdraw(p=applicant):
        with st.tx():
            belong(p)
            count = purge(st, "withdrawn", p["sid"])
            st.log(p["sub"], "withdraw", p["sid"])
            return {"deleted": count}

    def refresh_review(sid):
        # A subject download must never use approval for an earlier set of values.
        st.sql(
            """UPDATE rights SET state='open' WHERE sid=? AND state='reviewed'
                  AND action IN ('view','copy')""",
            [sid],
        )

    @api.post(PREFIX + "/vault/tokenize", response_model=Token)
    async def tokenize(data: Plain, p=staff):
        require(p["role"] in WRITERS)
        with st.tx():
            c = belong(p)
            now = st.now()
            policy = st.one(
                "SELECT days FROM policy WHERE city=? AND site=? AND kind=?",
                [p["city"], p["site"], data.type],
            )
            cap = 30 if data.type == "conversation" else 90
            limit = c["agreed"] + DAY * min(
                cap, policy["days"] if policy else cap, 1 if c["minor"] else cap
            )
            if c["minor"]:
                limit -= 60
            require(limit > now, "EXPIRED")
            tok = "vt_" + secrets.token_urlsafe(24)
            enc = seal(st.keys, data.value, binding({"token": tok, "kind": data.type}, p))
            st.sql(
                "INSERT INTO vault VALUES(?,?,?,?,?,?,?,?)",
                [tok, p["sid"], data.type, *enc, now, limit],
            )
            refresh_review(p["sid"])
            st.log(p["sub"], "tokenize", tok)
            return {"token": tok}

    @api.post(PREFIX + "/approvals")
    async def apply(data: Grant, p=staff):
        require(p["role"] in VIEWERS)
        with st.tx():
            find(p, data.token)
            purpose = tag(st.keys, "binding", ["reason", data.reason])
            actor = tag(st.keys, "binding", ["actor", p["sub"]])
            gid = str(uuid4())
            st.sql(
                "INSERT INTO grants VALUES(?,?,?,?,?,?,NULL)",
                [gid, actor, data.token, purpose, data.action, st.now() + 300],
            )
            st.log(p["sub"], "apply_" + data.action, gid, reason=data.reason)
            return {"request_id": gid, "ttl_seconds": 300}

    @api.post(PREFIX + "/approvals/{gid}/approve")
    async def approve(gid: UUID, data: Grant, p=staff):
        require(p["role"] in ("manager", "admin"))
        with st.tx():
            grant = st.one(
                "SELECT * FROM grants WHERE gid=? AND approver IS NULL AND until_at>?",
                [str(gid), st.now()],
            )
            require(grant, "APPROVAL")
            find(p, grant["token"])
            require(
                (data.action, data.token) == (grant["action"], grant["token"])
                and secrets.compare_digest(
                    grant["purpose"], tag(st.keys, "binding", ["reason", data.reason])
                ),
                "APPROVAL",
            )
            key = tag(st.keys, "binding", ["actor", p["sub"]])
            require(grant["who"] != key, "SELF_APPROVAL")
            st.sql("UPDATE grants SET approver=? WHERE gid=?", [key, str(gid)])
            st.log(p["sub"], "approve_" + data.action, str(gid), reason=data.reason)
            return {"approved": True}

    def read(p, data, request, action):
        request.state.reason = data.reason
        request.state.target = data.token
        require(p["role"] in VIEWERS)
        with st.tx():
            row = find(p, data.token)
            who = tag(st.keys, "binding", ["actor", p["sub"]])
            purpose = tag(st.keys, "binding", ["reason", data.reason])
            grant = st.one(
                """SELECT gid FROM grants WHERE who=? AND token=? AND purpose=? AND action=?
                         AND until_at>? AND approver IS NOT NULL AND approver<>? LIMIT 1""",
                [who, data.token, purpose, action, st.now(), who],
            )
            require(grant, "APPROVAL")
            clear = open_box(st.keys, row, binding(row, p))
            st.sql("DELETE FROM grants WHERE gid=?", [grant["gid"]])
            st.log(p["sub"], "redeem_" + action, grant["gid"], reason=data.reason)
            st.log(p["sub"], "export" if action == "export" else "view", data.token, reason=data.reason)
            return {"value": clear}

    @api.post(PREFIX + "/vault/detokenize", response_model=Restored)
    async def detokenize(data: Access, request: Request, p=staff):
        return read(p, data, request, "view")

    @api.post(PREFIX + "/vault/export", response_model=Restored)
    async def export(data: Access, request: Request, p=staff):
        return read(p, data, request, "export")

    @api.put(PREFIX + "/vault/{token}")
    async def correct(token: str, data: Change, p=staff):
        require(p["role"] in WRITERS)
        with st.tx():
            row = find(p, token)
            if data.request_id is not None:
                allowed = st.one(
                    """SELECT rid FROM rights WHERE rid=? AND sid=? AND action='correct'
                         AND state='reviewed' AND due>?""",
                    [data.request_id, p["sid"], st.now()],
                )
                require(allowed, "APPROVAL")
            enc = seal(st.keys, data.value, binding(row, p))
            st.sql("UPDATE vault SET ver=?,nonce=?,box=? WHERE token=?", [*enc, token])
            st.sql("DELETE FROM grants WHERE token=?", [token])
            refresh_review(p["sid"])
            if data.request_id is not None:
                st.sql("UPDATE rights SET state='complete' WHERE rid=?", [data.request_id])
                st.log(p["sub"], "correct_complete", data.request_id)
            st.log(p["sub"], "modify", token)
            return {"updated": True}

    @api.post(PREFIX + "/keys/rotate")
    async def rotate(p=staff):
        require(p["role"] == "admin")
        with st.tx():
            ver = st.rotate_key(p["sub"])
            return {"version": ver}

    @api.put(PREFIX + "/retention")
    async def policy(data: Retention, p=staff):
        require(p["role"] == "admin")
        require(data.type != "conversation" or data.days <= 30, "CAP", 422)
        with st.tx():
            key = [p["city"], p["site"], data.type]
            st.sql("DELETE FROM policy WHERE city=? AND site=? AND kind=?", key)
            st.sql("INSERT INTO policy VALUES(?,?,?,?)", [*key, data.days])
            st.sql(
                """UPDATE vault SET expiry=(SELECT agreed FROM consent WHERE consent.sid=vault.sid)+?
                      WHERE kind=? AND sid IN (SELECT sid FROM consent WHERE city=? AND site=?)
                      AND expiry>(SELECT agreed FROM consent WHERE consent.sid=vault.sid)+?""",
                [data.days * DAY, data.type, p["city"], p["site"], data.days * DAY],
            )
            st.log(p["sub"], "config", data.type)
            purge(st)
            return {"days": data.days}

    @api.post(PREFIX + "/rights")
    async def submit_right(data: Right, p=applicant):
        with st.tx():
            belong(p)
            rid = str(uuid4())
            due = st.now() + 7 * DAY
            if data.action == "delete":
                purge(st, "rights_request", p["sid"])
                st.log(p["sub"], "rights_delete", rid)
                return {"id": rid, "status": "complete"}
            st.sql(
                "INSERT INTO rights VALUES(?,?,?,?,?,?)",
                [rid, p["sid"], data.action, st.now(), due, "open"],
            )
            st.log(p["sub"], "rights_" + data.action, rid)
            return {"id": rid, "status": "open", "due": due}

    @api.get(PREFIX + "/rights/{rid}")
    async def track(rid: UUID, p=applicant):
        with st.tx():
            belong(p)
            row = st.one("SELECT * FROM rights WHERE rid=? AND sid=?", [str(rid), p["sid"]])
            require(row, "SCOPE")
            st.log(p["sub"], "track", str(rid))
            return {
                "status": row["state"],
                "due": row["due"],
                "overdue": row["state"] != "complete" and st.now() >= row["due"],
            }

    @api.post(PREFIX + "/rights/{rid}/review")
    async def review(rid: UUID, p=staff):
        require(p["role"] == "manager")
        with st.tx():
            belong(p)
            require(
                st.one(
                    "SELECT rid FROM rights WHERE rid=? AND sid=? AND state='open' AND due>?",
                    [str(rid), p["sid"], st.now()],
                ),
                "SCOPE",
            )
            st.sql("UPDATE rights SET state='reviewed' WHERE rid=?", [str(rid)])
            st.log(p["sub"], "review", str(rid))
            return {"status": "reviewed"}

    @api.get(PREFIX + "/rights/{rid}/download")
    async def download(rid: UUID, p=applicant):
        with st.tx():
            belong(p)
            row = st.one(
                """SELECT * FROM rights WHERE rid=? AND sid=? AND state='reviewed'
                          AND action IN ('copy','view')""",
                [str(rid), p["sid"]],
            )
            require(row and st.now() < row["due"], "APPROVAL")
            values = st.sql(
                "SELECT * FROM vault WHERE sid=? AND expiry>? ORDER BY born,token", [p["sid"], st.now()]
            )
            fields = [{"type": v["kind"], "value": open_box(st.keys, v, binding(v, p))} for v in values]
            st.sql("UPDATE rights SET state='complete' WHERE rid=?", [str(rid)])
            st.log(p["sub"], "export", str(rid), reason="subject_" + row["action"])
            return {"fields": fields}

    @api.get(PREFIX + "/audit/verify")
    async def audit_check(p=staff):
        require(p["role"] == "auditor")
        with st.tx(check=False):
            st._check_versions()
            failure = st.verify()
            if failure is None:
                st.log(p["sub"], "audit_verify")
            return {"intact": failure is None, "first_error": failure}

    return api
