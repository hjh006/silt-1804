"""One private asyncpg loop per Store. The Store lock serializes complete transactions."""

import asyncio
import re
import threading
from contextlib import contextmanager

import asyncpg

# Only the project's static SQL templates use qmarks. Never interpolate a value.
# Preserve ordinary quoted text/identifiers. Raw schema and role DDL use command().
_TOKEN = re.compile(r"""'(?:''|[^'])*'|"(?:""|[^"])*"|\?""")


def _bind(sql, count):
    if any(tag in sql for tag in ("--", "/*", "$", "\\")):
        raise ValueError("Unsupported SQL template")
    index = 0

    def marker(match):
        nonlocal index
        token = match.group()
        if token != "?":
            return token
        index += 1
        return "$" + str(index)

    statement = _TOKEN.sub(marker, sql)
    if index != count:
        raise ValueError("SQL parameter count mismatch")
    return statement


class Postgres:
    """Synchronous bridge for this single-process demo, with no automatic write retries."""

    def __init__(self, **options):
        self._connection = None
        self._closed = False
        self._loop = asyncio.new_event_loop()
        self._worker = threading.Thread(target=self._serve, name="silt-postgres", daemon=True)
        self._worker.start()
        try:
            self._run(self._connect, options)
        except BaseException:
            self.close()
            raise

    def _serve(self):
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_forever()
        finally:
            pending = asyncio.all_tasks(self._loop)
            for task in pending:
                task.cancel()
            if pending:
                self._loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            self._loop.run_until_complete(self._loop.shutdown_asyncgens())
            self._loop.run_until_complete(self._loop.shutdown_default_executor())
            self._loop.close()

    async def _connect(self, options):
        self._connection = await asyncpg.connect(
            **{"ssl": False, "timeout": 8, "command_timeout": 8, **options}
        )

    def _run(self, operation, *args):
        if self._closed or not self._worker.is_alive():
            raise RuntimeError("Database worker unavailable")
        if threading.current_thread() is self._worker:
            raise RuntimeError("Nested database worker call")

        async def invoke():
            return await operation(*args)

        job = asyncio.run_coroutine_threadsafe(invoke(), self._loop)
        return job.result()

    async def _fetch(self, statement, args):
        if not self._connection.is_in_transaction():
            raise RuntimeError("Queries require an explicit transaction")
        rows = await self._connection.fetch(statement, *args)
        return [dict(row) for row in rows]

    def query(self, statement, params=()):
        args = tuple(params)
        return self._run(self._fetch, _bind(statement, len(args)), args)

    def command(self, statement):
        """Trusted bootstrap DDL only. CREATE DATABASE must run outside a transaction."""
        return self._run(self._connection.execute, statement)

    async def _begin(self):
        if self._connection.is_in_transaction():
            raise RuntimeError("Nested database transaction")
        await self._connection.execute("BEGIN")

    def begin(self):
        self._run(self._begin)

    async def _commit(self):
        if not self._connection.is_in_transaction():
            raise RuntimeError("No open database transaction")
        if await self._connection.execute("COMMIT") != "COMMIT":
            raise RuntimeError("Database transaction was rolled back")

    def commit(self):
        self._run(self._commit)

    async def _rollback(self):
        if not self._connection.is_closed() and self._connection.is_in_transaction():
            await self._connection.execute("ROLLBACK")

    def rollback(self):
        self._run(self._rollback)

    @contextmanager
    def transaction(self):
        self.begin()
        try:
            yield
            self.commit()
        except BaseException:
            self.rollback()
            raise

    async def _disconnect(self):
        if self._connection is not None and not self._connection.is_closed():
            await self._connection.close(timeout=5)

    def close(self):
        if self._closed:
            return
        try:
            self._run(self._disconnect)
        finally:
            self._closed = True
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._worker.join()
