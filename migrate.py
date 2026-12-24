"""Prepare an isolated synthetic database. No sign-in endpoint or external DSN."""

import re
from contextlib import closing
from pathlib import Path

from shield.postgres import Postgres
from shield.storage import SCHEMA


def prepare(*, host, port, database, owner_file, app_file):
    if (host, database) not in {("db", "privacy"), ("127.0.0.1", "postgres"), ("127.0.0.1", "privacy")}:
        raise ValueError("isolated databases only")
    owner = owner_file.read_text().strip()
    app = app_file.read_text().strip()
    if owner == app or not all(re.fullmatch("[0-9a-f]{64}", s) for s in (owner, app)):
        raise RuntimeError("invalid bootstrap material")
    with (
        closing(
            Postgres(
                host=host, port=port, user="silt_owner", database=database, password=owner, timeout=8
            )
        ) as connection,
        connection.transaction(),
    ):
        if not connection.query("SELECT 1 FROM pg_roles WHERE rolname='silt'"):
            # PostgreSQL role DDL has no bind parameters. Only a local 64-hex fixture can reach here.
            connection.command(
                "CREATE ROLE silt LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT "
                "NOREPLICATION NOBYPASSRLS PASSWORD '" + app + "'"
            )
        connection.command("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        connection.command("GRANT USAGE ON SCHEMA public TO silt")
        for command in SCHEMA.split(";"):
            if command.strip():
                connection.command(command)
        connection.command("""CREATE OR REPLACE FUNCTION refuse_change() RETURNS trigger
                          LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'append only'; END $$""")
        connection.command("""CREATE OR REPLACE TRIGGER guard_log BEFORE UPDATE OR DELETE OR TRUNCATE
                          ON audit FOR EACH STATEMENT EXECUTE FUNCTION refuse_change()""")
        connection.command("GRANT SELECT,INSERT ON audit,alerts,key_history TO silt")
        connection.command("GRANT SELECT,INSERT,DELETE ON consent,policy TO silt")
        connection.command("GRANT SELECT,INSERT,UPDATE,DELETE ON vault,grants TO silt")
        connection.command("GRANT SELECT,INSERT,UPDATE ON rights,outbox TO silt")


if __name__ == "__main__":
    try:
        prepare(
            host="db",
            port=5432,
            database="privacy",
            owner_file=Path("/owner/password"),
            app_file=Path("/dbsecret/password"),
        )
    except Exception:  # noqa: BLE001 -- never print raw server or DDL diagnostics
        raise SystemExit("Bootstrap failed. Check the dedicated volumes and database health.") from None
    print("Synthetic schema ready")
